"""Contract tests for the live graph and namespace hierarchy in Visualization Studio."""

import base64
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import visualization_studio as studio


@pytest.fixture(autouse=True)
def isolated_cache(monkeypatch):
    monkeypatch.setattr(studio, "_CACHE", {})


def build(kind, namespace="", chart="force-graph"):
    return studio.build(
        {
            "data_source": "topology",
            "metric": "network_traffic",
            "chart_type": chart,
            "topology_type": kind,
            "filters": {"namespace": namespace},
            "id": "regression",
            "created_date": "2026-12-18",
        }
    )


def test_namespace_topology_preserves_real_hierarchy_and_labels(monkeypatch):
    groups = [{"name": ns, "children": [{"name": "same-name", "pods": 2, "value": 15}]} for ns in ("qa", "prod")]
    tree = {"name": "cluster", "children": groups}
    monkeypatch.setattr(studio.namespace_topology_map, "analyze", lambda: {"circle_pack": tree})
    result = build("namespace-topology")
    ids = {node["id"] for node in result["data"]["nodes"]}
    assert ids == {"cluster", "namespace/qa", "namespace/prod", "workload/qa/same-name", "workload/prod/same-name"}
    assert len(result["data"]["edges"]) == 4 and result["summary"]["nodes"] == 5
    assert result["rows"] == result["data"]["nodes"]
    assert result["data"]["links"] == result["data"]["edges"]
    assert all(edge["source"] in ids and edge["target"] in ids for edge in result["data"]["edges"])
    scoped = build("namespace-topology", "prod")
    assert {node["id"] for node in scoped["rows"]} == {"cluster", "namespace/prod", "workload/prod/same-name"}
    assert build("namespace-topology", "qa", "treemap")["data"] == {"name": "cluster", "children": groups[:1]}


def test_unavailable_graph_is_never_replaced_with_example_workloads(monkeypatch):
    def unavailable(*args):
        raise RuntimeError("unavailable")

    monkeypatch.setattr(studio.topology_engine, "build_live_topology", unavailable)
    result = build("cluster-topology")
    assert result["data"]["nodes"] == result["data"]["edges"] == result["rows"] == []
    assert "unavailable" in result["summary"]["warning"].lower()
    monkeypatch.setattr(studio.namespace_topology_map, "analyze", lambda: {"circle_pack": {}})
    assert build("namespace-topology")["summary"]["warning"]


def test_graph_filters_visible_nodes_and_dangling_links(monkeypatch):
    snapshot = {
        "nodes": [
            {"id": "service/qa/web", "name": "web", "namespace": "qa", "kind": "service"},
            {"id": "pod/qa/server", "name": "server", "namespace": "qa", "kind": "pod"},
            {"id": "pvc/qa/db", "name": "db", "namespace": "qa", "type": "pvc"},
            {"id": "pod/other/server", "name": "server", "namespace": "other", "kind": "pod"},
        ],
        "edges": [
            {"source": "service/qa/web", "target": "pod/qa/server"},
            {"source": "pod/qa/server", "target": "pvc/qa/db"},
            {"source": "pod/other/server", "target": "missing"},
        ],
    }
    monkeypatch.setattr(studio.topology_engine, "build_live_topology", lambda *args: snapshot)
    assert len(build("cluster-topology")["data"]["edges"]) == 2
    scoped = build("cluster-topology", "other")
    assert len(scoped["data"]["nodes"]) == 1 and not scoped["data"]["edges"]
    storage = build("storage-flow")
    assert {n["name"] for n in storage["rows"]} == {"db", "server"}
    assert len(storage["data"]["edges"]) == 1
    route = build("openshift-route-graph")
    assert not route["rows"] and route["summary"]["warning"]
    assert len(snapshot["edges"]) == 3


def test_policy_edges_are_distinguished_from_service_endpoints(monkeypatch):
    graph = {
        "nodes": [{"id": "api"}, {"id": "worker"}, {"id": "other"}],
        "edges": [{"source": "api", "target": "worker", "policy": "allow-web"}, {"source": "api", "target": "other"}],
    }
    monkeypatch.setattr(studio.network_flow_visualizer, "analyze", lambda: {"graph": graph})
    policies = build("network-policy-graph")
    assert len(policies["data"]["edges"]) == 1
    assert policies["summary"]["observed_traffic"] is False
    assert {row["id"] for row in policies["rows"]} == {"api", "worker"}
    assert len(build("pod-communication-graph")["data"]["edges"]) == 2


def test_export_graph_uses_live_nodes_and_escapes_labels():
    graph = {
        "nodes": [{"id": "a", "label": "orders <qa>"}, {"id": "b", "name": "catalog"}],
        "edges": [{"source": "a", "target": "b"}],
    }
    result = {"definition": {"title": "Services & pods"}, "data": graph}
    reply = studio.export({"format": "svg", "result": result})
    root = ET.fromstring(reply["content"])
    assert "orders <qa>" in list(root.itertext()) and "catalog" in list(root.itertext())
    assert len(root.findall("{http://www.w3.org/2000/svg}line")) == 1
    assert reply["mime"] == "image/svg+xml" and reply["filename"] == "services-pods.svg"
    pdf = studio.export({"format": "pdf", "result": result})
    data = base64.b64decode(pdf["content_base64"], validate=True)
    assert data.startswith(b"%PDF-1.4") and data.endswith(b"%%EOF\n")
    assert b"catalog" in data and b"orders <qa>" in data
    xref = int(data.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    assert data[xref:].startswith(b"xref\n0 6\n")


def test_png_is_a_valid_chart_and_changes_with_values():
    def pixels(value):
        result = {"rows": [{"label": "api", "value": 10}, {"label": "web", "value": value}]}
        reply = studio.export({"format": "png", "result": result})
        assert reply["mime"] == "image/png"
        data = base64.b64decode(reply["content_base64"], validate=True)
        assert data.startswith(b"\x89PNG\r\n\x1a\n")
        width, height = struct.unpack(">II", data[16:24])
        assert width > 500 and height > 300
        offset = data.index(b"IDAT")
        size = struct.unpack(">I", data[offset - 4 : offset])[0]
        raw = zlib.decompress(data[offset + 4 : offset + 4 + size])
        assert len(raw) == (1 + 3 * width) * height
        return raw

    assert pixels(8) != pixels(2)


@pytest.mark.parametrize("fmt", ["png", "svg", "pdf", "unsupported"])
def test_missing_visualization_data_never_exports_mock_content(fmt):
    result = studio.export({"format": fmt, "result": {"rows": []}})
    assert result["ok"] is False and result["error"]
    assert "content" not in result and "content_base64" not in result
