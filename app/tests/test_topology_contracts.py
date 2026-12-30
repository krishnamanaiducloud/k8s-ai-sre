"""Contract checks for Kubernetes topology rendering and drill-down."""

import json
from pathlib import Path
import sys

import pytest

APP = str(Path(__file__).resolve().parents[1])
if APP not in sys.path:
    sys.path.insert(0, APP)

import topology_engine as topo


@pytest.fixture()
def cluster(monkeypatch):
    resources = {}

    def get(args, timeout=15):
        items = resources.get(args[1], [])
        if "-n" in args:
            ns = args[args.index("-n") + 1]
            items = [row for row in items if row["metadata"]["namespace"] == ns]
        return {"items": items}

    monkeypatch.setattr(topo, "_get_json", get)
    monkeypatch.setattr(topo, "_prometheus_available", lambda: False)
    monkeypatch.setattr(topo, "_trace_service_stats", lambda *args: {})
    monkeypatch.setattr(topo, "_tracing_backend", lambda: "")
    return resources


def meta(name, namespace="qa", **labels):
    return {"name": name, "namespace": namespace, "labels": labels}


def pod(name="worker-123-a", ready=True, claim="data"):
    return {
        "metadata": {
            **meta(name, app="worker"),
            "ownerReferences": [{"kind": "ReplicaSet", "name": "worker-123"}],
        },
        "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": claim}}]},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": str(ready)}],
            "containerStatuses": [{"ready": True}],
            "initContainerStatuses": [{"ready": False, "state": {"terminated": {"reason": "Completed"}}}],
        },
    }


def graph(**kwargs):
    data = topo.build_live_topology(**kwargs)
    json.dumps(data, allow_nan=False)
    nodes = {n["id"]: n for n in data["nodes"]}
    edges = {(e["source"], e["target"], e["type"]): e for e in data["edges"]}
    assert len(nodes) == data["node_count"]
    assert len(edges) == data["edge_count"]
    assert all(a in nodes and b in nodes for a, b, _ in edges)
    return data, nodes, edges


def test_claim_mounts_and_detail_are_namespaced(cluster):
    cluster["persistentvolumeclaims"] = [
        {
            "metadata": meta("data"),
            "spec": {
                "storageClassName": "standard",
                "accessModes": ["ReadWriteOnce"],
                "volumeName": "pv1",
                "resources": {"requests": {"storage": "1Gi"}},
            },
            "status": {"phase": "Bound", "capacity": {"storage": "2Gi"}},
        },
        {"metadata": meta("data", "other"), "status": {"phase": "Lost"}},
    ]
    cluster["pods"] = [pod(), pod("worker-123-b", claim="absent")]
    data, nodes, edges = graph(namespace="qa")
    assert data["capabilities"]["storage_claims"]
    assert "pvc:other/data" not in nodes
    claim = nodes["pvc:qa/data"]
    assert (claim["phase"], claim["requested"], claim["capacity"]) == ("Bound", "1Gi", "2Gi")
    assert ("pod:qa/worker-123-a", claim["id"], "mounts") in edges
    assert ("workload:qa/worker", claim["id"], "mounts") in edges
    assert nodes["pvc:qa/absent"]["health"] == "unknown"
    detail = topo.build_node_detail("pvc:qa/data")
    assert detail["claim"] == claim and [row["name"] for row in detail["pods"]] == ["worker-123-a"]
    assert topo.build_node_detail("pvc:qa/absent")["health"] == "unknown"


def test_scaled_down_template_storage_and_service_selector(cluster):
    cluster["services"] = [{"metadata": meta("frontend"), "spec": {"selector": {"tier": "web"}}}]
    cluster["deployments"] = [
        {
            "metadata": meta("site"),
            "spec": {
                "replicas": 0,
                "selector": {"matchLabels": {"app": "site"}},
                "template": {"metadata": {"labels": {"app": "site", "tier": "web"}}, "spec": pod()["spec"]},
            },
        }
    ]
    _, nodes, edges = graph(include_pods=False)
    assert ("service:qa/frontend", "workload:qa/site", "serves") in edges
    assert ("workload:qa/site", "pvc:qa/data", "mounts") in edges
    assert nodes["service:qa/frontend"]["health"] == "warn"


@pytest.mark.parametrize("hide", [True, False])
def test_endpoint_slice_readiness_and_selectorless_service(cluster, hide):
    cluster["pods"] = [pod(), pod("worker-123-b", ready=False)]
    cluster["services"] = [{"metadata": meta("api")}]
    target = {"kind": "Pod", "name": "worker-123-a"}
    cluster["endpointslices"] = [
        {
            "metadata": meta("api-slice", **{"kubernetes.io/service-name": "api"}),
            "endpoints": [
                {"targetRef": target, "addresses": ["10.0.0.1", "fd00::1"]},
                {
                    "targetRef": {"kind": "Pod", "name": "worker-123-b"},
                    "addresses": ["10.0.0.2"],
                    "conditions": {"ready": False},
                },
            ],
        }
    ]
    cluster["endpoints"] = [{"metadata": meta("api"), "subsets": [{"addresses": [{"ip": "10.0.0.3"}]}]}]
    _, nodes, edges = graph(include_pods=not hide)
    assert nodes["service:qa/api"]["endpoint_count"] == 1
    assert ("service:qa/api", "workload:qa/worker", "serves") in edges
    assert (("service:qa/api", "pod:qa/worker-123-a", "endpoint") in edges) == (not hide)
    assert "external:qa/10.0.0.3" not in nodes
    assert [row["name"] for row in topo.build_node_detail("service:qa/api")["pods"]] == ["worker-123-a"]


def test_ready_selector_fallback_and_completed_pods(cluster):
    cluster["services"] = [{"metadata": meta("api"), "spec": {"selector": {"app": "worker"}}}]
    cluster["pods"] = [pod(), pod("worker-123-b", ready=False)]
    cluster["pods"].append({**pod("worker-123-c"), "status": {"phase": "Succeeded"}})
    _, nodes, edges = graph()
    assert nodes["service:qa/api"]["endpoint_count"] == 1
    assert nodes["pod:qa/worker-123-a"]["health"] == "ok"
    assert not nodes["pod:qa/worker-123-b"]["ready"]
    assert nodes["pod:qa/worker-123-c"]["health"] == "ok"
    assert ("service:qa/api", "pod:qa/worker-123-b", "endpoint") not in edges


def test_ingress_default_backend_and_stale_references(cluster):
    cluster["services"] = [{"metadata": meta("api")}]
    cluster["ingresses"] = [
        {"metadata": meta("web"), "spec": {"defaultBackend": {"service": {"name": "api"}}}},
        {"metadata": meta("orphan"), "spec": {"defaultBackend": {"service": {"name": "gone"}}}},
    ]
    _, nodes, edges = graph(include_idle=False)
    assert ("ingress:qa/web", "service:qa/api", "routes") in edges
    assert "ingress:qa/orphan" not in nodes


def test_same_name_does_not_cross_contaminate_traces(cluster, monkeypatch):
    cluster["services"] = [{"metadata": meta("api", ns)} for ns in ("qa", "prod")]
    cluster["deployments"] = [{"metadata": meta("api")}]
    stats = {"qa/api": {"total_traces": 2}, "api": {"total_traces": 5}}
    monkeypatch.setattr(topo, "_tracing_backend", lambda: "jaeger")
    monkeypatch.setattr(topo, "_trace_service_stats", lambda *_: stats)
    data, nodes, _ = graph()
    assert nodes["service:qa/api"]["trace_count"] == 2
    assert "trace_count" not in nodes["service:prod/api"]
    assert data["traced_node_count"] == 2
    assert data["trace_diagnostics"]["unmatched_services"] == ["api"]


def test_detail_prefers_qualified_traces_without_cross_scope_aliases(cluster, monkeypatch):
    import trace_client

    resources = "services,deployments,statefulsets,daemonsets,jobs,cronjobs"
    cluster[resources] = [{"metadata": meta("api", ns)} for ns in ("qa", "prod")]
    calls = []
    monkeypatch.setattr(trace_client, "is_available", lambda: True)
    monkeypatch.setattr(trace_client, "_backend", lambda: ("jaeger", ""))
    monkeypatch.setattr(trace_client, "get_services", lambda: ["api", "qa/api"])
    monkeypatch.setattr(trace_client, "_jaeger_get_traces", lambda service, **kw: calls.append(service) or [])
    assert topo.build_node_detail("service:qa/api")["traces"]["service"] == "qa/api"
    assert calls == ["qa/api"] * 3
    assert topo.build_node_detail("service:prod/api")["traces"]["available"] is False
    assert calls == ["qa/api"] * 3
    cluster[resources].pop(0)
    assert topo.build_node_detail("service:prod/api")["traces"]["service"] == "api"
    assert trace_client._service_aliases("qa/api") == ["qa/api", "api"]


def test_duplicate_configuration_edges_do_not_manufacture_metrics():
    edges = {}
    link = {"source": "ingress:qa/public", "target": "service:qa/api", "type": "routes"}
    topo._add_edge(edges, dict(link))
    topo._add_edge(edges, dict(link))
    assert len(edges) == 1
    assert {"rps", "error_rate", "error_rps", "latency_ms"}.isdisjoint(next(iter(edges.values())))


def test_traffic_aggregates_errors_once_and_ignores_nonfinite_samples(cluster, monkeypatch):
    monkeypatch.setattr(topo, "_prometheus_available", lambda: True)
    metric = {
        "source_workload": "client",
        "source_workload_namespace": "qa",
        "destination_workload": "server",
        "destination_workload_namespace": "qa",
    }

    def instant(query):
        values = ["NaN"] if "histogram_quantile" in query else ["1"] if "response_code" in query else ["4", "6", "+Inf"]
        return [{"metric": metric, "value": [0, v]} for v in values]

    monkeypatch.setattr(topo, "_instant", instant)
    data, _, edges = graph()
    assert data["traffic_edge_count"] == 1
    edge = next(iter(edges.values()))
    assert (edge["rps"], edge["error_rps"], edge["error_rate"]) == (10, 1, 10)
    assert "latency_ms" not in edge


def test_service_metrics_and_invalid_samples(cluster, monkeypatch):
    monkeypatch.setattr(topo, "_prometheus_available", lambda: True)
    queries = []
    monkeypatch.setattr(topo, "_instant", lambda q: queries.append(q) or [{"value": [0, "2"], "metric": {}}])
    monkeypatch.setattr(
        topo, "_range", lambda q, *_: queries.append(q) or [{"values": [[0, "NaN"], [1, "4"], [2, "+Inf"]]}]
    )
    assert topo.build_node_detail("service:qa/worker")["inbound"]["rps"] == 2
    assert topo.build_timeseries("service:qa/worker")["points"] == [{"ts": 1, "v": 4.0}]
    assert all('destination_service_name="worker"' in q and 'destination_service_namespace="qa"' in q for q in queries)
