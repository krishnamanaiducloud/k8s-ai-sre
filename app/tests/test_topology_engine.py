from __future__ import annotations

import os
import sys
import types

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import topology_engine


def test_inferred_topology_paths_are_animated_without_prometheus(monkeypatch):
    """Service, endpoint, and ingress paths should visibly flow without mesh metrics."""

    def fake_get_json(args, timeout=15):
        resource = args[1]
        if resource == "services":
            return {
                "items": [
                    {
                        "metadata": {
                            "namespace": "demo",
                            "name": "frontend",
                            "labels": {"app.kubernetes.io/name": "frontend-svc", "app.kubernetes.io/version": "v1"},
                        },
                        "spec": {
                            "selector": {"app": "frontend"},
                            "type": "ClusterIP",
                            "ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}],
                        },
                    }
                ]
            }
        if resource == "deployments":
            return {
                "items": [
                    {
                        "metadata": {"namespace": "demo", "name": "frontend"},
                        "spec": {
                            "selector": {"matchLabels": {"app": "frontend"}},
                            "replicas": 1,
                            "template": {
                                "metadata": {
                                    "labels": {
                                        "app.kubernetes.io/name": "frontend-app",
                                        "app.kubernetes.io/version": "v1",
                                    }
                                },
                                "spec": {"containers": [{"name": "app", "image": "frontend:v1"}]},
                            },
                        },
                        "status": {"readyReplicas": 1, "availableReplicas": 1},
                    }
                ]
            }
        if resource == "pods":
            return {
                "items": [
                    {
                        "metadata": {
                            "namespace": "demo",
                            "name": "frontend-abc123",
                            "labels": {"app": "frontend", "version": "v1"},
                            "ownerReferences": [{"kind": "ReplicaSet", "name": "frontend-abc123"}],
                        },
                        "spec": {"containers": [{"name": "app"}], "nodeName": "node-a"},
                        "status": {
                            "phase": "Running",
                            "podIP": "10.0.0.10",
                            "conditions": [{"type": "Ready", "status": "True"}],
                            "containerStatuses": [{"ready": True, "restartCount": 0, "state": {"running": {}}}],
                        },
                    }
                ]
            }
        if resource == "ingresses":
            return {
                "items": [
                    {
                        "metadata": {"namespace": "demo", "name": "frontend"},
                        "spec": {
                            "rules": [
                                {
                                    "http": {
                                        "paths": [
                                            {"backend": {"service": {"name": "frontend"}}},
                                        ]
                                    }
                                }
                            ]
                        },
                    }
                ]
            }
        return {"items": []}

    monkeypatch.setattr(topology_engine, "_get_json", fake_get_json)
    monkeypatch.setattr(topology_engine, "_prometheus_available", lambda: False)

    graph = topology_engine.build_live_topology(namespace="demo")
    animated_by_type = {edge["type"]: edge["animated"] for edge in graph["edges"]}

    assert animated_by_type["serves"] is True
    assert animated_by_type["endpoint"] is True
    assert animated_by_type["routes"] is True
    assert animated_by_type["owns"] is False
    assert graph["prometheus_traffic"] is False
    nodes = {node["id"]: node for node in graph["nodes"]}
    assert nodes["service:demo/frontend"]["app"] == "frontend-svc"
    assert nodes["workload:demo/frontend"]["app"] == "frontend-app"
    assert nodes["workload:demo/frontend"]["version"] == "v1"
    assert nodes["pod:demo/frontend-abc123"]["version"] == "v1"


def test_live_topology_uses_requested_prometheus_window(monkeypatch):
    queries = []

    monkeypatch.setattr(topology_engine, "_get_json", lambda args, timeout=15: {"items": []})
    monkeypatch.setattr(topology_engine, "_prometheus_available", lambda: True)

    def fake_instant(query):
        queries.append(query)
        if "istio_requests_total" in query and "response_code" not in query:
            return [
                {
                    "metric": {
                        "source_workload": "frontend",
                        "source_workload_namespace": "demo",
                        "destination_workload": "backend",
                        "destination_workload_namespace": "demo",
                    },
                    "value": [0, "2"],
                }
            ]
        return []

    monkeypatch.setattr(topology_engine, "_instant", fake_instant)

    graph = topology_engine.build_live_topology(traffic_window="1m")

    assert graph["prometheus_available"] is True
    assert graph["prometheus_traffic"] is True
    assert graph["traffic_window"] == "1m"
    assert graph["traffic_diagnostics"]["query_attempts"][0]["positive_series"] == 1
    assert any("[1m]" in query for query in queries)
    assert any(edge["type"] == "observed_traffic" and edge["animated"] for edge in graph["edges"])


def test_live_topology_builds_service_edge_when_destination_workload_is_unknown(monkeypatch):
    monkeypatch.setattr(topology_engine, "_get_json", lambda args, timeout=15: {"items": []})
    monkeypatch.setattr(topology_engine, "_prometheus_available", lambda: True)

    def fake_instant(query):
        if "istio_requests_total" in query and "response_code" not in query:
            return [
                {
                    "metric": {
                        "source_workload": "frontend",
                        "source_workload_namespace": "demo",
                        "destination_workload": "unknown",
                        "destination_workload_namespace": "demo",
                        "destination_service_name": "backend",
                        "destination_service_namespace": "demo",
                    },
                    "value": [0, "4"],
                }
            ]
        return []

    monkeypatch.setattr(topology_engine, "_instant", fake_instant)

    graph = topology_engine.build_live_topology(traffic_window="5m")

    assert graph["prometheus_traffic"] is True
    assert any(n["id"] == "service:demo/backend" for n in graph["nodes"])
    assert any(
        e["source"] == "workload:demo/frontend"
        and e["target"] == "service:demo/backend"
        and e["type"] == "observed_traffic"
        and e["rps"] == 4
        for e in graph["edges"]
    )


def test_prometheus_available_without_traffic_is_not_reported_as_live(monkeypatch):
    monkeypatch.setattr(topology_engine, "_get_json", lambda args, timeout=15: {"items": []})
    monkeypatch.setattr(topology_engine, "_prometheus_available", lambda: True)
    monkeypatch.setattr(topology_engine, "_instant", lambda query: [])

    graph = topology_engine.build_live_topology(traffic_window="5m")

    assert graph["prometheus_available"] is True
    assert graph["prometheus_traffic"] is False
    assert graph["traffic_status"] == "no_traffic"
    assert "no istio_requests_total traffic" in graph["traffic_message"]


def test_prometheus_available_falls_back_to_query_api(monkeypatch):
    fake_prometheus = types.SimpleNamespace(
        is_available=lambda: False,
        _instant=lambda query: [],
        PROMETHEUS_URL="http://prometheus.example",
    )
    monkeypatch.setitem(sys.modules, "prometheus_query", fake_prometheus)

    assert topology_engine._prometheus_available() is True
    assert topology_engine._prometheus_url() == "http://prometheus.example"


def test_timeseries_uses_hour_windows(monkeypatch):
    captured = {}

    monkeypatch.setattr(topology_engine, "_prometheus_available", lambda: True)

    def fake_range(query, start, end, step):
        captured["delta_seconds"] = round((end - start).total_seconds())
        captured["step"] = step
        return [{"values": [[0, "1"], [1, "2"]]}]

    monkeypatch.setattr(topology_engine, "_range", fake_range)

    result = topology_engine.build_timeseries("workload:demo/frontend", window="1h", step="1m")

    assert captured["delta_seconds"] == 3600
    assert captured["step"] == "1m"
    assert result["window"] == "1h"
    assert [p["v"] for p in result["points"]] == [1.0, 2.0]


if __name__ == "__main__":

    class _MonkeyPatch:
        _MISSING = object()

        def __init__(self):
            self._undo = []

        def setattr(self, obj, name, value):
            old = getattr(obj, name)
            self._undo.append(("attr", obj, name, old))
            setattr(obj, name, value)

        def setitem(self, mapping, key, value):
            old = mapping.get(key, self._MISSING)
            self._undo.append(("item", mapping, key, old))
            mapping[key] = value

        def undo(self):
            for kind, target, key, old in reversed(self._undo):
                if kind == "attr":
                    setattr(target, key, old)
                elif old is self._MISSING:
                    target.pop(key, None)
                else:
                    target[key] = old

    for name, test in [
        ("inferred paths animated without Prometheus", test_inferred_topology_paths_are_animated_without_prometheus),
        ("requested Prometheus window", test_live_topology_uses_requested_prometheus_window),
        (
            "unknown destination workload maps to service",
            test_live_topology_builds_service_edge_when_destination_workload_is_unknown,
        ),
        ("Prometheus without traffic is not live", test_prometheus_available_without_traffic_is_not_reported_as_live),
        ("Prometheus query API availability fallback", test_prometheus_available_falls_back_to_query_api),
        ("timeseries supports hour windows", test_timeseries_uses_hour_windows),
    ]:
        mp = _MonkeyPatch()
        try:
            test(mp)
            print(f"PASS {name}")
        finally:
            mp.undo()
