from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import right_sizing


def test_kube_availability_uses_the_pod_context_and_a_process_timeout(monkeypatch):
    calls = []

    def query(args, timeout):
        calls.append((args, timeout))
        return '{"gitVersion":"v1.37.0"}'

    monkeypatch.setattr(right_sizing, "_kubectl", query)
    assert right_sizing.kube_available()
    assert calls == [(["get", "--raw=/version"], 12)]


def test_kube_availability_falls_back_if_version_is_restricted(monkeypatch):
    monkeypatch.setattr(right_sizing, "_kubectl", lambda args, timeout: "")
    monkeypatch.setattr(right_sizing, "_kubectl_json", lambda args, timeout: {"items": []})
    assert right_sizing.kube_available()
    monkeypatch.setattr(right_sizing, "_kubectl_json", lambda args, timeout: None)
    assert not right_sizing.kube_available()


def test_prometheus_subquery_wraps_aggregate_expression(monkeypatch):
    seen = []

    class FakeProm:
        @staticmethod
        def _instant(promql):
            seen.append(promql)
            return []

    monkeypatch.setattr(right_sizing, "_prom", FakeProm)

    result = right_sizing._prom_quantile(
        'sum by (namespace,pod,container) (rate(container_cpu_usage_seconds_total{container!=""}[5m]))',
        0.9,
        "2d",
        "10m",
    )

    assert result == {}
    assert seen
    assert seen[0].startswith("quantile_over_time(0.9, (sum by ")
    assert seen[0].endswith(")[2d:10m])")


def test_container_exclude_list_is_honored(monkeypatch):
    monkeypatch.setattr(right_sizing, "EXCLUDE_CONTAINERS", {"istio-proxy"})

    containers = right_sizing._containers_from_spec(
        {
            "containers": [
                {"name": "app", "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}}},
                {"name": "istio-proxy", "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}}},
            ]
        }
    )

    assert [c["name"] for c in containers] == ["app"]


def test_metrics_server_fallback_builds_vpa_shaped_recommendation(monkeypatch):
    controller = {
        "namespace": "prod",
        "kind": "Deployment",
        "name": "api",
        "replicas": 2,
        "labels": {},
        "match_labels": {"app": "api"},
        "containers": [
            {
                "name": "app",
                "cpu_request": "500m",
                "cpu_limit": "1",
                "mem_request": "512Mi",
                "mem_limit": "1Gi",
                "cpu_request_m": 500.0,
                "cpu_limit_m": 1000.0,
                "mem_request_mi": 512.0,
                "mem_limit_mi": 1024.0,
            }
        ],
    }

    monkeypatch.setattr(
        right_sizing, "discover_controllers", lambda *args, **kwargs: {("prod", "Deployment", "api"): controller}
    )
    monkeypatch.setattr(
        right_sizing, "build_pod_owner_index", lambda namespace="": {("prod", "api-7f9d"): ("Deployment", "api")}
    )
    monkeypatch.setattr(right_sizing, "prometheus_available", lambda: False)
    monkeypatch.setattr(
        right_sizing, "fetch_live_usage", lambda namespace="": {("prod", "api-7f9d"): {"cpu_m": 100.0, "mem_mi": 200.0}}
    )

    result = right_sizing.summary(namespace="prod")
    workload = result["namespaces"][0]["workloads"][0]
    container = workload["containers"][0]

    assert result["meta"]["source"] == "metrics-server"
    assert result["totals"]["analyzed"] == 1
    assert workload["verdict"] == "over_provisioned"
    assert container["recommendation"]["target"]["cpu"] == "375m"
    assert container["recommendation"]["target"]["memory"] == "384Mi"
    assert container["recommendation"]["production"]["requests"]["cpu"] == container["recommendation"]["target"]["cpu"]
    assert (
        container["recommendation"]["production"]["requests"]["memory"]
        == container["recommendation"]["target"]["memory"]
    )
    assert container["recommendation"]["policy"]["mode"] == "production_safe"
    assert container["recommendation"]["guaranteed"]["requests"] == container["recommendation"]["guaranteed"]["limits"]
    assert "kubectl set resources deployment/api -n prod" in container["kubectl"]
    assert result["totals"]["cpu_save_m"] > 0


def test_production_policy_caps_aggressive_downsize(monkeypatch=None):
    rec = right_sizing._build_recommendation(
        {"lower_m": 4.0, "target_m": 8.0, "upper_m": 10.0},
        {"lower_mi": 35.0, "target_mi": 60.0, "upper_mi": 70.0},
        1,
        "prometheus",
        current_cpu_request_m=500.0,
        current_mem_request_mi=2048.0,
    )

    assert rec["target"]["cpu"] == "250m"
    assert rec["target"]["memory"] == "1Gi"
    assert rec["policy"]["adjusted"] is True
    assert "cpu_downsize_capped" in rec["policy"]["notes"]
    assert "memory_downsize_capped" in rec["policy"]["notes"]


def test_missing_cpu_series_preserves_production_floor(monkeypatch=None):
    rec = right_sizing._build_recommendation(
        {"lower_m": 0.0, "target_m": 0.0, "upper_m": 0.0},
        {"lower_mi": 40.0, "target_mi": 60.0, "upper_mi": 70.0},
        1,
        "prometheus",
        current_cpu_request_m=200.0,
        current_mem_request_mi=256.0,
    )

    assert rec["target"]["cpu"] == "200m"
    assert rec["target"]["memory"] == "128Mi"
    assert "cpu_preserved_no_data" in rec["policy"]["notes"]


class _MiniMonkeyPatch:
    def __init__(self):
        self._undo = []

    def setattr(self, obj, name, value):
        old = getattr(obj, name)
        self._undo.append((obj, name, old))
        setattr(obj, name, value)

    def undo(self):
        for obj, name, old in reversed(self._undo):
            setattr(obj, name, old)


if __name__ == "__main__":
    tests = [
        test_kube_availability_uses_the_pod_context_and_a_process_timeout,
        test_kube_availability_falls_back_if_version_is_restricted,
        test_prometheus_subquery_wraps_aggregate_expression,
        test_container_exclude_list_is_honored,
        test_metrics_server_fallback_builds_vpa_shaped_recommendation,
        test_production_policy_caps_aggressive_downsize,
        test_missing_cpu_series_preserves_production_floor,
    ]
    for test in tests:
        mp = _MiniMonkeyPatch()
        try:
            test(mp)
        finally:
            mp.undo()
    print(f"OK: {len(tests)} right-sizing tests passed")
