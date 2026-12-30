from __future__ import annotations

import os
import sys
import types


_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import executive_dashboard


def test_generate_report_returns_unknown_fallback_when_scoring_fails(monkeypatch):
    def fail_build_report():
        raise RuntimeError("simulated scoring failure")

    monkeypatch.setattr(executive_dashboard.evidence_scoring, "build_report", fail_build_report)
    monkeypatch.setattr(executive_dashboard.evidence_scoring, "get_trend", lambda *args, **kwargs: [])

    report = executive_dashboard.generate_report()

    assert report["backend_status"] == "ERROR"
    assert report["evidence_available"] is False
    assert report["confidence"] == 0
    assert report["cluster_risk_score"] == 100
    assert report["risk_score"] == 100
    assert report["missing_checks"][0]["status"] == "UNKNOWN"
    assert set(report["domain_scores"]) == {
        "reliability",
        "capacity",
        "security",
        "compliance",
        "supply_chain",
        "operations",
    }
    assert all(domain["status"] == "UNKNOWN" for domain in report["domain_scores"].values())


def test_live_cluster_snapshot_populates_namespaces_and_capacity(monkeypatch):
    def run_json(args, timeout=30):
        if args[:2] == ["get", "pods"]:
            return {
                "items": [
                    {
                        "metadata": {"namespace": "default", "name": "api-1"},
                        "status": {
                            "phase": "Running",
                            "containerStatuses": [{"state": {"waiting": {"reason": "CrashLoopBackOff"}}}],
                        },
                    },
                    {
                        "metadata": {"namespace": "kube-system", "name": "coredns-1"},
                        "status": {"phase": "Running", "containerStatuses": []},
                    },
                ]
            }
        if args[:2] == ["get", "nodes"]:
            return {
                "items": [
                    {"status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                    {"status": {"conditions": [{"type": "Ready", "status": "False"}]}},
                ]
            }
        return None

    def run_text(args, timeout=15, max_output=None):
        if args[:2] == ["top", "nodes"]:
            return "node-a 100m 5% 1000Mi 20%\nnode-b 200m 10% 2000Mi 40%"
        return ""

    fake_kubectl = types.SimpleNamespace(run_json=run_json, run_text=run_text)
    monkeypatch.setitem(sys.modules, "kubectl_tool", fake_kubectl)

    report = {"summary_stats": {}, "by_namespace": {}}
    executive_dashboard._merge_live_cluster_snapshot(report)

    assert report["summary_stats"]["pods"] == 2
    assert report["summary_stats"]["nodes"] == 2
    assert report["summary_stats"]["nodes_not_ready"] == 1
    assert report["summary_stats"]["crashloops"] == 1
    assert report["summary_stats"]["incidents"] == 1
    assert report["summary_stats"]["cpu_used_pct"] == 7.5
    assert report["summary_stats"]["mem_used_pct"] == 30.0
    assert report["by_namespace"]["default"]["crashloops"] == 1
    assert report["by_namespace"]["kube-system"]["incidents"] == 0
