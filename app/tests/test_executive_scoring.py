from __future__ import annotations

import os
import sys


_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import executive_scoring


CURRENT_METRICS = {
    "incidents": 43,
    "crashloops": 42,
    "oomkilled": 0,
    "shadows": 18,
    "failed_applies": 0,
    "hpa_at_max": 0,
    "unsigned_images": 0,
    "eol_images": 0,
    "rbac_critical": 0,
    "rbac_overprivileged": 0,
    "policy_violations": 0,
    "compliance_failures": 0,
    "netpol_unprotected": 0,
    "cpu_used_pct": 0.5,
    "mem_used_pct": 22.5,
    "nodes": 2,
    "nodes_not_ready": 0,
}


def test_current_cluster_metrics_do_not_average_away_reliability_failure():
    scored = executive_scoring.buildExecutiveScoring(CURRENT_METRICS, None, "2026-05-16T14:46:19Z")

    assert scored["domain_scores"]["reliability"]["score"] == 0
    assert scored["domain_scores"]["security"]["score"] == 100
    assert scored["domain_scores"]["capacity"]["score"] == 100
    assert scored["domain_scores"]["compliance"]["score"] == 100
    assert scored["domain_scores"]["supply_chain"]["score"] == 100

    assert scored["composite"]["status"] != "Good"
    assert scored["composite"]["status"] in {"Degraded", "Poor", "Critical"}
    assert any("Reliability" in cap for cap in scored["composite"]["hard_caps"])

    assert scored["risk"]["status"] in {"High", "Critical"}
    assert scored["risk"]["status"] == "Critical"
    assert scored["risk"]["score"] >= 75


def test_top_risks_are_sre_categories_not_low_capacity_noise():
    scored = executive_scoring.buildExecutiveScoring(CURRENT_METRICS, None, "2026-05-16T14:46:19Z")
    rows = scored["top_risks"]
    categories = [row["category"] for row in rows]

    assert "Reliability degradation" in categories
    assert "CrashLoopBackOff workloads" in categories
    assert "Shadow deployments / GitOps drift" in categories
    assert "Capacity pressure" not in categories
    assert all("CPU" not in row["category"] for row in rows)
    assert all("Memory" not in row["category"] for row in rows)


def test_capacity_rca_marks_low_usage_and_healthy_nodes_not_capacity_related():
    rca = executive_scoring.buildCapacityRcaSignal(CURRENT_METRICS)

    assert rca["status"] == "Not capacity-related"
    assert "CPU usage: 0.5%" in rca["evidence"]
    assert "Memory usage: 22.5%" in rca["evidence"]
    assert "Nodes ready: 2/2" in rca["evidence"]
    assert "unlikely" in rca["conclusion"]


def test_trend_explanation_attributes_risk_increase_to_reliability():
    previous = {
        "ts": "2026-05-16T14:45:51Z",
        "risk_score": 20,
        "metrics": {**CURRENT_METRICS, "incidents": 3, "crashloops": 0},
    }
    scored = executive_scoring.buildExecutiveScoring(CURRENT_METRICS, previous, "2026-05-16T14:46:19Z")
    explanation = scored["trend_explanation"]

    assert explanation["change"] > 0
    assert any(m["metric"] == "incidents" and m["from"] == 3 and m["to"] == 43 for m in explanation["changed_metrics"])
    assert any(m["metric"] == "crashloops" and m["from"] == 0 and m["to"] == 42 for m in explanation["changed_metrics"])
    assert any(m["metric"] == "shadows" and m["value"] == 18 for m in explanation["unchanged_risks"])
    assert "reliability degradation" in explanation["conclusion"]
