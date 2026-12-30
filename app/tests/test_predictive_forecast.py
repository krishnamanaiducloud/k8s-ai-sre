"""Read-only predictive forecast behavior with cached evidence."""

from pathlib import Path
import sys

APP = str(Path(__file__).resolve().parents[1])
if APP not in sys.path:
    sys.path.insert(0, APP)

from routers.rag import _forecast_from_evidence


def snapshot(score, confidence=84):
    return {"risk_score": score, "confidence_score": confidence, "executed_checks_count": 5}


def test_empty_or_unassessed_sources_never_imply_healthy():
    for history in ([], [snapshot(82), snapshot(0, 0)], [snapshot(62), {"risk_score": 0}]):
        result = _forecast_from_evidence(history, {}, [], 100)
        assert result["available"] is False
        assert result["overall_risk_score"] is result["confidence"] is None
        assert result["alerts_predicted_24h"] is result["trend_direction"] is None
        assert result["forecasts"] == result["recommended_actions"] == []


def test_measured_risk_preserves_zero_scores_and_requires_two_snapshots_for_trend():
    result = _forecast_from_evidence([snapshot(0)], {}, [], 100)
    assert result["overall_risk_score"] == 0
    assert result["trend_direction"] is None
    assert result["confidence"] == 0.84
    result = _forecast_from_evidence([snapshot(20), snapshot(62)], {}, [], 100)
    assert result["overall_risk_score"] == 0.62
    assert result["trend_direction"] == "degrading"
    assert result["next_refresh"] == 130


def test_projections_are_deterministic_quantities_not_probabilities():
    capacity = {
        "cluster": {
            "total_cpu_alloc_m": 1000,
            "cpu_req_pct": 30,
            "total_mem_alloc_mi": 0,
            "projections": {"30d": {"cpu_pct": 31.5, "mem_pct": 0}, "60d": {"cpu_pct": float("nan")}},
        }
    }
    workloads = [
        {
            "namespace": "qa",
            "workload": "worker",
            "current_cpu_m": 122,
            "forecast_cpu_m": [100, 95],
            "scale_recommendation": {"reason": "Check capacity"},
        },
        {"workload": "missing", "forecast_cpu_m": []},
    ]
    result = _forecast_from_evidence([], capacity, workloads, 100)
    assert result == _forecast_from_evidence([], capacity, workloads, 100)
    assert result["available"] and result["overall_risk_score"] is None
    assert [(row["value"], row["unit"], row["trend"]) for row in result["forecasts"]] == [
        (31.5, "%", "rising"),
        (95, "m", "falling"),
    ]
    assert all(row["probability"] is None for row in result["forecasts"])
    assert result["recommended_actions"] == ["qa/worker: Check capacity"]
