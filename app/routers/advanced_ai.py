"""Advanced AI router — self-healing, autonomous RCA, predictive cost.

Each capability is gated by an environment toggle (see feature_toggles.py) so
operators can turn individual features on or off without code changes.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException

import feature_toggles

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/advanced", tags=["advanced-ai"])


# -----------------------------------------------------------------------------
# Shared helpers
# -----------------------------------------------------------------------------


def _disabled(feature: str) -> None:
    raise HTTPException(
        status_code=403,
        detail=f"Advanced feature '{feature}' is disabled. Set the corresponding ENABLE_* env var to turn it on.",
    )


def _field(payload: dict[str, Any], key: str, default: str = "") -> str:
    value = payload.get(key, default)
    if not isinstance(value, str) or len(value) > 4096:
        raise HTTPException(status_code=400, detail=f"Invalid {key}")
    return value.strip()


def _self_healing_workflow(payload: dict[str, Any]) -> dict[str, Any]:
    """Propose scoped actions. Actual changes use the existing approval workflow."""
    problem = _field(payload, "problem", payload.get("description", ""))
    namespace = _field(payload, "namespace", "default") or "default"
    dry_run = payload.get("dry_run", True)
    if not isinstance(dry_run, bool):
        raise HTTPException(status_code=400, detail="dry_run must be a boolean")
    try:
        import auto_remediation_engine

        report = auto_remediation_engine.analyze()
        plan = [
            action
            for action in report.get("actions", [])
            if action.get("namespace") == namespace
            and (
                not problem
                or any(
                    str(action.get(key) or "").casefold() in problem.casefold()
                    for key in ("problem_type", "target")
                    if action.get(key)
                )
            )
        ]
        status = "planned" if dry_run else "approval_required"
        if not plan:
            status = "no_matching_actions" if report.get("summary") else "insufficient_data"
        return {
            "status": status,
            "dry_run": dry_run,
            "problem": problem,
            "namespace": namespace,
            "analysis": {"analyzed_at": report.get("analyzed_at"), "matching_actions": len(plan)},
            "remediation_plan": plan,
            "actions_taken": 0,
            "results": [],
            "next_step": "Review proposed actions in Remediation before execution."
            if plan
            else "Check the namespace, problem type and cluster events.",
        }

    except Exception as exc:
        log.warning("self-healing workflow error: %s", exc, exc_info=True)
        return {
            "status": "error",
            "problem": problem,
            "error": str(exc),
            "note": "Self-healing engine could not complete; manual review required.",
        }


@router.post("/self-healing")
def self_healing(payload: dict[str, Any]) -> dict[str, Any]:
    if not feature_toggles.ENABLE_SELF_HEALING:
        _disabled("self-healing")
    return _self_healing_workflow(payload)


# -----------------------------------------------------------------------------
# Autonomous RCA
# -----------------------------------------------------------------------------


def _autonomous_rca_workflow(payload: dict[str, Any]) -> dict[str, Any]:
    """Return evidence from the unified incident timeline, with explicit confidence."""
    query = _field(payload, "query", payload.get("incident", ""))
    namespace = _field(payload, "namespace")
    resource = _field(payload, "resource")
    try:
        import unified_timeline

        view = unified_timeline.build_unified_timeline(namespace=namespace, limit=250)

        def matches(entity):
            key = str(entity or "")
            return (not namespace or key.startswith(namespace + "/")) and (
                not resource or key == resource or key.endswith("/" + resource)
            )

        timeline = [row for row in view.timeline if matches(row.get("entity"))]
        hypotheses = [
            row
            for row in view.hypotheses
            if matches(row.get("root_entity")) or any(matches(item) for item in row.get("related_entities", []))
        ]
        best = max(hypotheses, key=lambda row: row.get("confidence", 0), default={})
        confidence = best.get("confidence", 0)
        supported = confidence >= 0.5
        return {
            "status": "complete" if supported else "insufficient_evidence",
            "query": query,
            "namespace": namespace,
            "resource": resource,
            "evidence_summary": {
                "events": len(timeline),
                "hypotheses": len(hypotheses),
                "sources": sorted({row.get("source", "") for row in timeline}),
            },
            "correlations": hypotheses,
            "timeline": timeline,
            "root_cause": (best.get("title") or best.get("pattern") or "unknown") if supported else "unknown",
            "confidence": confidence,
            "recommended_actions": best.get("recommended_actions", []) if supported else [],
        }

    except Exception as exc:
        log.warning("autonomous RCA workflow error: %s", exc, exc_info=True)
        return {
            "status": "error",
            "query": query,
            "error": str(exc),
            "note": "Autonomous RCA could not complete; manual investigation required.",
        }


@router.post("/autonomous-rca")
def autonomous_rca(payload: dict[str, Any]) -> dict[str, Any]:
    if not feature_toggles.ENABLE_AUTONOMOUS_RCA:
        _disabled("autonomous-rca")
    return _autonomous_rca_workflow(payload)


# -----------------------------------------------------------------------------
# Predictive cost optimization
# -----------------------------------------------------------------------------


def _predictive_cost_workflow(payload: dict[str, Any]) -> dict[str, Any]:
    """Project current hourly spend over a bounded horizon and report pod savings once."""
    namespace = _field(payload, "namespace")
    horizon = payload.get("horizon_days", 30)
    if isinstance(horizon, str) and horizon.isascii() and horizon.isdigit() and len(horizon) <= 3:
        horizon = int(horizon)
    if type(horizon) is not int or not 1 <= horizon <= 365:
        raise HTTPException(status_code=400, detail="horizon_days must be an integer from 1 through 365")
    try:
        import finops

        def in_scope(row):
            return not namespace or row.get("namespace") == namespace

        if namespace:
            current = next((row for row in finops.namespace_costs() if in_scope(row)), {})
            hourly = current.get("cost_per_hour")
        else:
            current = finops.cluster_cost_summary()
            hourly = current.get("total_cost_per_hour") if current.get("total_nodes") else None
        if hourly is None:
            return {
                "status": "insufficient_data",
                "namespace": namespace,
                "horizon_days": horizon,
                "current_cost_summary": current,
                "predicted_cost_trend": {},
                "projected_savings": None,
                "optimization_opportunities": [],
                "right_sizing_recommendations": [],
            }
        sizing = finops.get_rightsize_recommendations()
        pods = [row for row in sizing.get("pod_recommendations", []) if in_scope(row)]
        opportunities = [row for row in sizing.get("ns_recommendations", []) if in_scope(row)]
        return {
            "status": "complete",
            "namespace": namespace,
            "horizon_days": horizon,
            "current_cost_summary": current,
            "predicted_cost_trend": {
                "method": "constant_hourly_rate",
                "currency": "USD",
                "estimated_cost": round(hourly * 24 * horizon, 2),
            },
            "optimization_opportunities": opportunities,
            "right_sizing_recommendations": pods,
            "projected_savings": round(sum(row.get("cost_save_month", 0) or 0 for row in pods), 2),
            "savings_basis": "monthly USD from listed pod recommendations only",
        }

    except Exception as exc:
        log.warning("predictive cost workflow error: %s", exc, exc_info=True)
        return {
            "status": "error",
            "namespace": namespace,
            "error": str(exc),
            "note": "Predictive cost engine could not complete; check FinOps data availability.",
        }


@router.post("/predictive-cost")
def predictive_cost(payload: dict[str, Any]) -> dict[str, Any]:
    if not feature_toggles.ENABLE_PREDICTIVE_COST:
        _disabled("predictive-cost")
    return _predictive_cost_workflow(payload)


# -----------------------------------------------------------------------------
# Toggle status endpoint
# -----------------------------------------------------------------------------


@router.get("/toggles")
def toggles_status() -> dict[str, Any]:
    return {
        "toggles": feature_toggles.advanced_features_status(),
        "env_keys": ["ENABLE_SELF_HEALING", "ENABLE_AUTONOMOUS_RCA", "ENABLE_PREDICTIVE_COST"],
    }
