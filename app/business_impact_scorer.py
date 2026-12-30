"""Business Impact Scorer — revenue and user impact estimation.

Enterprise-grade feature that APM platforms charge premium for:
- Maps technical incidents to business KPIs
- Estimates user impact radius (affected users/requests)
- Revenue impact calculation based on service criticality
- Priority scoring that reflects business value, not just severity
- SLA breach risk assessment per incident
"""

import json
import logging
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# Configurable business metadata
_REVENUE_PER_HOUR = float(os.environ.get("BUSINESS_REVENUE_PER_HOUR", "10000"))
_USERS_TOTAL = int(os.environ.get("BUSINESS_TOTAL_USERS", "100000"))

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

# Service criticality tiers (configurable via labels/annotations)
_CRITICALITY_TIERS = {
    "tier-1": {"weight": 1.0, "sla": 99.99, "label": "Revenue-Critical"},
    "tier-2": {"weight": 0.7, "sla": 99.9, "label": "Customer-Facing"},
    "tier-3": {"weight": 0.4, "sla": 99.5, "label": "Internal Service"},
    "tier-4": {"weight": 0.1, "sla": 99.0, "label": "Batch/Background"},
}


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def _determine_criticality(labels: Dict, annotations: Dict, namespace: str) -> str:
    """Determine service tier from metadata."""
    # Check explicit tier label
    tier = labels.get("business.criticality", "") or annotations.get("business/criticality", "")
    if tier in _CRITICALITY_TIERS:
        return tier

    # Infer from namespace conventions
    if namespace in ("production", "prod", "frontend", "api-gateway", "payments"):
        return "tier-1"
    if namespace in ("backend", "services", "platform"):
        return "tier-2"
    if namespace in ("internal", "tools", "monitoring"):
        return "tier-3"
    return "tier-4"


def _estimate_user_impact(deployment_replicas: int, total_replicas: int, available_replicas: int, tier: str) -> Dict:
    """Estimate user impact based on capacity degradation."""
    if total_replicas == 0:
        return {"affected_users": 0, "impact_pct": 0}

    unavailable_pct = max(0, (total_replicas - available_replicas) / total_replicas * 100)
    tier_weight = _CRITICALITY_TIERS.get(tier, {}).get("weight", 0.1)

    # Users affected proportional to capacity loss and tier weight
    affected_users = int(_USERS_TOTAL * (unavailable_pct / 100) * tier_weight)
    return {
        "affected_users": affected_users,
        "impact_pct": round(unavailable_pct * tier_weight, 1),
        "capacity_loss_pct": round(unavailable_pct, 1),
    }


def _estimate_revenue_impact(user_impact: Dict, duration_hours: float, tier: str) -> Dict:
    """Estimate revenue impact in dollars."""
    tier_weight = _CRITICALITY_TIERS.get(tier, {}).get("weight", 0.1)
    hourly_impact = _REVENUE_PER_HOUR * (user_impact["impact_pct"] / 100)
    total_impact = hourly_impact * duration_hours

    return {
        "hourly_impact_usd": round(hourly_impact, 2),
        "total_impact_usd": round(total_impact, 2),
        "at_risk_per_hour_usd": round(_REVENUE_PER_HOUR * tier_weight, 2),
    }


def analyze() -> Dict:
    deploys = _kube_json("get deployments --all-namespaces -o json")
    pods = _kube_json("get pods --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces --field-selector type=Warning -o json")

    if not deploys:
        return {"impact_report": [], "summary": {}}

    now = datetime.now(timezone.utc)
    impact_report = []

    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        labels = meta.get("labels", {})
        annotations = meta.get("annotations", {})
        status = dep.get("status", {})
        spec = dep.get("spec", {})

        desired = spec.get("replicas", 1)
        available = status.get("availableReplicas", 0)
        ready = status.get("readyReplicas", 0)
        unavailable = status.get("unavailableReplicas", 0)

        # Only report degraded services
        if available >= desired and not unavailable:
            continue

        tier = _determine_criticality(labels, annotations, ns)
        user_impact = _estimate_user_impact(desired, desired, available, tier)

        # Estimate duration from conditions
        duration_hours = 0.5  # Default assumption
        for cond in status.get("conditions", []):
            if cond.get("type") == "Available" and cond.get("status") == "False":
                try:
                    ltt = datetime.fromisoformat(cond["lastTransitionTime"].replace("Z", "+00:00"))
                    duration_hours = max((now - ltt).total_seconds() / 3600, 0.01)
                except (ValueError, TypeError, KeyError):
                    pass

        revenue_impact = _estimate_revenue_impact(user_impact, duration_hours, tier)

        # SLA breach risk
        sla_target = _CRITICALITY_TIERS.get(tier, {}).get("sla", 99.0)
        current_availability = available / max(desired, 1) * 100
        sla_at_risk = current_availability < sla_target

        # Business priority score (0-100)
        biz_priority = round(
            _CRITICALITY_TIERS.get(tier, {}).get("weight", 0.1) * 40
            + user_impact["impact_pct"] * 0.3
            + min(revenue_impact["total_impact_usd"] / _REVENUE_PER_HOUR * 30, 30),
            0,
        )

        impact_report.append(
            {
                "namespace": ns,
                "service": name,
                "criticality_tier": tier,
                "tier_label": _CRITICALITY_TIERS.get(tier, {}).get("label", "Unknown"),
                "desired_replicas": desired,
                "available_replicas": available,
                "user_impact": user_impact,
                "revenue_impact": revenue_impact,
                "duration_hours": round(duration_hours, 2),
                "sla_target": sla_target,
                "current_availability_pct": round(current_availability, 2),
                "sla_at_risk": sla_at_risk,
                "business_priority": biz_priority,
                "recommended_action": _recommend_action(tier, user_impact, duration_hours),
            }
        )

    impact_report.sort(key=lambda r: -r["business_priority"])

    # Aggregate totals
    total_revenue_at_risk = sum(r["revenue_impact"]["total_impact_usd"] for r in impact_report)
    total_users_affected = sum(r["user_impact"]["affected_users"] for r in impact_report)

    result = {
        "impact_report": impact_report[:20],
        "aggregates": {
            "total_revenue_at_risk_usd": round(total_revenue_at_risk, 2),
            "total_users_affected": total_users_affected,
            "services_degraded": len(impact_report),
            "sla_breaches": sum(1 for r in impact_report if r["sla_at_risk"]),
            "tier1_affected": sum(1 for r in impact_report if r["criticality_tier"] == "tier-1"),
        },
        "chart_data": {
            "chart_type": "impact_matrix",
            "x_axis": "user_impact",
            "y_axis": "revenue_impact",
            "bubble_size": "business_priority",
        },
        "summary": {
            "degraded_services": len(impact_report),
            "total_revenue_risk_usd": round(total_revenue_at_risk, 2),
            "total_users_at_risk": total_users_affected,
            "critical_sla_breaches": sum(
                1 for r in impact_report if r["sla_at_risk"] and r["criticality_tier"] == "tier-1"
            ),
            "highest_priority_service": impact_report[0]["service"] if impact_report else "",
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _recommend_action(tier: str, user_impact: Dict, duration_hours: float) -> str:
    if tier == "tier-1" and duration_hours > 0.25:
        return "IMMEDIATE: Page on-call, escalate to incident commander"
    if tier == "tier-1":
        return "URGENT: Auto-scale or rollback within 5 minutes"
    if user_impact["affected_users"] > 1000:
        return "HIGH: Scale up replicas and investigate root cause"
    if tier == "tier-2":
        return "Investigate and remediate within 30 minutes"
    return "Monitor — low business impact"


def get_impact_report() -> List[Dict]:
    with _lock:
        return _last.get("impact_report", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
