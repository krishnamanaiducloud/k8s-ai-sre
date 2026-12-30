"""
change_risk_scorer.py  --  Score deployment risk based on blast radius and history.

Evaluates how risky a pending or recent deployment change is by considering
the number of dependent services, historical failure rate, rollback frequency,
time of day, and whether the change targets a critical namespace.
"""

import logging
import subprocess
import json
import os
from datetime import datetime, timezone
from typing import Dict, List

log = logging.getLogger(__name__)

_CRITICAL_NAMESPACES = set(
    os.environ.get("CRITICAL_NAMESPACES", "production,prod,kube-system,istio-system,monitoring").split(",")
)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_deployment_info(name: str, namespace: str = "default") -> Dict:
    """Retrieve deployment details for risk scoring."""
    raw = _run(f"kubectl get deployment {name} -n {namespace} -o json")
    if not raw:
        return {}

    try:
        data = json.loads(raw)
        meta = data.get("metadata", {})
        spec = data.get("spec", {})
        status = data.get("status", {})

        return {
            "name": name,
            "namespace": namespace,
            "replicas": spec.get("replicas", 1),
            "ready_replicas": status.get("readyReplicas", 0) or 0,
            "strategy": spec.get("strategy", {}).get("type", "RollingUpdate"),
            "revision": meta.get("annotations", {}).get("deployment.kubernetes.io/revision", "0"),
            "labels": meta.get("labels", {}),
            "selector": spec.get("selector", {}).get("matchLabels", {}),
        }
    except json.JSONDecodeError:
        return {}


def count_dependent_services(namespace: str, selector: Dict) -> int:
    """Count Services that route to the deployment's pods."""
    raw = _run(f"kubectl get services -n {namespace} -o json")
    if not raw:
        return 0

    count = 0
    try:
        data = json.loads(raw)
        for svc in data.get("items", []):
            svc_selector = svc.get("spec", {}).get("selector", {})
            if svc_selector and all(selector.get(k) == v for k, v in svc_selector.items()):
                count += 1
    except json.JSONDecodeError:
        pass
    return count


def count_ingress_routes(namespace: str, service_name: str) -> int:
    """Count Ingress rules pointing to services backed by this deployment."""
    raw = _run(f"kubectl get ingress -n {namespace} -o json")
    if not raw:
        return 0

    count = 0
    try:
        data = json.loads(raw)
        for ing in data.get("items", []):
            for rule in ing.get("spec", {}).get("rules", []):
                for path in (rule.get("http") or {}).get("paths", []):
                    backend_svc = path.get("backend", {}).get("service", {}).get("name", "")
                    if backend_svc and service_name in backend_svc:
                        count += 1
    except json.JSONDecodeError:
        pass
    return count


def check_rollback_history(name: str, namespace: str) -> Dict:
    """Check if deployment has been rolled back recently."""
    raw = _run(f"kubectl get replicasets -n {namespace} -o json")
    if not raw:
        return {"total_revisions": 0, "potential_rollbacks": 0}

    revisions = []
    try:
        data = json.loads(raw)
        for rs in data.get("items", []):
            owners = rs.get("metadata", {}).get("ownerReferences", [])
            for owner in owners:
                if owner.get("name") == name:
                    rev = rs.get("metadata", {}).get("annotations", {}).get("deployment.kubernetes.io/revision", "0")
                    revisions.append(int(rev))
    except (json.JSONDecodeError, ValueError):
        pass

    revisions.sort()
    rollback_indicators = 0
    for i in range(1, len(revisions)):
        if revisions[i] - revisions[i - 1] > 1:
            rollback_indicators += 1

    return {
        "total_revisions": len(revisions),
        "potential_rollbacks": rollback_indicators,
    }


def score_change_risk(
    name: str,
    namespace: str = "default",
) -> Dict:
    """Calculate a risk score (0-100) for a deployment change."""
    log.info("Scoring change risk for %s/%s", namespace, name)

    deploy = get_deployment_info(name, namespace)
    if not deploy:
        return {"error": f"Deployment {namespace}/{name} not found", "risk_score": -1}

    risk = 0
    factors = []

    # Factor 1: Critical namespace (0-20)
    if namespace in _CRITICAL_NAMESPACES:
        risk += 20
        factors.append(
            {"factor": "critical_namespace", "points": 20, "reason": f"'{namespace}' is a critical namespace"}
        )

    # Factor 2: Replica count / blast radius (0-15)
    replicas = deploy.get("replicas", 1)
    if replicas >= 10:
        risk += 15
        factors.append(
            {"factor": "high_replica_count", "points": 15, "reason": f"{replicas} replicas — large blast radius"}
        )
    elif replicas >= 5:
        risk += 8
        factors.append({"factor": "medium_replica_count", "points": 8, "reason": f"{replicas} replicas"})

    # Factor 3: Dependent services (0-15)
    dep_count = count_dependent_services(namespace, deploy.get("selector", {}))
    if dep_count >= 3:
        risk += 15
        factors.append(
            {"factor": "many_dependents", "points": 15, "reason": f"{dep_count} services depend on this deployment"}
        )
    elif dep_count >= 1:
        risk += 5
        factors.append({"factor": "has_dependents", "points": 5, "reason": f"{dep_count} dependent service(s)"})

    # Factor 4: Rollback history (0-15)
    history = check_rollback_history(name, namespace)
    if history["potential_rollbacks"] >= 2:
        risk += 15
        factors.append(
            {
                "factor": "rollback_history",
                "points": 15,
                "reason": f"{history['potential_rollbacks']} potential rollbacks in history",
            }
        )
    elif history["potential_rollbacks"] == 1:
        risk += 8
        factors.append({"factor": "single_rollback", "points": 8, "reason": "1 potential rollback in history"})

    # Factor 5: Strategy (0-10)
    if deploy.get("strategy") == "Recreate":
        risk += 10
        factors.append(
            {"factor": "recreate_strategy", "points": 10, "reason": "Recreate strategy causes downtime during rollout"}
        )

    # Factor 6: Time of day (0-10)
    hour = datetime.now(timezone.utc).hour
    if hour >= 22 or hour <= 5:
        risk += 10
        factors.append(
            {"factor": "off_hours", "points": 10, "reason": "Deployment during off-hours (reduced staffing)"}
        )
    elif hour >= 16:
        risk += 5
        factors.append(
            {"factor": "late_afternoon", "points": 5, "reason": "Late in the day — less time to react if issues arise"}
        )

    # Factor 7: Currently unhealthy (0-15)
    ready = deploy.get("ready_replicas", 0)
    if replicas > 0 and ready < replicas:
        risk += 15
        factors.append(
            {
                "factor": "already_degraded",
                "points": 15,
                "reason": f"Only {ready}/{replicas} replicas ready — already degraded",
            }
        )

    risk_level = "LOW" if risk < 30 else "MEDIUM" if risk < 50 else "HIGH" if risk < 70 else "CRITICAL"

    return {
        "deployment": f"{namespace}/{name}",
        "risk_score": min(risk, 100),
        "risk_level": risk_level,
        "factors": factors,
        "deployment_info": deploy,
        "recommendations": _get_recommendations(risk_level, factors),
    }


def _get_recommendations(risk_level: str, factors: List[Dict]) -> List[str]:
    """Generate risk mitigation recommendations."""
    recs = []
    factor_names = {f["factor"] for f in factors}

    if risk_level in ("HIGH", "CRITICAL"):
        recs.append("Consider deploying during business hours with the full team available.")
        recs.append("Have a rollback plan ready: kubectl rollout undo deployment/<name>")

    if "critical_namespace" in factor_names:
        recs.append("Deploy to staging first and verify with integration tests.")

    if "recreate_strategy" in factor_names:
        recs.append("Switch to RollingUpdate strategy to avoid downtime.")

    if "already_degraded" in factor_names:
        recs.append("Fix current health issues before deploying a new version.")

    if "rollback_history" in factor_names:
        recs.append("Review past rollback root causes before proceeding.")

    if not recs:
        recs.append("Risk is low. Proceed with normal deployment procedures.")

    return recs


def build_summary(result: Dict) -> str:
    """Build a readable risk score summary."""
    if "error" in result:
        return f"**Error:** {result['error']}"

    lines = [
        f"**Change Risk Assessment: {result.get('deployment', '')}**\n",
        f"Risk Score: **{result.get('risk_score', 0)}/100** ({result.get('risk_level', 'UNKNOWN')})\n",
    ]

    factors = result.get("factors", [])
    if factors:
        lines.append("**Risk Factors:**")
        for f in factors:
            lines.append(f"- +{f['points']}pts: {f['reason']}")
        lines.append("")

    recs = result.get("recommendations", [])
    if recs:
        lines.append("**Recommendations:**")
        for r in recs:
            lines.append(f"- {r}")

    return "\n".join(lines)
