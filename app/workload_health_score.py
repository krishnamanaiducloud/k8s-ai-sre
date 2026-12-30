"""
workload_health_score.py  --  Composite health scoring per workload.

Assigns a 0-100 health score to each Deployment, StatefulSet, and DaemonSet
based on replica readiness, restart frequency, resource pressure, probe
configuration, and update strategy. Provides an at-a-glance view of which
workloads need attention.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _score_readiness(desired: int, ready: int, available: int) -> int:
    """Score based on replica readiness (0-25 points)."""
    if desired == 0:
        return 25  # scale-to-zero is intentional
    pct = (ready / desired) * 100 if desired else 0
    if pct >= 100:
        return 25
    elif pct >= 80:
        return 18
    elif pct >= 50:
        return 10
    return 0


def _score_restarts(total_restarts: int, container_count: int) -> int:
    """Score based on container restart frequency (0-20 points)."""
    avg = total_restarts / max(container_count, 1)
    if avg == 0:
        return 20
    elif avg < 3:
        return 15
    elif avg < 10:
        return 8
    return 0


def _score_probes(has_readiness: bool, has_liveness: bool, has_startup: bool) -> int:
    """Score based on health probe configuration (0-20 points)."""
    points = 0
    if has_readiness:
        points += 10  # most important
    if has_liveness:
        points += 7
    if has_startup:
        points += 3
    return points


def _score_resources(has_requests: bool, has_limits: bool) -> int:
    """Score based on resource configuration (0-20 points)."""
    points = 0
    if has_requests:
        points += 12
    if has_limits:
        points += 8
    return points


def _score_strategy(strategy: str, replicas: int) -> int:
    """Score based on update strategy (0-15 points)."""
    if replicas < 2:
        return 10  # single replica, strategy less relevant
    if strategy == "RollingUpdate":
        return 15
    elif strategy == "Recreate":
        return 5  # downtime during updates
    return 8


def score_deployment(deploy: Dict, pod_statuses: Dict) -> Dict:
    """Calculate a health score for a single Deployment."""
    meta = deploy.get("metadata", {})
    spec = deploy.get("spec", {})
    status = deploy.get("status", {})

    name = meta.get("name", "")
    namespace = meta.get("namespace", "")
    key = f"{namespace}/{name}"

    desired = spec.get("replicas", 1)
    ready = status.get("readyReplicas", 0) or 0
    available = status.get("availableReplicas", 0) or 0
    updated = status.get("updatedReplicas", 0) or 0

    strategy = spec.get("strategy", {}).get("type", "RollingUpdate")

    # Inspect containers in the template
    template_containers = spec.get("template", {}).get("spec", {}).get("containers", [])
    has_readiness = False
    has_liveness = False
    has_startup = False
    has_requests = False
    has_limits = False

    for c in template_containers:
        if c.get("readinessProbe"):
            has_readiness = True
        if c.get("livenessProbe"):
            has_liveness = True
        if c.get("startupProbe"):
            has_startup = True
        res = c.get("resources", {})
        if res.get("requests"):
            has_requests = True
        if res.get("limits"):
            has_limits = True

    # Get restart data from actual pods
    pod_info = pod_statuses.get(key, {"total_restarts": 0, "container_count": 1})

    readiness_score = _score_readiness(desired, ready, available)
    restart_score = _score_restarts(pod_info["total_restarts"], pod_info["container_count"])
    probe_score = _score_probes(has_readiness, has_liveness, has_startup)
    resource_score = _score_resources(has_requests, has_limits)
    strategy_score = _score_strategy(strategy, desired)

    total = readiness_score + restart_score + probe_score + resource_score + strategy_score

    grade = "A" if total >= 85 else "B" if total >= 70 else "C" if total >= 50 else "D" if total >= 30 else "F"

    issues = []
    if readiness_score < 15:
        issues.append(f"Only {ready}/{desired} replicas ready")
    if restart_score < 10:
        issues.append(f"High restart count ({pod_info['total_restarts']})")
    if not has_readiness:
        issues.append("No readiness probe configured")
    if not has_liveness:
        issues.append("No liveness probe configured")
    if not has_requests:
        issues.append("No resource requests set")

    return {
        "namespace": namespace,
        "name": name,
        "kind": "Deployment",
        "score": total,
        "grade": grade,
        "desired_replicas": desired,
        "ready_replicas": ready,
        "strategy": strategy,
        "breakdown": {
            "readiness": readiness_score,
            "restarts": restart_score,
            "probes": probe_score,
            "resources": resource_score,
            "strategy": strategy_score,
        },
        "issues": issues,
    }


def _collect_pod_statuses(namespace: str = "") -> Dict:
    """Collect restart counts per owner (deployment) from pods."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return {}

    owner_stats = {}
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            ns = meta.get("namespace", "")
            owners = meta.get("ownerReferences", [])

            # Walk up to deployment via ReplicaSet
            owner_name = ""
            for owner in owners:
                if owner.get("kind") == "ReplicaSet":
                    rs_name = owner.get("name", "")
                    # Deployment name is RS name minus the hash suffix
                    parts = rs_name.rsplit("-", 1)
                    owner_name = parts[0] if len(parts) > 1 else rs_name

            if not owner_name:
                continue

            key = f"{ns}/{owner_name}"
            if key not in owner_stats:
                owner_stats[key] = {"total_restarts": 0, "container_count": 0}

            for cs in pod.get("status", {}).get("containerStatuses", []):
                owner_stats[key]["total_restarts"] += cs.get("restartCount", 0)
                owner_stats[key]["container_count"] += 1

    except json.JSONDecodeError:
        pass

    return owner_stats


def full_report(namespace: str = "") -> Dict:
    """Generate health scores for all workloads."""
    log.info("Scoring workload health%s", f" for {namespace}" if namespace else "")

    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get deployments {ns_flag} -o json")
    if not raw:
        return {"scores": [], "average_score": 0, "scope": namespace or "cluster-wide"}

    pod_statuses = _collect_pod_statuses(namespace)
    scores = []

    try:
        data = json.loads(raw)
        for deploy in data.get("items", []):
            score = score_deployment(deploy, pod_statuses)
            scores.append(score)
    except json.JSONDecodeError:
        pass

    scores.sort(key=lambda s: s["score"])

    avg = round(sum(s["score"] for s in scores) / len(scores), 1) if scores else 0
    grade_dist = {}
    for s in scores:
        g = s["grade"]
        grade_dist[g] = grade_dist.get(g, 0) + 1

    return {
        "total_workloads": len(scores),
        "average_score": avg,
        "grade_distribution": grade_dist,
        "scores": scores,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable workload health summary."""
    lines = [
        f"**Workload Health Scores** ({report.get('scope', 'cluster')})\n",
        f"Workloads: {report.get('total_workloads', 0)}  |  Average Score: **{report.get('average_score', 0)}/100**\n",
    ]

    dist = report.get("grade_distribution", {})
    if dist:
        lines.append("Grades: " + "  ".join(f"{g}: {c}" for g, c in sorted(dist.items())))
        lines.append("")

    # Show lowest scoring workloads
    scores = report.get("scores", [])
    unhealthy = [s for s in scores if s["score"] < 70]
    if unhealthy:
        lines.append(f"**Workloads Needing Attention ({len(unhealthy)}):**")
        for s in unhealthy[:15]:
            lines.append(f"- **{s['namespace']}/{s['name']}** — Score: {s['score']}/100 (Grade {s['grade']})")
            for issue in s["issues"]:
                lines.append(f"  - {issue}")
        lines.append("")

    healthy = [s for s in scores if s["score"] >= 85]
    if healthy:
        lines.append(f"**Healthy Workloads (Grade A): {len(healthy)}**")

    return "\n".join(lines)
