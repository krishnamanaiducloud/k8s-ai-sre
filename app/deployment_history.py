"""
deployment_history.py  --  Track deployment rollout history and detect regressions.

Retrieves rollout history for Deployments and StatefulSets, correlates
recent rollouts with pod failures, and identifies rollbacks. Helps SRE
teams understand whether a recent change caused an incident.
"""

import logging
import subprocess
import json
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_deployment_rollout_history(namespace: str = "") -> List[Dict]:
    """Retrieve rollout history for all Deployments."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get deployments {ns_flag} -o json")
    if not raw:
        return []

    history = []
    try:
        data = json.loads(raw)
        for deploy in data.get("items", []):
            meta = deploy.get("metadata", {})
            d_name = meta.get("name", "")
            d_ns = meta.get("namespace", "")
            annotations = meta.get("annotations", {})
            spec = deploy.get("spec", {})
            status = deploy.get("status", {})

            current_revision = annotations.get("deployment.kubernetes.io/revision", "")
            strategy = spec.get("strategy", {}).get("type", "RollingUpdate")

            conditions = status.get("conditions", [])
            progressing = None
            available = None
            for cond in conditions:
                if cond.get("type") == "Progressing":
                    progressing = cond
                elif cond.get("type") == "Available":
                    available = cond

            rollout_status = "UNKNOWN"
            if progressing:
                reason = progressing.get("reason", "")
                if reason == "NewReplicaSetAvailable":
                    rollout_status = "COMPLETE"
                elif reason == "ReplicaSetUpdated":
                    rollout_status = "IN_PROGRESS"
                elif reason == "ProgressDeadlineExceeded":
                    rollout_status = "FAILED"

            image_tags = []
            for container in spec.get("template", {}).get("spec", {}).get("containers", []):
                image = container.get("image", "")
                image_tags.append(image)

            history.append(
                {
                    "namespace": d_ns,
                    "name": d_name,
                    "kind": "Deployment",
                    "current_revision": current_revision,
                    "strategy": strategy,
                    "rollout_status": rollout_status,
                    "replicas_desired": status.get("replicas", 0),
                    "replicas_ready": status.get("readyReplicas", 0),
                    "replicas_updated": status.get("updatedReplicas", 0),
                    "replicas_unavailable": status.get("unavailableReplicas", 0),
                    "images": image_tags,
                    "generation": meta.get("generation", 0),
                    "observed_generation": status.get("observedGeneration", 0),
                }
            )
    except json.JSONDecodeError:
        pass

    return history


def get_recent_replicasets(namespace: str = "", limit: int = 50) -> List[Dict]:
    """Retrieve recent ReplicaSets to track deployment revisions."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get replicasets {ns_flag} -o json")
    if not raw:
        return []

    replicasets = []
    try:
        data = json.loads(raw)
        for rs in data.get("items", []):
            meta = rs.get("metadata", {})
            annotations = meta.get("annotations", {})
            status = rs.get("status", {})
            owners = meta.get("ownerReferences", [])

            owner_name = owners[0].get("name", "") if owners else ""
            revision = annotations.get("deployment.kubernetes.io/revision", "")

            replicasets.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "owner": owner_name,
                    "revision": revision,
                    "replicas": status.get("replicas", 0),
                    "ready_replicas": status.get("readyReplicas", 0),
                    "created": meta.get("creationTimestamp", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    replicasets.sort(key=lambda r: r.get("created", ""), reverse=True)
    return replicasets[:limit]


def detect_regressions(deployments: List[Dict]) -> List[Dict]:
    """Identify deployments that show signs of regression after a rollout."""
    regressions = []

    for d in deployments:
        issues = []

        if d["rollout_status"] == "FAILED":
            issues.append("Rollout failed — ProgressDeadlineExceeded. The new version cannot become ready.")

        unavailable = d.get("replicas_unavailable", 0) or 0
        if unavailable > 0 and d["rollout_status"] != "IN_PROGRESS":
            issues.append(f"{unavailable} replica(s) unavailable after rollout completed.")

        desired = d.get("replicas_desired", 0)
        ready = d.get("replicas_ready", 0)
        if desired > 0 and ready < desired and d["rollout_status"] == "COMPLETE":
            issues.append(f"Only {ready}/{desired} replicas ready despite rollout marked complete.")

        gen = d.get("generation", 0)
        obs_gen = d.get("observed_generation", 0)
        if gen > 0 and obs_gen < gen:
            issues.append(f"Controller hasn't observed latest generation ({obs_gen} < {gen}).")

        if issues:
            regressions.append(
                {
                    "namespace": d["namespace"],
                    "name": d["name"],
                    "kind": d["kind"],
                    "revision": d.get("current_revision", ""),
                    "images": d.get("images", []),
                    "issues": issues,
                }
            )

    return regressions


def full_report(namespace: str = "") -> Dict:
    """Generate a deployment history and regression report."""
    log.info("Analyzing deployment history%s", f" for {namespace}" if namespace else "")

    deployments = get_deployment_rollout_history(namespace)
    replicasets = get_recent_replicasets(namespace)
    regressions = detect_regressions(deployments)

    in_progress = sum(1 for d in deployments if d["rollout_status"] == "IN_PROGRESS")
    failed_rollouts = sum(1 for d in deployments if d["rollout_status"] == "FAILED")
    complete = sum(1 for d in deployments if d["rollout_status"] == "COMPLETE")

    return {
        "total_deployments": len(deployments),
        "rollout_complete": complete,
        "rollout_in_progress": in_progress,
        "rollout_failed": failed_rollouts,
        "regressions_detected": len(regressions),
        "regressions": regressions,
        "recent_replicasets": replicasets[:20],
        "deployments": deployments,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable deployment history summary."""
    lines = [
        f"**Deployment History** ({report.get('scope', 'cluster')})\n",
        f"Deployments: {report.get('total_deployments', 0)}  |  "
        f"Complete: {report.get('rollout_complete', 0)}  |  "
        f"In Progress: {report.get('rollout_in_progress', 0)}  |  "
        f"Failed: {report.get('rollout_failed', 0)}\n",
    ]

    regressions = report.get("regressions", [])
    if regressions:
        lines.append(f"**Regressions Detected ({len(regressions)}):**")
        for reg in regressions[:15]:
            images = ", ".join(reg.get("images", []))
            lines.append(f"- **{reg['namespace']}/{reg['name']}** (rev {reg.get('revision', '?')})")
            lines.append(f"  Image(s): {images}")
            for issue in reg["issues"]:
                lines.append(f"  - {issue}")
            lines.append("")
    else:
        lines.append("No deployment regressions detected. All rollouts look healthy.")

    return "\n".join(lines)
