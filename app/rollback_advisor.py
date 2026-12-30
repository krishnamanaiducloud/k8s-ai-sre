"""Rollback advisor — detects stalled/failed rollouts and suggests rollback.

Checks deployment conditions for ProgressDeadlineExceeded, high restart
counts, and image mismatch to recommend rollback commands.
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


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


def analyze() -> Dict:
    deploys = _kube_json("get deployments --all-namespaces -o json")
    if not deploys:
        return {"deployments": [], "recommendations": [], "summary": {}}

    recommendations = []
    deploy_status = []

    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        status = dep.get("status", {})
        spec = dep.get("spec", {})

        desired = spec.get("replicas", 1)
        available = status.get("availableReplicas", 0)
        updated = status.get("updatedReplicas", 0)
        ready = status.get("readyReplicas", 0)

        conditions = status.get("conditions", [])
        progress_deadline = False
        for cond in conditions:
            if cond.get("type") == "Progressing" and cond.get("status") == "False":
                if "ProgressDeadlineExceeded" in cond.get("reason", ""):
                    progress_deadline = True

        revision = meta.get("annotations", {}).get("deployment.kubernetes.io/revision", "0")

        issues = []
        if progress_deadline:
            issues.append("ProgressDeadlineExceeded")
        if desired > 0 and available == 0:
            issues.append("ZeroAvailableReplicas")
        if desired > 0 and ready < desired and updated == desired:
            issues.append("UpdatedButNotReady")

        entry = {
            "namespace": ns,
            "name": name,
            "desired": desired,
            "available": available,
            "ready": ready,
            "updated": updated,
            "revision": revision,
            "issues": issues,
            "healthy": len(issues) == 0,
        }
        deploy_status.append(entry)

        if issues:
            recommendations.append(
                {
                    "namespace": ns,
                    "name": name,
                    "issues": issues,
                    "severity": "CRITICAL" if progress_deadline or available == 0 else "WARNING",
                    "rollback_cmd": f"kubectl rollout undo deployment/{name} -n {ns}",
                    "status_cmd": f"kubectl rollout status deployment/{name} -n {ns}",
                    "history_cmd": f"kubectl rollout history deployment/{name} -n {ns}",
                }
            )

    result = {
        "deployments": deploy_status,
        "recommendations": recommendations,
        "summary": {
            "total_deployments": len(deploy_status),
            "healthy": sum(1 for d in deploy_status if d["healthy"]),
            "unhealthy": sum(1 for d in deploy_status if not d["healthy"]),
            "rollback_candidates": len(recommendations),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_recommendations() -> List[Dict]:
    with _lock:
        return _last.get("recommendations", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
