"""
pod_lifecycle_tracker.py  --  Track pod creation, restart, eviction, and termination history.

Provides a timeline view of pod lifecycle events within a namespace or cluster,
helping SRE teams understand churn patterns, noisy-neighbor effects, and
recurring instability windows.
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


def _parse_age(age_str: str) -> int:
    """Convert Kubernetes age like '3d14h' or '5m' into seconds (best effort)."""
    total = 0
    for match in re.finditer(r"(\d+)([dhms])", age_str):
        val, unit = int(match.group(1)), match.group(2)
        if unit == "d":
            total += val * 86400
        elif unit == "h":
            total += val * 3600
        elif unit == "m":
            total += val * 60
        else:
            total += val
    return total


def get_pod_events(namespace: str = "", limit: int = 100) -> List[Dict]:
    """Retrieve pod lifecycle events (Created, Killing, Pulled, Started, Evicted, etc.)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(
        f"kubectl get events {ns_flag} "
        f"--field-selector involvedObject.kind=Pod "
        f"--sort-by=.metadata.creationTimestamp "
        f"-o json"
    )
    if not raw:
        return []

    events = []
    try:
        data = json.loads(raw)
        for item in data.get("items", [])[-limit:]:
            events.append(
                {
                    "timestamp": item.get("lastTimestamp") or item.get("metadata", {}).get("creationTimestamp", ""),
                    "namespace": item.get("metadata", {}).get("namespace", ""),
                    "pod": item.get("involvedObject", {}).get("name", ""),
                    "reason": item.get("reason", ""),
                    "message": (item.get("message", "") or "")[:200],
                    "type": item.get("type", "Normal"),
                    "count": item.get("count", 1),
                }
            )
    except json.JSONDecodeError:
        pass

    return events


def get_restart_history(namespace: str = "") -> List[Dict]:
    """Identify pods with high restart counts and track the pattern."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    restarts = []
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            status = pod.get("status", {})
            for cs in status.get("containerStatuses", []):
                count = cs.get("restartCount", 0)
                if count > 0:
                    last_state = cs.get("lastState", {})
                    terminated = last_state.get("terminated", {})
                    restarts.append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "pod": meta.get("name", ""),
                            "container": cs.get("name", ""),
                            "restart_count": count,
                            "last_exit_code": terminated.get("exitCode"),
                            "last_reason": terminated.get("reason", ""),
                            "last_finished": terminated.get("finishedAt", ""),
                        }
                    )
    except json.JSONDecodeError:
        pass

    restarts.sort(key=lambda r: r["restart_count"], reverse=True)
    return restarts


def get_eviction_history(namespace: str = "") -> List[Dict]:
    """Find pods that have been evicted (usually due to resource pressure)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get events {ns_flag} --field-selector reason=Evicted -o json")
    if not raw:
        return []

    evictions = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            evictions.append(
                {
                    "timestamp": item.get("lastTimestamp") or item.get("metadata", {}).get("creationTimestamp", ""),
                    "namespace": item.get("metadata", {}).get("namespace", ""),
                    "pod": item.get("involvedObject", {}).get("name", ""),
                    "message": (item.get("message", "") or "")[:200],
                }
            )
    except json.JSONDecodeError:
        pass

    return evictions


def get_churn_rate(namespace: str = "") -> Dict:
    """Calculate pod churn rate—how frequently pods are being created and destroyed."""
    events = get_pod_events(namespace)

    created = sum(1 for e in events if e["reason"] in ("Created", "Started", "Scheduled"))
    killed = sum(1 for e in events if e["reason"] in ("Killing", "Evicted", "FailedKill"))
    pulled = sum(1 for e in events if e["reason"] in ("Pulled", "Pulling"))
    failed = sum(1 for e in events if e["type"] == "Warning")

    return {
        "total_events": len(events),
        "pods_created": created,
        "pods_killed": killed,
        "image_pulls": pulled,
        "warning_events": failed,
        "churn_indicator": "HIGH" if killed > 20 else "MODERATE" if killed > 5 else "LOW",
    }


def full_lifecycle_report(namespace: str = "") -> Dict:
    """Generate a comprehensive pod lifecycle report."""
    log.info("Building pod lifecycle report%s", f" for {namespace}" if namespace else "")

    restarts = get_restart_history(namespace)
    evictions = get_eviction_history(namespace)
    churn = get_churn_rate(namespace)

    top_restarters = restarts[:10]
    total_restarts = sum(r["restart_count"] for r in restarts)

    return {
        "churn": churn,
        "total_pods_with_restarts": len(restarts),
        "total_restart_count": total_restarts,
        "top_restarters": top_restarters,
        "eviction_count": len(evictions),
        "recent_evictions": evictions[:10],
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a human-readable pod lifecycle summary."""
    churn = report.get("churn", {})
    lines = [
        f"**Pod Lifecycle Report** ({report.get('scope', 'cluster')})\n",
        f"Churn Level: **{churn.get('churn_indicator', 'UNKNOWN')}**",
        f"Total Events: {churn.get('total_events', 0)}  |  "
        f"Created: {churn.get('pods_created', 0)}  |  "
        f"Killed: {churn.get('pods_killed', 0)}  |  "
        f"Warnings: {churn.get('warning_events', 0)}\n",
        f"Pods with Restarts: {report.get('total_pods_with_restarts', 0)}  "
        f"(total restart count: {report.get('total_restart_count', 0)})",
        f"Evictions: {report.get('eviction_count', 0)}\n",
    ]

    top = report.get("top_restarters", [])
    if top:
        lines.append("**Top Restarting Pods:**")
        for r in top:
            lines.append(
                f"- {r['namespace']}/{r['pod']} — container `{r['container']}`: "
                f"{r['restart_count']} restarts (exit code {r.get('last_exit_code', '?')}, "
                f"reason: {r.get('last_reason', 'unknown')})"
            )

    evictions = report.get("recent_evictions", [])
    if evictions:
        lines.append("\n**Recent Evictions:**")
        for e in evictions:
            lines.append(f"- {e['namespace']}/{e['pod']} at {e['timestamp']}: {e['message']}")

    return "\n".join(lines)
