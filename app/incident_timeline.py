"""
incident_timeline.py  --  Automated incident timeline construction.

Correlates events, pod state changes, deployments, and scaling actions into
a unified chronological timeline that helps SRE teams reconstruct what
happened during an incident without manually trawling through logs and events.
"""

import logging
import subprocess
import json
import re
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _parse_ts(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        clean = ts.rstrip("Z") + "+00:00" if ts.endswith("Z") else ts
        return datetime.fromisoformat(clean)
    except ValueError:
        return None


def collect_events(namespace: str = "", lookback_minutes: int = 60) -> List[Dict]:
    """Collect cluster events as timeline entries."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get events {ns_flag} --sort-by=.metadata.creationTimestamp -o json")
    if not raw:
        return []

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    entries = []

    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            ts = _parse_ts(item.get("lastTimestamp") or item.get("metadata", {}).get("creationTimestamp", ""))
            if not ts or ts < cutoff:
                continue

            involved = item.get("involvedObject", {})
            entries.append(
                {
                    "timestamp": ts.isoformat(),
                    "sort_key": ts.timestamp(),
                    "source": "event",
                    "category": _categorize_event(item.get("reason", "")),
                    "severity": "warning" if item.get("type") == "Warning" else "info",
                    "namespace": item.get("metadata", {}).get("namespace", ""),
                    "resource": f"{involved.get('kind', '')}/{involved.get('name', '')}",
                    "reason": item.get("reason", ""),
                    "message": (item.get("message", "") or "")[:200],
                    "count": item.get("count", 1),
                }
            )
    except json.JSONDecodeError:
        pass

    return entries


def _categorize_event(reason: str) -> str:
    """Categorize an event reason into a timeline category."""
    scheduling = {"Scheduled", "FailedScheduling", "Preempting"}
    image = {"Pulling", "Pulled", "Failed", "BackOff", "ErrImagePull"}
    lifecycle = {"Created", "Started", "Killing", "Evicted"}
    health = {"Unhealthy", "ProbeError"}
    scaling = {"SuccessfulRescale", "ScalingReplicaSet"}

    if reason in scheduling:
        return "scheduling"
    if reason in image:
        return "image"
    if reason in lifecycle:
        return "lifecycle"
    if reason in health:
        return "health"
    if reason in scaling:
        return "scaling"
    return "other"


def collect_deployment_changes(namespace: str = "", lookback_minutes: int = 60) -> List[Dict]:
    """Detect recent deployment rollouts and scale changes."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get replicasets {ns_flag} -o json")
    if not raw:
        return []

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    entries = []

    try:
        data = json.loads(raw)
        for rs in data.get("items", []):
            meta = rs.get("metadata", {})
            created = _parse_ts(meta.get("creationTimestamp", ""))
            if not created or created < cutoff:
                continue

            owners = meta.get("ownerReferences", [])
            owner = owners[0].get("name", "") if owners else ""
            revision = meta.get("annotations", {}).get("deployment.kubernetes.io/revision", "")

            entries.append(
                {
                    "timestamp": created.isoformat(),
                    "sort_key": created.timestamp(),
                    "source": "deployment",
                    "category": "rollout",
                    "severity": "info",
                    "namespace": meta.get("namespace", ""),
                    "resource": f"Deployment/{owner}",
                    "reason": f"New ReplicaSet created (rev {revision})",
                    "message": f"ReplicaSet {meta.get('name', '')} created for {owner}",
                    "count": 1,
                }
            )
    except json.JSONDecodeError:
        pass

    return entries


def collect_pod_state_changes(namespace: str = "", lookback_minutes: int = 60) -> List[Dict]:
    """Detect pods in abnormal states (CrashLoop, Error, Evicted)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    entries = []
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            status = pod.get("status", {})
            phase = status.get("phase", "")

            for cs in status.get("containerStatuses", []):
                waiting = cs.get("state", {}).get("waiting", {})
                if waiting:
                    reason = waiting.get("reason", "")
                    if reason in ("CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "CreateContainerError"):
                        entries.append(
                            {
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                                "sort_key": datetime.now(timezone.utc).timestamp(),
                                "source": "pod_state",
                                "category": "failure",
                                "severity": "critical" if reason == "CrashLoopBackOff" else "warning",
                                "namespace": meta.get("namespace", ""),
                                "resource": f"Pod/{meta.get('name', '')}",
                                "reason": reason,
                                "message": waiting.get("message", "")[:200],
                                "count": cs.get("restartCount", 0),
                            }
                        )
    except json.JSONDecodeError:
        pass

    return entries


def build_timeline(namespace: str = "", lookback_minutes: int = 60) -> Dict:
    """Construct a unified incident timeline."""
    log.info("Building incident timeline (last %d min)%s", lookback_minutes, f" for {namespace}" if namespace else "")

    events = collect_events(namespace, lookback_minutes)
    deployments = collect_deployment_changes(namespace, lookback_minutes)
    pod_states = collect_pod_state_changes(namespace, lookback_minutes)

    all_entries = events + deployments + pod_states
    all_entries.sort(key=lambda e: e.get("sort_key", 0))

    # Remove sort_key from output
    for entry in all_entries:
        entry.pop("sort_key", None)

    by_category = {}
    for e in all_entries:
        cat = e.get("category", "other")
        by_category[cat] = by_category.get(cat, 0) + 1

    critical_count = sum(1 for e in all_entries if e.get("severity") == "critical")
    warning_count = sum(1 for e in all_entries if e.get("severity") == "warning")

    return {
        "total_entries": len(all_entries),
        "critical": critical_count,
        "warnings": warning_count,
        "by_category": by_category,
        "timeline": all_entries,
        "lookback_minutes": lookback_minutes,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable timeline summary."""
    lines = [
        f"**Incident Timeline** ({report.get('scope', 'cluster')}, last {report.get('lookback_minutes', 60)} min)\n",
        f"Events: {report.get('total_entries', 0)}  |  "
        f"Critical: {report.get('critical', 0)}  |  "
        f"Warnings: {report.get('warnings', 0)}\n",
    ]

    by_cat = report.get("by_category", {})
    if by_cat:
        lines.append("Categories: " + ", ".join(f"{k}: {v}" for k, v in sorted(by_cat.items())))
        lines.append("")

    timeline = report.get("timeline", [])
    if timeline:
        lines.append("**Timeline:**")
        for entry in timeline[-30:]:  # last 30 entries
            ts = entry.get("timestamp", "")
            if ts:
                ts = ts.split("T")[1][:8] if "T" in ts else ts[:19]
            sev_icon = "!!" if entry["severity"] == "critical" else "!" if entry["severity"] == "warning" else " "
            lines.append(f"  {ts} [{sev_icon}] {entry['resource']}: {entry['reason']} — {entry['message'][:80]}")
    else:
        lines.append("No events in the specified time window.")

    return "\n".join(lines)
