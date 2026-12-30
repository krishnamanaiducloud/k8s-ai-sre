"""
cronjob_monitor.py  --  Monitor CronJob health, missed schedules, and job failures.

Detects CronJobs that have missed their schedule window, Jobs stuck in
a running state past their expected duration, and recurring failures
that may indicate broken automation pipelines.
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


def _parse_timestamp(ts: str) -> Optional[datetime]:
    """Parse an ISO8601 timestamp from Kubernetes."""
    if not ts:
        return None
    try:
        clean = ts.rstrip("Z") + "+00:00" if ts.endswith("Z") else ts
        return datetime.fromisoformat(clean)
    except ValueError:
        return None


def get_cronjobs(namespace: str = "") -> List[Dict]:
    """Retrieve all CronJobs with scheduling and status data."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get cronjobs {ns_flag} -o json")
    if not raw:
        return []

    cronjobs = []
    try:
        data = json.loads(raw)
        now = datetime.now(timezone.utc)

        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})

            last_schedule = _parse_timestamp(status.get("lastScheduleTime", ""))
            last_successful = _parse_timestamp(status.get("lastSuccessfulTime", ""))

            active_jobs = len(status.get("active", []))
            suspended = spec.get("suspend", False)

            hours_since_last = None
            if last_schedule:
                hours_since_last = round((now - last_schedule).total_seconds() / 3600, 1)

            cronjobs.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "schedule": spec.get("schedule", ""),
                    "suspended": suspended,
                    "active_jobs": active_jobs,
                    "last_schedule_time": str(last_schedule) if last_schedule else None,
                    "last_successful_time": str(last_successful) if last_successful else None,
                    "hours_since_last_run": hours_since_last,
                    "concurrency_policy": spec.get("concurrencyPolicy", "Allow"),
                    "starting_deadline_seconds": spec.get("startingDeadlineSeconds"),
                }
            )
    except json.JSONDecodeError:
        pass

    return cronjobs


def get_failed_jobs(namespace: str = "", limit: int = 30) -> List[Dict]:
    """Retrieve recently failed Jobs."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get jobs {ns_flag} -o json")
    if not raw:
        return []

    failed = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})
            conditions = status.get("conditions", [])

            is_failed = any(c.get("type") == "Failed" and c.get("status") == "True" for c in conditions)
            if is_failed:
                failed.append(
                    {
                        "namespace": meta.get("namespace", ""),
                        "name": meta.get("name", ""),
                        "owner": (meta.get("ownerReferences") or [{}])[0].get("name", ""),
                        "failed_count": status.get("failed", 0),
                        "succeeded_count": status.get("succeeded", 0),
                        "start_time": status.get("startTime", ""),
                        "completion_time": status.get("completionTime", ""),
                    }
                )
    except json.JSONDecodeError:
        pass

    return failed[:limit]


def get_long_running_jobs(namespace: str = "", threshold_minutes: int = 60) -> List[Dict]:
    """Detect Jobs running longer than expected."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get jobs {ns_flag} -o json")
    if not raw:
        return []

    long_running = []
    now = datetime.now(timezone.utc)
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})

            if status.get("completionTime"):
                continue  # already done

            start = _parse_timestamp(status.get("startTime", ""))
            if start:
                running_mins = (now - start).total_seconds() / 60
                if running_mins > threshold_minutes:
                    long_running.append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "name": meta.get("name", ""),
                            "running_minutes": round(running_mins, 1),
                            "active_pods": status.get("active", 0),
                            "start_time": str(start),
                        }
                    )
    except json.JSONDecodeError:
        pass

    long_running.sort(key=lambda j: j["running_minutes"], reverse=True)
    return long_running


def detect_missed_schedules(cronjobs: List[Dict]) -> List[Dict]:
    """Identify CronJobs that appear to have missed their schedule window."""
    missed = []
    for cj in cronjobs:
        if cj["suspended"]:
            continue
        hours = cj.get("hours_since_last_run")
        if hours is None:
            missed.append({**cj, "reason": "Never ran — no lastScheduleTime recorded"})
        elif hours > 48:
            missed.append({**cj, "reason": f"Last ran {hours}h ago — likely missed multiple windows"})
        elif hours > 24:
            missed.append({**cj, "reason": f"Last ran {hours}h ago — may have missed recent schedule"})
    return missed


def full_report(namespace: str = "") -> Dict:
    """Generate a complete CronJob health report."""
    log.info("Generating CronJob health report")

    cronjobs = get_cronjobs(namespace)
    failed_jobs = get_failed_jobs(namespace)
    long_running = get_long_running_jobs(namespace)
    missed = detect_missed_schedules(cronjobs)

    suspended_count = sum(1 for cj in cronjobs if cj["suspended"])

    return {
        "total_cronjobs": len(cronjobs),
        "suspended": suspended_count,
        "active": len(cronjobs) - suspended_count,
        "missed_schedules": missed,
        "failed_jobs": failed_jobs,
        "long_running_jobs": long_running,
        "cronjobs": cronjobs,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a human-readable CronJob summary."""
    lines = [
        f"**CronJob Health Report** ({report.get('scope', 'cluster')})\n",
        f"Total CronJobs: {report.get('total_cronjobs', 0)}  |  "
        f"Active: {report.get('active', 0)}  |  "
        f"Suspended: {report.get('suspended', 0)}\n",
    ]

    missed = report.get("missed_schedules", [])
    if missed:
        lines.append(f"**Missed Schedules ({len(missed)}):**")
        for m in missed[:10]:
            lines.append(f"- {m['namespace']}/{m['name']} (schedule: `{m['schedule']}`) — {m['reason']}")
        lines.append("")

    failed = report.get("failed_jobs", [])
    if failed:
        lines.append(f"**Failed Jobs ({len(failed)}):**")
        for f in failed[:10]:
            lines.append(f"- {f['namespace']}/{f['name']} (owner: {f['owner']}) — {f['failed_count']} failures")
        lines.append("")

    long = report.get("long_running_jobs", [])
    if long:
        lines.append(f"**Long-Running Jobs ({len(long)}):**")
        for j in long[:10]:
            lines.append(
                f"- {j['namespace']}/{j['name']} — running {j['running_minutes']} min, {j['active_pods']} active pods"
            )

    if not missed and not failed and not long:
        lines.append("All CronJobs are healthy. No missed schedules or failures detected.")

    return "\n".join(lines)
