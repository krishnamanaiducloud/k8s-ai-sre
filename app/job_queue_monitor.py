"""
job_queue_monitor.py  --  Kubernetes Job and batch queue depth/throughput tracking.

Monitors Job queue depth, completion rate, parallelism utilization, and
backlog growth. Useful for teams running batch workloads (data pipelines,
ML training, ETL) where queue depth directly impacts delivery timelines.
"""

import logging
import subprocess
import json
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


def _parse_ts(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        clean = ts.rstrip("Z") + "+00:00" if ts.endswith("Z") else ts
        return datetime.fromisoformat(clean)
    except ValueError:
        return None


def get_all_jobs(namespace: str = "") -> List[Dict]:
    """Retrieve all Jobs with their current status."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get jobs {ns_flag} -o json")
    if not raw:
        return []

    jobs = []
    try:
        data = json.loads(raw)
        now = datetime.now(timezone.utc)

        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})
            conditions = status.get("conditions", [])

            start = _parse_ts(status.get("startTime", ""))
            completion = _parse_ts(status.get("completionTime", ""))

            duration_sec = None
            if start and completion:
                duration_sec = (completion - start).total_seconds()
            elif start:
                duration_sec = (now - start).total_seconds()

            state = "running"
            for cond in conditions:
                if cond.get("type") == "Complete" and cond.get("status") == "True":
                    state = "complete"
                elif cond.get("type") == "Failed" and cond.get("status") == "True":
                    state = "failed"

            # Determine if pending (no start time, no active pods)
            if not start and status.get("active", 0) == 0:
                state = "pending"

            owner_refs = meta.get("ownerReferences", [])
            owner = owner_refs[0].get("name", "") if owner_refs else ""

            jobs.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "owner": owner,
                    "state": state,
                    "active": status.get("active", 0),
                    "succeeded": status.get("succeeded", 0),
                    "failed": status.get("failed", 0) or 0,
                    "completions": spec.get("completions"),
                    "parallelism": spec.get("parallelism", 1),
                    "backoff_limit": spec.get("backoffLimit", 6),
                    "duration_seconds": round(duration_sec, 1) if duration_sec else None,
                    "start_time": str(start) if start else None,
                }
            )
    except json.JSONDecodeError:
        pass

    return jobs


def calculate_queue_metrics(jobs: List[Dict]) -> Dict:
    """Calculate queue depth and throughput metrics."""
    running = [j for j in jobs if j["state"] == "running"]
    pending = [j for j in jobs if j["state"] == "pending"]
    completed = [j for j in jobs if j["state"] == "complete"]
    failed = [j for j in jobs if j["state"] == "failed"]

    # Throughput: completed jobs per hour (based on last N completed)
    durations = [j["duration_seconds"] for j in completed if j.get("duration_seconds")]
    avg_duration = round(sum(durations) / len(durations), 1) if durations else 0
    median_duration = sorted(durations)[len(durations) // 2] if durations else 0

    # Total active parallelism
    total_active_pods = sum(j.get("active", 0) for j in running)
    total_parallelism = sum(j.get("parallelism", 1) for j in running)

    # Failure rate
    total_jobs = len(jobs)
    failure_rate = round(len(failed) / total_jobs * 100, 1) if total_jobs else 0

    return {
        "queue_depth": len(pending),
        "running_count": len(running),
        "completed_count": len(completed),
        "failed_count": len(failed),
        "total_active_pods": total_active_pods,
        "total_parallelism_configured": total_parallelism,
        "avg_duration_seconds": avg_duration,
        "median_duration_seconds": median_duration,
        "failure_rate_pct": failure_rate,
    }


def detect_stuck_jobs(jobs: List[Dict], threshold_minutes: int = 120) -> List[Dict]:
    """Identify jobs that have been running much longer than expected."""
    stuck = []
    for job in jobs:
        if job["state"] != "running":
            continue
        duration = job.get("duration_seconds")
        if duration and duration > threshold_minutes * 60:
            stuck.append(
                {
                    **job,
                    "issue": f"Running for {duration / 3600:.1f} hours — exceeds {threshold_minutes} min threshold",
                }
            )
    return stuck


def detect_high_failure_jobs(jobs: List[Dict]) -> List[Dict]:
    """Identify jobs approaching their backoff limit."""
    at_risk = []
    for job in jobs:
        if job["state"] in ("running", "pending"):
            failed = job.get("failed", 0)
            limit = job.get("backoff_limit", 6)
            if failed > 0 and failed >= limit * 0.7:
                at_risk.append(
                    {
                        **job,
                        "issue": f"{failed}/{limit} failures — approaching backoff limit",
                    }
                )
    return at_risk


def full_report(namespace: str = "") -> Dict:
    """Generate a comprehensive job queue report."""
    log.info("Analyzing job queue%s", f" in {namespace}" if namespace else "")

    jobs = get_all_jobs(namespace)
    metrics = calculate_queue_metrics(jobs)
    stuck = detect_stuck_jobs(jobs)
    at_risk = detect_high_failure_jobs(jobs)

    return {
        **metrics,
        "total_jobs": len(jobs),
        "stuck_jobs": stuck,
        "at_risk_jobs": at_risk,
        "jobs": jobs,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable job queue summary."""
    lines = [
        f"**Job Queue Monitor** ({report.get('scope', 'cluster')})\n",
        f"Total Jobs: {report.get('total_jobs', 0)}  |  "
        f"Queue Depth: {report.get('queue_depth', 0)}  |  "
        f"Running: {report.get('running_count', 0)}  |  "
        f"Completed: {report.get('completed_count', 0)}  |  "
        f"Failed: {report.get('failed_count', 0)}",
        f"Active Pods: {report.get('total_active_pods', 0)}  |  "
        f"Failure Rate: {report.get('failure_rate_pct', 0)}%  |  "
        f"Avg Duration: {report.get('avg_duration_seconds', 0):.0f}s\n",
    ]

    stuck = report.get("stuck_jobs", [])
    if stuck:
        lines.append(f"**Stuck Jobs ({len(stuck)}):**")
        for j in stuck[:10]:
            lines.append(f"- {j['namespace']}/{j['name']}: {j['issue']}")
        lines.append("")

    at_risk = report.get("at_risk_jobs", [])
    if at_risk:
        lines.append(f"**Jobs Approaching Backoff Limit ({len(at_risk)}):**")
        for j in at_risk[:10]:
            lines.append(f"- {j['namespace']}/{j['name']}: {j['issue']}")

    if not stuck and not at_risk and report.get("queue_depth", 0) == 0:
        lines.append("Job queue is healthy. No stuck or at-risk jobs detected.")

    return "\n".join(lines)
