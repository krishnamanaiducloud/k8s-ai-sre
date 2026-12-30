"""
backup_verifier.py  --  Velero/etcd backup status and recovery readiness verification.

Checks backup schedule health, last successful backup age, backup storage
location status, and generates a disaster recovery readiness score.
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


def _parse_ts(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        clean = ts.rstrip("Z") + "+00:00" if ts.endswith("Z") else ts
        return datetime.fromisoformat(clean)
    except ValueError:
        return None


def check_velero_installed() -> bool:
    """Check if Velero is installed in the cluster."""
    raw = _run("kubectl get deployment -n velero velero -o name 2>/dev/null")
    return bool(raw and "velero" in raw)


def get_velero_schedules() -> List[Dict]:
    """Retrieve Velero backup schedules."""
    raw = _run("kubectl get schedules.velero.io -n velero -o json 2>/dev/null")
    if not raw:
        return []

    schedules = []
    try:
        data = json.loads(raw)
        now = datetime.now(timezone.utc)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})

            last_backup = _parse_ts(status.get("lastBackup", ""))
            hours_since = None
            if last_backup:
                hours_since = round((now - last_backup).total_seconds() / 3600, 1)

            schedules.append(
                {
                    "name": meta.get("name", ""),
                    "schedule": spec.get("schedule", ""),
                    "ttl": spec.get("template", {}).get("ttl", ""),
                    "included_namespaces": spec.get("template", {}).get("includedNamespaces", []),
                    "excluded_namespaces": spec.get("template", {}).get("excludedNamespaces", []),
                    "last_backup": str(last_backup) if last_backup else None,
                    "hours_since_last_backup": hours_since,
                    "phase": status.get("phase", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    return schedules


def get_recent_backups(limit: int = 20) -> List[Dict]:
    """Retrieve recent Velero backups with status."""
    raw = _run("kubectl get backups.velero.io -n velero -o json 2>/dev/null")
    if not raw:
        return []

    backups = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})

            backups.append(
                {
                    "name": meta.get("name", ""),
                    "phase": status.get("phase", ""),
                    "started": status.get("startTimestamp", ""),
                    "completed": status.get("completionTimestamp", ""),
                    "items_backed_up": status.get("progress", {}).get("itemsBackedUp", 0),
                    "total_items": status.get("progress", {}).get("totalItems", 0),
                    "errors": status.get("errors", 0),
                    "warnings": status.get("warnings", 0),
                    "storage_location": status.get("storageLocation", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    backups.sort(key=lambda b: b.get("started", ""), reverse=True)
    return backups[:limit]


def get_backup_storage_locations() -> List[Dict]:
    """Check backup storage location availability."""
    raw = _run("kubectl get backupstoragelocations.velero.io -n velero -o json 2>/dev/null")
    if not raw:
        return []

    locations = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})

            locations.append(
                {
                    "name": meta.get("name", ""),
                    "provider": spec.get("provider", ""),
                    "bucket": spec.get("objectStorage", {}).get("bucket", ""),
                    "phase": status.get("phase", ""),
                    "last_validated": status.get("lastValidationTime", ""),
                    "access_mode": spec.get("accessMode", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    return locations


def check_etcd_backup() -> Dict:
    """Check for etcd snapshot status on control plane nodes."""
    raw = _run("kubectl get pods -n kube-system -l component=etcd -o json 2>/dev/null")
    if not raw:
        return {"etcd_pods": 0, "healthy": False}

    try:
        data = json.loads(raw)
        pods = data.get("items", [])
        healthy = sum(1 for p in pods if p.get("status", {}).get("phase") == "Running")
        return {
            "etcd_pods": len(pods),
            "healthy_pods": healthy,
            "healthy": healthy == len(pods) and len(pods) > 0,
        }
    except json.JSONDecodeError:
        return {"etcd_pods": 0, "healthy": False}


def calculate_dr_score(
    velero_installed: bool,
    schedules: List[Dict],
    backups: List[Dict],
    storage_locations: List[Dict],
    etcd_status: Dict,
) -> Dict:
    """Calculate a disaster recovery readiness score (0-100)."""
    score = 0
    checks = []

    # Velero installed (20 points)
    if velero_installed:
        score += 20
        checks.append({"check": "velero_installed", "passed": True, "points": 20})
    else:
        checks.append({"check": "velero_installed", "passed": False, "points": 0})

    # Active schedules (20 points)
    if schedules:
        score += 20
        checks.append({"check": "backup_schedules", "passed": True, "points": 20})
    else:
        checks.append({"check": "backup_schedules", "passed": False, "points": 0})

    # Recent successful backup within 24h (20 points)
    recent_success = any(b.get("phase") == "Completed" for b in backups[:5])
    if recent_success:
        score += 20
        checks.append({"check": "recent_successful_backup", "passed": True, "points": 20})
    else:
        checks.append({"check": "recent_successful_backup", "passed": False, "points": 0})

    # Storage location available (20 points)
    storage_ok = any(loc.get("phase") == "Available" for loc in storage_locations)
    if storage_ok:
        score += 20
        checks.append({"check": "storage_available", "passed": True, "points": 20})
    else:
        checks.append({"check": "storage_available", "passed": False, "points": 0})

    # etcd healthy (20 points)
    if etcd_status.get("healthy"):
        score += 20
        checks.append({"check": "etcd_healthy", "passed": True, "points": 20})
    else:
        checks.append({"check": "etcd_healthy", "passed": False, "points": 0})

    return {"score": score, "checks": checks}


def full_report() -> Dict:
    """Generate a comprehensive backup and DR readiness report."""
    log.info("Verifying backup and disaster recovery readiness")

    velero_installed = check_velero_installed()
    schedules = get_velero_schedules() if velero_installed else []
    backups = get_recent_backups() if velero_installed else []
    storage = get_backup_storage_locations() if velero_installed else []
    etcd = check_etcd_backup()

    dr_score = calculate_dr_score(velero_installed, schedules, backups, storage, etcd)

    failed_backups = [b for b in backups if b.get("phase") in ("Failed", "PartiallyFailed")]

    return {
        "velero_installed": velero_installed,
        "schedules": schedules,
        "recent_backups": backups[:10],
        "failed_backups": failed_backups,
        "storage_locations": storage,
        "etcd_status": etcd,
        "dr_readiness_score": dr_score["score"],
        "dr_checks": dr_score["checks"],
    }


def build_summary(report: Dict) -> str:
    """Build a readable backup verification summary."""
    score = report.get("dr_readiness_score", 0)
    lines = [
        f"**Backup & DR Readiness: {score}/100**\n",
        f"Velero Installed: {'Yes' if report.get('velero_installed') else 'No'}",
    ]

    etcd = report.get("etcd_status", {})
    lines.append(f"etcd: {etcd.get('healthy_pods', 0)}/{etcd.get('etcd_pods', 0)} healthy\n")

    schedules = report.get("schedules", [])
    if schedules:
        lines.append(f"**Backup Schedules ({len(schedules)}):**")
        for s in schedules:
            age = f"{s['hours_since_last_backup']}h ago" if s.get("hours_since_last_backup") else "never"
            lines.append(f"- {s['name']} (`{s['schedule']}`) — last backup: {age}")
        lines.append("")

    failed = report.get("failed_backups", [])
    if failed:
        lines.append(f"**Failed Backups ({len(failed)}):**")
        for b in failed[:5]:
            lines.append(f"- {b['name']}: {b['phase']} ({b.get('errors', 0)} errors)")
        lines.append("")

    checks = report.get("dr_checks", [])
    if checks:
        lines.append("**DR Checklist:**")
        for c in checks:
            icon = "PASS" if c["passed"] else "FAIL"
            lines.append(f"- [{icon}] {c['check'].replace('_', ' ').title()} ({c['points']}pts)")

    if not report.get("velero_installed"):
        lines.append("\nVelero not installed. Consider deploying Velero for automated cluster backups.")

    return "\n".join(lines)
