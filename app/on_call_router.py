"""
on_call_router.py  --  On-call schedule integration and smart alert routing.

Maintains a lightweight on-call rotation schedule and routes alerts or
incidents to the appropriate person/channel based on the affected service,
namespace, severity, and time of day. Integrates with the incident flow
to ensure the right engineer gets paged.
"""

import logging
import os
import json
import time
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_SCHEDULE_FILE = os.environ.get(
    "ONCALL_SCHEDULE_FILE",
    os.path.join(os.path.expanduser("~"), ".k8s_sre_oncall.json"),
)

_DEFAULT_SCHEDULE = {
    "rotations": [
        {
            "id": "platform",
            "name": "Platform SRE",
            "namespaces": ["kube-system", "monitoring", "istio-system", "cert-manager"],
            "members": [
                {"name": "Alice", "email": "alice@example.com", "slack": "@alice"},
                {"name": "Bob", "email": "bob@example.com", "slack": "@bob"},
            ],
            "rotation_days": 7,
        },
        {
            "id": "application",
            "name": "Application SRE",
            "namespaces": ["production", "staging", "default"],
            "members": [
                {"name": "Charlie", "email": "charlie@example.com", "slack": "@charlie"},
                {"name": "Diana", "email": "diana@example.com", "slack": "@diana"},
                {"name": "Eve", "email": "eve@example.com", "slack": "@eve"},
            ],
            "rotation_days": 7,
        },
        {
            "id": "data",
            "name": "Data Platform",
            "namespaces": ["data-pipeline", "spark", "airflow"],
            "members": [
                {"name": "Frank", "email": "frank@example.com", "slack": "@frank"},
                {"name": "Grace", "email": "grace@example.com", "slack": "@grace"},
            ],
            "rotation_days": 7,
        },
    ],
    "escalation_policy": {
        "initial_timeout_minutes": 15,
        "escalation_levels": [
            {"level": 1, "action": "page_oncall"},
            {"level": 2, "action": "page_backup", "after_minutes": 15},
            {"level": 3, "action": "page_manager", "after_minutes": 30},
        ],
    },
    "quiet_hours": {"start_utc": 22, "end_utc": 6, "escalate_immediately": True},
}


def _load_schedule() -> Dict:
    """Load the on-call schedule from file, or return defaults."""
    try:
        if os.path.exists(_SCHEDULE_FILE):
            with open(_SCHEDULE_FILE, "r") as f:
                return json.load(f)
    except Exception as exc:
        log.warning("Failed to load on-call schedule: %s", exc)
    return _DEFAULT_SCHEDULE


def _save_schedule(schedule: Dict):
    """Persist the on-call schedule."""
    try:
        os.makedirs(os.path.dirname(_SCHEDULE_FILE), exist_ok=True)
        with open(_SCHEDULE_FILE, "w") as f:
            json.dump(schedule, f, indent=2)
    except Exception as exc:
        log.warning("Failed to save on-call schedule: %s", exc)


def get_current_oncall(rotation_id: str = "") -> List[Dict]:
    """Get the current on-call person(s) for each rotation."""
    schedule = _load_schedule()
    now = datetime.now(timezone.utc)
    epoch_day = int(now.timestamp() / 86400)

    oncalls = []
    for rotation in schedule.get("rotations", []):
        if rotation_id and rotation["id"] != rotation_id:
            continue

        members = rotation.get("members", [])
        if not members:
            continue

        rotation_days = rotation.get("rotation_days", 7)
        idx = (epoch_day // rotation_days) % len(members)
        current = members[idx]
        backup_idx = (idx + 1) % len(members)
        backup = members[backup_idx]

        oncalls.append(
            {
                "rotation_id": rotation["id"],
                "rotation_name": rotation["name"],
                "namespaces": rotation.get("namespaces", []),
                "current_oncall": current,
                "backup": backup,
                "rotation_started": str(
                    datetime.fromtimestamp(
                        (epoch_day // rotation_days * rotation_days) * 86400,
                        tz=timezone.utc,
                    ).date()
                ),
                "next_rotation": str(
                    datetime.fromtimestamp(
                        ((epoch_day // rotation_days + 1) * rotation_days) * 86400,
                        tz=timezone.utc,
                    ).date()
                ),
            }
        )

    return oncalls


def route_alert(namespace: str, severity: str, service: str = "") -> Dict:
    """Route an alert to the correct on-call person based on namespace and severity."""
    schedule = _load_schedule()
    now = datetime.now(timezone.utc)
    hour = now.hour

    quiet = schedule.get("quiet_hours", {})
    is_quiet = hour >= quiet.get("start_utc", 22) or hour < quiet.get("end_utc", 6)

    # Find matching rotation
    target_rotation = None
    for rotation in schedule.get("rotations", []):
        if namespace in rotation.get("namespaces", []):
            target_rotation = rotation
            break

    if not target_rotation:
        # Fall back to first rotation
        rotations = schedule.get("rotations", [])
        target_rotation = rotations[0] if rotations else None

    if not target_rotation:
        return {
            "routed": False,
            "reason": "No on-call rotation configured.",
        }

    oncall_info = get_current_oncall(target_rotation["id"])
    oncall = oncall_info[0] if oncall_info else {}

    escalation = schedule.get("escalation_policy", {})
    escalation_level = 1
    if severity in ("CRITICAL", "critical") and is_quiet and quiet.get("escalate_immediately"):
        escalation_level = 2  # immediate escalation during quiet hours

    return {
        "routed": True,
        "rotation": target_rotation["name"],
        "namespace": namespace,
        "severity": severity,
        "service": service,
        "oncall_person": oncall.get("current_oncall", {}),
        "backup_person": oncall.get("backup", {}),
        "escalation_level": escalation_level,
        "is_quiet_hours": is_quiet,
        "escalation_policy": escalation.get("escalation_levels", []),
    }


def update_rotation(rotation_id: str, members: List[Dict]) -> bool:
    """Update the members of a rotation."""
    schedule = _load_schedule()
    for rotation in schedule.get("rotations", []):
        if rotation["id"] == rotation_id:
            rotation["members"] = members
            _save_schedule(schedule)
            return True
    return False


def full_report() -> Dict:
    """Generate a comprehensive on-call status report."""
    log.info("Generating on-call report")

    schedule = _load_schedule()
    oncalls = get_current_oncall()

    now = datetime.now(timezone.utc)
    hour = now.hour
    quiet = schedule.get("quiet_hours", {})
    is_quiet = hour >= quiet.get("start_utc", 22) or hour < quiet.get("end_utc", 6)

    return {
        "current_time_utc": now.strftime("%Y-%m-%d %H:%M UTC"),
        "is_quiet_hours": is_quiet,
        "total_rotations": len(schedule.get("rotations", [])),
        "oncalls": oncalls,
        "escalation_policy": schedule.get("escalation_policy", {}),
        "schedule_file": _SCHEDULE_FILE,
    }


def build_summary(report: Dict) -> str:
    """Build a readable on-call report summary."""
    lines = [
        f"**On-Call Status** ({report.get('current_time_utc', '')})\n",
        f"Quiet Hours: {'Yes' if report.get('is_quiet_hours') else 'No'}  |  "
        f"Rotations: {report.get('total_rotations', 0)}\n",
    ]

    for oncall in report.get("oncalls", []):
        person = oncall.get("current_oncall", {})
        backup = oncall.get("backup", {})
        lines.append(f"**{oncall['rotation_name']}**")
        lines.append(f"  Primary: {person.get('name', '?')} ({person.get('slack', '')})")
        lines.append(f"  Backup:  {backup.get('name', '?')} ({backup.get('slack', '')})")
        lines.append(f"  Namespaces: {', '.join(oncall.get('namespaces', []))}")
        lines.append(f"  Rotation: {oncall.get('rotation_started', '')} → {oncall.get('next_rotation', '')}")
        lines.append("")

    esc = report.get("escalation_policy", {})
    levels = esc.get("escalation_levels", [])
    if levels:
        lines.append("**Escalation Policy:**")
        for level in levels:
            after = f" (after {level['after_minutes']}min)" if level.get("after_minutes") else ""
            lines.append(f"  Level {level['level']}: {level['action']}{after}")

    return "\n".join(lines)
