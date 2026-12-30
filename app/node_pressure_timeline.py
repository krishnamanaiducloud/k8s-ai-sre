"""Node pressure timeline — condition history visualization.

Tracks DiskPressure, MemoryPressure, PIDPressure conditions over time
and produces timeline data for horizontal bar/gantt-style rendering.
"""

import json
import logging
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

_PRESSURE_CONDITIONS = {"DiskPressure", "MemoryPressure", "PIDPressure", "NetworkUnavailable"}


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
    nodes = _kube_json("get nodes -o json")
    if not nodes:
        return {"timeline": [], "summary": {}}

    now = datetime.now(timezone.utc)
    timeline_entries = []
    node_status = []

    for node in nodes.get("items", []):
        name = node.get("metadata", {}).get("name", "")
        conditions = node.get("status", {}).get("conditions", [])

        active_pressures = []
        node_conditions = []

        for cond in conditions:
            ctype = cond.get("type", "")
            status = cond.get("status", "False")
            last_transition = cond.get("lastTransitionTime", "")
            reason = cond.get("reason", "")
            message = cond.get("message", "")

            if ctype in _PRESSURE_CONDITIONS:
                is_active = status == "True"
                duration_hours = None
                if last_transition:
                    try:
                        lt = datetime.fromisoformat(last_transition.replace("Z", "+00:00"))
                        duration_hours = round((now - lt).total_seconds() / 3600, 1)
                    except (ValueError, TypeError):
                        pass

                entry = {
                    "node": name,
                    "condition": ctype,
                    "active": is_active,
                    "since": last_transition,
                    "duration_hours": duration_hours,
                    "reason": reason,
                    "message": message[:150],
                    "color": _condition_color(ctype, is_active),
                }
                node_conditions.append(entry)

                if is_active:
                    active_pressures.append(ctype)
                    timeline_entries.append(entry)

        # Ready condition
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)

        node_status.append(
            {
                "node": name,
                "ready": ready,
                "active_pressures": active_pressures,
                "conditions": node_conditions,
                "health_color": "#22c55e" if ready and not active_pressures else "#f59e0b" if ready else "#ef4444",
            }
        )

    # Build Gantt-style timeline data
    gantt_data = []
    for entry in timeline_entries:
        gantt_data.append(
            {
                "task": f"{entry['node']}/{entry['condition']}",
                "start": entry["since"],
                "color": entry["color"],
                "node": entry["node"],
                "condition": entry["condition"],
            }
        )

    result = {
        "timeline": gantt_data,
        "node_status": node_status,
        "chart_config": {
            "chart_type": "gantt",
            "colors": {
                "DiskPressure": "#f97316",
                "MemoryPressure": "#ef4444",
                "PIDPressure": "#8b5cf6",
                "NetworkUnavailable": "#dc2626",
            },
        },
        "summary": {
            "total_nodes": len(node_status),
            "nodes_with_pressure": sum(1 for n in node_status if n["active_pressures"]),
            "total_active_pressures": len(timeline_entries),
            "pressure_types": list(set(e["condition"] for e in timeline_entries)),
            "all_healthy": all(n["ready"] and not n["active_pressures"] for n in node_status),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _condition_color(condition: str, active: bool) -> str:
    if not active:
        return "#d1d5db"
    colors = {
        "DiskPressure": "#f97316",
        "MemoryPressure": "#ef4444",
        "PIDPressure": "#8b5cf6",
        "NetworkUnavailable": "#dc2626",
    }
    return colors.get(condition, "#6b7280")


def get_timeline() -> List[Dict]:
    with _lock:
        return _last.get("timeline", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
