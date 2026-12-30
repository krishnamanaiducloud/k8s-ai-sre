"""Radial bar chart — hour-of-day cluster activity pattern.

Produces a polar/radial bar chart showing event activity distribution
across 24 hours, revealing cyclic patterns like deploy windows,
batch job schedules, and off-hours anomalies.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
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


def analyze(days: int = 7) -> Dict:
    events = _kube_json("get events --all-namespaces -o json")
    if not events:
        return {"radial": {}, "summary": {}}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)

    hourly_normal = [0] * 24
    hourly_warning = [0] * 24
    day_of_week = [0] * 7

    for ev in events.get("items", []):
        ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue

        if ts < cutoff:
            continue

        count = ev.get("count", 1)
        hour = ts.hour
        dow = ts.weekday()

        if ev.get("type") == "Warning":
            hourly_warning[hour] += count
        else:
            hourly_normal[hour] += count

        day_of_week[dow] += count

    # Build radial bars (24 segments)
    max_total = max(hourly_normal[h] + hourly_warning[h] for h in range(24)) or 1
    bars = []
    for h in range(24):
        total = hourly_normal[h] + hourly_warning[h]
        bars.append(
            {
                "hour": h,
                "label": f"{h:02d}:00",
                "normal": hourly_normal[h],
                "warning": hourly_warning[h],
                "total": total,
                "intensity": round(total / max_total, 3),
                "angle_start": h * 15,
                "angle_end": (h + 1) * 15,
            }
        )

    # Day-of-week ring (outer)
    dow_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    max_dow = max(day_of_week) or 1
    dow_bars = [
        {"day": dow_names[i], "value": day_of_week[i], "intensity": round(day_of_week[i] / max_dow, 3)}
        for i in range(7)
    ]

    # Determine peak/quiet hours
    sorted_hours = sorted(range(24), key=lambda h: -(hourly_normal[h] + hourly_warning[h]))
    peak_hours = sorted_hours[:3]
    quiet_hours = sorted_hours[-3:]

    radial = {
        "hourly_bars": bars,
        "day_of_week": dow_bars,
        "chart_type": "radial_bar",
        "config": {
            "inner_radius": 60,
            "outer_radius": 200,
            "colors": {"normal": "#3b82f6", "warning": "#ef4444"},
            "background": "#f1f5f9",
            "center_label": "24h Activity",
        },
    }

    result = {
        "radial": radial,
        "summary": {
            "total_events": sum(hourly_normal) + sum(hourly_warning),
            "peak_hours": [f"{h:02d}:00" for h in peak_hours],
            "quiet_hours": [f"{h:02d}:00" for h in quiet_hours],
            "busiest_day": dow_names[day_of_week.index(max(day_of_week))],
            "warning_pct": round(sum(hourly_warning) / max(sum(hourly_normal) + sum(hourly_warning), 1) * 100, 1),
            "days_analyzed": days,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_radial() -> Dict:
    with _lock:
        return _last.get("radial", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
