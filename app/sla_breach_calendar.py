"""SLA breach calendar heatmap — daily incident intensity.

Maps warning events onto a calendar heatmap showing which days had
the most incidents, enabling pattern detection (weekday vs weekend).
"""

import json
import logging
import threading
from collections import Counter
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


def analyze(days: int = 30) -> Dict:
    events = _kube_json("get events --all-namespaces --field-selector type=Warning -o json")
    if not events:
        return {"calendar": [], "summary": {}}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    daily_counts = Counter()
    hourly_counts = Counter()

    for ev in events.get("items", []):
        ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue

        if ts < cutoff:
            continue

        count = ev.get("count", 1)
        day_key = ts.strftime("%Y-%m-%d")
        daily_counts[day_key] += count
        hourly_counts[ts.hour] += count

    # Build calendar data (last N days)
    calendar = []
    max_count = max(daily_counts.values()) if daily_counts else 1
    for i in range(days):
        day = now - timedelta(days=days - 1 - i)
        day_str = day.strftime("%Y-%m-%d")
        count = daily_counts.get(day_str, 0)
        intensity = count / max_count if max_count > 0 else 0
        calendar.append(
            {
                "date": day_str,
                "weekday": day.strftime("%A"),
                "count": count,
                "intensity": round(intensity, 2),
                "color": _intensity_color(intensity),
            }
        )

    # Hour-of-day distribution
    hour_dist = [{"hour": h, "count": hourly_counts.get(h, 0)} for h in range(24)]

    # Weekday pattern
    weekday_counts = Counter()
    for cal in calendar:
        weekday_counts[cal["weekday"]] += cal["count"]

    result = {
        "calendar": calendar,
        "hour_distribution": hour_dist,
        "weekday_pattern": dict(weekday_counts),
        "chart_config": {
            "chart_type": "calendar_heatmap",
            "color_scale": ["#dcfce7", "#86efac", "#22c55e", "#f59e0b", "#ef4444"],
        },
        "summary": {
            "days_analyzed": days,
            "total_warnings": sum(daily_counts.values()),
            "peak_day": max(calendar, key=lambda c: c["count"])["date"] if calendar else "",
            "peak_count": max(c["count"] for c in calendar) if calendar else 0,
            "quiet_days": sum(1 for c in calendar if c["count"] == 0),
            "busiest_weekday": max(weekday_counts, key=weekday_counts.get) if weekday_counts else "",
            "busiest_hour": max(hourly_counts, key=hourly_counts.get) if hourly_counts else 0,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _intensity_color(intensity: float) -> str:
    if intensity == 0:
        return "#f0fdf4"
    if intensity < 0.25:
        return "#86efac"
    if intensity < 0.5:
        return "#22c55e"
    if intensity < 0.75:
        return "#f59e0b"
    return "#ef4444"


def get_calendar() -> List[Dict]:
    with _lock:
        return _last.get("calendar", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
