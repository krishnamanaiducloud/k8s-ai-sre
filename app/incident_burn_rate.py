"""Incident burn rate — error budget consumption with trend line.

Tracks warning/error event rate and computes error budget burn rate
with visualization-ready time series for gauges and trend charts.
"""

import json
import logging
import os
import threading
from collections import Counter
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_SLO_TARGET = float(os.environ.get("SLO_AVAILABILITY_TARGET", "0.999"))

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
    pods = _kube_json("get pods --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces -o json")

    if not pods:
        return {"burn_rate": {}, "summary": {}}

    now = datetime.now(timezone.utc)
    total_pods = len(pods.get("items", []))
    failed = sum(1 for p in pods.get("items", []) if p.get("status", {}).get("phase") in ("Failed", "Unknown"))
    not_ready = sum(
        1
        for p in pods.get("items", [])
        if p.get("status", {}).get("phase") == "Running"
        and not all(cs.get("ready", False) for cs in p.get("status", {}).get("containerStatuses", []))
    )

    # Current availability
    healthy = total_pods - failed - not_ready
    current_availability = healthy / total_pods if total_pods > 0 else 1.0

    # Error budget
    error_budget_total = 1.0 - _SLO_TARGET  # e.g., 0.001 for 99.9%
    error_rate = 1.0 - current_availability
    budget_consumed_pct = min((error_rate / error_budget_total) * 100, 100) if error_budget_total > 0 else 0
    budget_remaining_pct = max(100 - budget_consumed_pct, 0)

    # Hourly error event rate (for burn rate calculation)
    hourly_errors = [0] * 24
    if events:
        for ev in events.get("items", []):
            if ev.get("type") != "Warning":
                continue
            ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                hours_ago = (now - ts).total_seconds() / 3600
                if hours_ago < 24:
                    idx = int(hours_ago)
                    hourly_errors[23 - idx] += ev.get("count", 1)
            except (ValueError, TypeError):
                pass

    # Burn rate: how fast are we consuming budget?
    recent_rate = sum(hourly_errors[-6:]) / 6 if hourly_errors else 0
    older_rate = sum(hourly_errors[:6]) / 6 if hourly_errors else 0
    burn_multiplier = recent_rate / older_rate if older_rate > 0 else 1.0

    # Time to exhaustion
    if budget_consumed_pct >= 100:
        time_to_exhaustion_hours = 0
    elif burn_multiplier > 1 and budget_remaining_pct > 0:
        time_to_exhaustion_hours = round(budget_remaining_pct / (burn_multiplier * 2), 1)
    else:
        time_to_exhaustion_hours = -1  # Not burning

    # Gauge data
    gauge_color = "#22c55e" if budget_remaining_pct > 50 else "#f59e0b" if budget_remaining_pct > 20 else "#ef4444"

    result = {
        "burn_rate": {
            "gauge": {
                "value": round(budget_consumed_pct, 1),
                "max": 100,
                "unit": "%",
                "label": "Error Budget Consumed",
                "color": gauge_color,
                "chart_type": "gauge",
            },
            "trend": {
                "data": hourly_errors,
                "labels": [f"{23 - i}h ago" for i in range(24)],
                "chart_type": "area",
                "color": "#ef4444",
            },
            "burn_multiplier": round(burn_multiplier, 2),
            "time_to_exhaustion_hours": time_to_exhaustion_hours,
        },
        "availability": {
            "current": round(current_availability * 100, 3),
            "slo_target": round(_SLO_TARGET * 100, 3),
            "error_budget_total_pct": round(error_budget_total * 100, 3),
            "budget_remaining_pct": round(budget_remaining_pct, 1),
        },
        "summary": {
            "budget_consumed_pct": round(budget_consumed_pct, 1),
            "budget_remaining_pct": round(budget_remaining_pct, 1),
            "current_availability_pct": round(current_availability * 100, 3),
            "burn_multiplier": round(burn_multiplier, 2),
            "alert_level": "critical"
            if budget_remaining_pct < 10
            else "warning"
            if budget_remaining_pct < 30
            else "ok",
            "total_pods": total_pods,
            "unhealthy_pods": failed + not_ready,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_burn_rate() -> Dict:
    with _lock:
        return _last.get("burn_rate", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
