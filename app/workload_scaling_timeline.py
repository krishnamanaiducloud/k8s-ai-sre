"""Workload scaling timeline — HPA scaling events history chart.

Tracks HPA scaling decisions over time and produces timeline/step
chart data showing replica count changes with annotations.
"""

import json
import logging
import threading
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


def analyze() -> Dict:
    hpas = _kube_json("get hpa --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces --field-selector reason=SuccessfulRescale -o json")

    if not hpas:
        return {"timelines": {}, "summary": {}}

    now = datetime.now(timezone.utc)

    # Current HPA state
    hpa_state = []
    for hpa in hpas.get("items", []):
        meta = hpa.get("metadata", {})
        status = hpa.get("status", {})
        spec = hpa.get("spec", {})
        hpa_state.append(
            {
                "namespace": meta.get("namespace", ""),
                "name": meta.get("name", ""),
                "target": spec.get("scaleTargetRef", {}).get("name", ""),
                "min_replicas": spec.get("minReplicas", 1),
                "max_replicas": spec.get("maxReplicas", 10),
                "current_replicas": status.get("currentReplicas", 0),
                "desired_replicas": status.get("desiredReplicas", 0),
            }
        )

    # Scaling events timeline
    scaling_events = []
    if events:
        for ev in events.get("items", []):
            ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
            ns = ev.get("metadata", {}).get("namespace", "")
            obj = ev.get("involvedObject", {})
            message = ev.get("message", "")

            # Parse replica change from message
            import re

            old_new = re.search(r"from (\d+) to (\d+)", message)
            old_replicas = int(old_new.group(1)) if old_new else None
            new_replicas = int(old_new.group(2)) if old_new else None

            scaling_events.append(
                {
                    "timestamp": ts_str,
                    "namespace": ns,
                    "hpa": obj.get("name", ""),
                    "old_replicas": old_replicas,
                    "new_replicas": new_replicas,
                    "direction": "scale_up" if (new_replicas or 0) > (old_replicas or 0) else "scale_down",
                    "message": message[:200],
                }
            )

    scaling_events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)

    # Group by HPA for per-workload timeline
    timelines = {}
    for ev in scaling_events:
        key = f"{ev['namespace']}/{ev['hpa']}"
        if key not in timelines:
            timelines[key] = []
        timelines[key].append(
            {
                "timestamp": ev["timestamp"],
                "replicas": ev["new_replicas"],
                "direction": ev["direction"],
            }
        )

    scale_ups = sum(1 for e in scaling_events if e["direction"] == "scale_up")
    scale_downs = sum(1 for e in scaling_events if e["direction"] == "scale_down")

    result = {
        "timelines": timelines,
        "events": scaling_events[:50],
        "hpa_state": hpa_state,
        "chart_config": {
            "chart_type": "step_line",
            "colors": {"scale_up": "#22c55e", "scale_down": "#f59e0b"},
        },
        "summary": {
            "total_hpas": len(hpa_state),
            "scaling_events_24h": len(scaling_events),
            "scale_ups": scale_ups,
            "scale_downs": scale_downs,
            "most_active_hpa": max(timelines, key=lambda k: len(timelines[k])) if timelines else "",
            "hpas_at_max": sum(1 for h in hpa_state if h["current_replicas"] >= h["max_replicas"]),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_timelines() -> Dict:
    with _lock:
        return _last.get("timelines", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
