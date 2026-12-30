"""Pod scheduling waterfall — startup latency breakdown chart.

Measures time spent in each scheduling phase (scheduling, image pull,
init containers, container start) and produces waterfall chart data.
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


def _parse_ts(s: str) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"waterfall": [], "summary": {}}

    waterfalls = []

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        status = pod.get("status", {})
        conditions = status.get("conditions", [])

        # Extract timestamps
        created = _parse_ts(meta.get("creationTimestamp", ""))
        scheduled_ts = None
        ready_ts = None
        initialized_ts = None

        for cond in conditions:
            ctype = cond.get("type", "")
            ltt = cond.get("lastTransitionTime", "")
            if ctype == "PodScheduled" and cond.get("status") == "True":
                scheduled_ts = _parse_ts(ltt)
            elif ctype == "Ready" and cond.get("status") == "True":
                ready_ts = _parse_ts(ltt)
            elif ctype == "Initialized" and cond.get("status") == "True":
                initialized_ts = _parse_ts(ltt)

        if not created:
            continue

        # Build phases
        phases = []
        total_sec = 0.0

        if scheduled_ts:
            sched_dur = (scheduled_ts - created).total_seconds()
            if sched_dur > 0:
                phases.append({"phase": "Scheduling", "duration_sec": round(sched_dur, 1), "color": "#f59e0b"})
                total_sec += sched_dur

        if scheduled_ts and initialized_ts:
            init_dur = (initialized_ts - scheduled_ts).total_seconds()
            if init_dur > 0:
                phases.append({"phase": "Init Containers", "duration_sec": round(init_dur, 1), "color": "#8b5cf6"})
                total_sec += init_dur

        if initialized_ts and ready_ts:
            start_dur = (ready_ts - initialized_ts).total_seconds()
            if start_dur > 0:
                phases.append({"phase": "Container Start", "duration_sec": round(start_dur, 1), "color": "#3b82f6"})
                total_sec += start_dur
        elif scheduled_ts and ready_ts and not initialized_ts:
            start_dur = (ready_ts - scheduled_ts).total_seconds()
            if start_dur > 0:
                phases.append({"phase": "Container Ready", "duration_sec": round(start_dur, 1), "color": "#3b82f6"})
                total_sec += start_dur

        if phases and total_sec > 2:  # Only interesting if >2s startup
            waterfalls.append(
                {
                    "namespace": ns,
                    "pod": name,
                    "total_startup_sec": round(total_sec, 1),
                    "phases": phases,
                }
            )

    waterfalls.sort(key=lambda w: -w["total_startup_sec"])

    result = {
        "waterfall": waterfalls[:50],
        "chart_config": {
            "chart_type": "waterfall",
            "x_axis": "duration_sec",
            "colors": {
                "Scheduling": "#f59e0b",
                "Init Containers": "#8b5cf6",
                "Container Start": "#3b82f6",
                "Container Ready": "#10b981",
            },
        },
        "summary": {
            "pods_analyzed": len(waterfalls),
            "avg_startup_sec": round(sum(w["total_startup_sec"] for w in waterfalls) / len(waterfalls), 1)
            if waterfalls
            else 0,
            "slowest_pod": waterfalls[0]["pod"] if waterfalls else "",
            "slowest_startup_sec": waterfalls[0]["total_startup_sec"] if waterfalls else 0,
            "p95_startup_sec": waterfalls[int(len(waterfalls) * 0.05)]["total_startup_sec"]
            if len(waterfalls) > 20
            else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_waterfall() -> List[Dict]:
    with _lock:
        return _last.get("waterfall", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
