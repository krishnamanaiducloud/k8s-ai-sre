"""Deployment rollout Gantt chart — parallel rollout timeline.

Visualizes active and recent deployments as a Gantt chart showing
when rollouts started, progressed, and completed across the cluster.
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


def analyze() -> Dict:
    deploys = _kube_json("get deployments --all-namespaces -o json")
    rs_data = _kube_json("get replicasets --all-namespaces -o json")

    if not deploys:
        return {"gantt": [], "summary": {}}

    now = datetime.now(timezone.utc)
    gantt_items = []

    # Get deployment conditions for timing
    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        status = dep.get("status", {})
        conditions = status.get("conditions", [])

        created = meta.get("creationTimestamp", "")
        progressing_time = None
        available_time = None
        is_progressing = False

        for cond in conditions:
            ctype = cond.get("type", "")
            cstatus = cond.get("status", "")
            ltt = cond.get("lastTransitionTime", "")
            if ctype == "Progressing":
                progressing_time = ltt
                if cstatus == "True" and cond.get("reason") == "NewReplicaSetAvailable":
                    pass  # completed
                elif cstatus == "True":
                    is_progressing = True
            elif ctype == "Available":
                available_time = ltt

        # Determine rollout duration
        start_time = progressing_time or created
        end_time = available_time or (now.isoformat() if is_progressing else start_time)

        duration_sec = 0
        try:
            st = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
            et = datetime.fromisoformat(end_time.replace("Z", "+00:00")) if not is_progressing else now
            duration_sec = (et - st).total_seconds()
        except (ValueError, TypeError):
            pass

        state = "in_progress" if is_progressing else "completed"
        color = "#f59e0b" if is_progressing else "#22c55e"

        # Only show recent (last 7 days) or active
        try:
            st_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
            if (now - st_dt).days > 7 and not is_progressing:
                continue
        except (ValueError, TypeError):
            continue

        gantt_items.append(
            {
                "id": f"{ns}/{name}",
                "namespace": ns,
                "deployment": name,
                "start": start_time,
                "end": end_time if not is_progressing else None,
                "duration_sec": round(duration_sec, 0),
                "state": state,
                "color": color,
                "replicas": dep.get("spec", {}).get("replicas", 1),
                "available": status.get("availableReplicas", 0),
            }
        )

    gantt_items.sort(key=lambda g: g.get("start", ""), reverse=True)

    result = {
        "gantt": gantt_items[:50],
        "chart_config": {
            "chart_type": "gantt",
            "colors": {"completed": "#22c55e", "in_progress": "#f59e0b", "failed": "#ef4444"},
            "time_axis": "horizontal",
        },
        "summary": {
            "total_rollouts": len(gantt_items),
            "in_progress": sum(1 for g in gantt_items if g["state"] == "in_progress"),
            "completed": sum(1 for g in gantt_items if g["state"] == "completed"),
            "avg_duration_sec": round(sum(g["duration_sec"] for g in gantt_items) / len(gantt_items), 0)
            if gantt_items
            else 0,
            "longest_rollout": max(gantt_items, key=lambda g: g["duration_sec"])["id"] if gantt_items else "",
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_gantt() -> List[Dict]:
    with _lock:
        return _last.get("gantt", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
