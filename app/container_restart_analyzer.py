"""Container restart classifier — OOM, liveness probe, CrashLoop analysis.

Groups restarts by cause (OOMKilled, Error, liveness probe failure) and
identifies pods with chronic restart patterns.
"""

import json
import logging
import threading
from collections import defaultdict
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
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"containers": [], "summary": {}}

    results = []
    reason_counts = defaultdict(int)
    total_restarts = 0

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        pod_name = meta.get("name", "")

        for cs in pod.get("status", {}).get("containerStatuses", []):
            restarts = cs.get("restartCount", 0)
            if restarts == 0:
                continue

            total_restarts += restarts
            cname = cs.get("name", "")

            # Classify the restart reason
            last_state = cs.get("lastState", {})
            terminated = last_state.get("terminated", {})
            reason = terminated.get("reason", "Unknown")
            exit_code = terminated.get("exitCode")

            if reason == "OOMKilled" or exit_code == 137:
                category = "OOMKilled"
            elif reason == "Error" or (exit_code and exit_code != 0):
                category = "CrashError"
            elif exit_code == 143:
                category = "SIGTERM"
            else:
                # Check if waiting state suggests CrashLoopBackOff
                waiting = cs.get("state", {}).get("waiting", {})
                if waiting.get("reason") == "CrashLoopBackOff":
                    category = "CrashLoopBackOff"
                else:
                    category = "Unknown"

            reason_counts[category] += 1

            results.append(
                {
                    "namespace": ns,
                    "pod": pod_name,
                    "container": cname,
                    "restarts": restarts,
                    "category": category,
                    "exit_code": exit_code,
                    "reason": reason,
                    "message": terminated.get("message", "")[:200],
                }
            )

    results.sort(key=lambda r: -r["restarts"])

    result = {
        "containers": results[:100],
        "by_category": dict(reason_counts),
        "summary": {
            "total_restarting_containers": len(results),
            "total_restarts": total_restarts,
            "oom_killed": reason_counts.get("OOMKilled", 0),
            "crash_loops": reason_counts.get("CrashLoopBackOff", 0),
            "crash_errors": reason_counts.get("CrashError", 0),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_oom_pods() -> List[Dict]:
    with _lock:
        if not _last:
            return []
        return [c for c in _last.get("containers", []) if c["category"] == "OOMKilled"]
