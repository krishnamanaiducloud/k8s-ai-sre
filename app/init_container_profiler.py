"""Init container profiler — duration and failure analysis.

Finds slow or failing init containers that delay pod startup,
and profiles init container patterns across the cluster.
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
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"pods": [], "summary": {}}

    slow_inits = []
    failed_inits = []
    init_stats = {"total_pods_with_init": 0, "total_init_containers": 0}

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        init_specs = pod.get("spec", {}).get("initContainers", [])
        init_statuses = pod.get("status", {}).get("initContainerStatuses", [])

        if not init_specs:
            continue

        init_stats["total_pods_with_init"] += 1
        init_stats["total_init_containers"] += len(init_specs)

        for ist in init_statuses:
            cname = ist.get("name", "")
            terminated = ist.get("state", {}).get("terminated", {})
            waiting = ist.get("state", {}).get("waiting", {})

            if terminated:
                started = terminated.get("startedAt", "")
                finished = terminated.get("finishedAt", "")
                exit_code = terminated.get("exitCode", 0)

                duration_sec = None
                if started and finished:
                    try:
                        s = datetime.fromisoformat(started.replace("Z", "+00:00"))
                        f = datetime.fromisoformat(finished.replace("Z", "+00:00"))
                        duration_sec = (f - s).total_seconds()
                    except (ValueError, TypeError):
                        pass

                if exit_code != 0:
                    failed_inits.append(
                        {
                            "namespace": ns,
                            "pod": name,
                            "init_container": cname,
                            "exit_code": exit_code,
                            "reason": terminated.get("reason", ""),
                            "restarts": ist.get("restartCount", 0),
                        }
                    )

                if duration_sec is not None and duration_sec > 30:
                    slow_inits.append(
                        {
                            "namespace": ns,
                            "pod": name,
                            "init_container": cname,
                            "duration_seconds": round(duration_sec, 1),
                            "image": ist.get("image", ""),
                        }
                    )

            elif waiting:
                failed_inits.append(
                    {
                        "namespace": ns,
                        "pod": name,
                        "init_container": cname,
                        "state": "waiting",
                        "reason": waiting.get("reason", ""),
                        "message": waiting.get("message", "")[:200],
                    }
                )

    slow_inits.sort(key=lambda s: -s.get("duration_seconds", 0))

    result = {
        "slow_init_containers": slow_inits[:50],
        "failed_init_containers": failed_inits[:50],
        "summary": {
            "pods_with_init_containers": init_stats["total_pods_with_init"],
            "total_init_containers": init_stats["total_init_containers"],
            "slow_count": len(slow_inits),
            "failed_count": len(failed_inits),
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
