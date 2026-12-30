"""Multi-container pod debugger — init container & sidecar triage.

Finds pods stuck on init containers, identifies sidecar injection
issues, and surfaces container-level error details for multi-container pods.
"""

import json
import logging
import os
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

KNOWN_SIDECARS = {"istio-proxy", "envoy", "linkerd-proxy", "vault-agent", "filebeat", "fluentd", "datadog-agent"}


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

    init_stuck = []
    sidecar_issues = []
    multi_container = []

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        spec = pod.get("spec", {})
        status = pod.get("status", {})

        init_containers = spec.get("initContainers", [])
        containers = spec.get("containers", [])
        init_statuses = status.get("initContainerStatuses", [])
        container_statuses = status.get("containerStatuses", [])

        # Multi-container detection
        if len(containers) > 1:
            sidecars = []
            app_containers = []
            for c in containers:
                if c.get("name", "") in KNOWN_SIDECARS:
                    sidecars.append(c.get("name", ""))
                else:
                    app_containers.append(c.get("name", ""))

            # Check for sidecar issues
            for cs in container_statuses:
                cname = cs.get("name", "")
                if cname in KNOWN_SIDECARS:
                    if not cs.get("ready", False):
                        waiting = cs.get("state", {}).get("waiting", {})
                        sidecar_issues.append(
                            {
                                "namespace": ns,
                                "pod": name,
                                "sidecar": cname,
                                "reason": waiting.get("reason", "Unknown"),
                                "message": waiting.get("message", "")[:200],
                                "restarts": cs.get("restartCount", 0),
                            }
                        )

            multi_container.append(
                {
                    "namespace": ns,
                    "name": name,
                    "total_containers": len(containers),
                    "app_containers": app_containers,
                    "sidecars": sidecars,
                    "all_ready": all(cs.get("ready", False) for cs in container_statuses),
                }
            )

        # Init container stuck
        if init_containers and status.get("phase") in ("Pending", "Init:Error", "Init:CrashLoopBackOff"):
            for idx, ist in enumerate(init_statuses):
                waiting = ist.get("state", {}).get("waiting", {})
                terminated = ist.get("state", {}).get("terminated", {})
                if waiting or (terminated and terminated.get("exitCode", 0) != 0):
                    init_stuck.append(
                        {
                            "namespace": ns,
                            "pod": name,
                            "init_container": ist.get("name", f"init-{idx}"),
                            "state": "waiting" if waiting else "terminated",
                            "reason": waiting.get("reason", terminated.get("reason", "")),
                            "message": waiting.get("message", terminated.get("message", ""))[:200],
                            "exit_code": terminated.get("exitCode"),
                            "restarts": ist.get("restartCount", 0),
                        }
                    )

    result = {
        "init_stuck": init_stuck,
        "sidecar_issues": sidecar_issues,
        "multi_container_pods": multi_container,
        "summary": {
            "multi_container_pods": len(multi_container),
            "init_stuck_count": len(init_stuck),
            "sidecar_issue_count": len(sidecar_issues),
            "total_sidecars_detected": sum(len(p["sidecars"]) for p in multi_container),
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


def get_init_stuck() -> List[Dict]:
    with _lock:
        return _last.get("init_stuck", []) if _last else []
