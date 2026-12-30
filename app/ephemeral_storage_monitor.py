"""Ephemeral storage pressure monitor.

Tracks ephemeral-storage usage per node, flags pods without limits,
and detects nodes approaching eviction thresholds.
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
    nodes = _kube_json("get nodes -o json")
    pods = _kube_json("get pods --all-namespaces -o json")

    node_storage = []
    pods_no_limits = []

    if nodes:
        for node in nodes.get("items", []):
            name = node.get("metadata", {}).get("name", "")
            alloc = node.get("status", {}).get("allocatable", {})
            cap = node.get("status", {}).get("capacity", {})
            ephemeral_alloc = alloc.get("ephemeral-storage", "0")
            ephemeral_cap = cap.get("ephemeral-storage", "0")

            conditions = node.get("status", {}).get("conditions", [])
            disk_pressure = any(c.get("type") == "DiskPressure" and c.get("status") == "True" for c in conditions)

            node_storage.append(
                {
                    "name": name,
                    "allocatable": ephemeral_alloc,
                    "capacity": ephemeral_cap,
                    "disk_pressure": disk_pressure,
                }
            )

    if pods:
        for pod in pods.get("items", []):
            meta = pod.get("metadata", {})
            for c in pod.get("spec", {}).get("containers", []):
                limits = c.get("resources", {}).get("limits", {})
                requests = c.get("resources", {}).get("requests", {})
                if "ephemeral-storage" not in limits:
                    pods_no_limits.append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "pod": meta.get("name", ""),
                            "container": c.get("name", ""),
                            "has_request": "ephemeral-storage" in requests,
                        }
                    )

    result = {
        "nodes": node_storage,
        "pods_without_ephemeral_limits": pods_no_limits[:100],
        "summary": {
            "total_nodes": len(node_storage),
            "nodes_with_pressure": sum(1 for n in node_storage if n["disk_pressure"]),
            "pods_no_ephemeral_limit": len(pods_no_limits),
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
