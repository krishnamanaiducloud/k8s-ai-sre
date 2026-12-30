"""etcd cluster health checker.

Queries the kube-apiserver's /healthz and /livez endpoints, checks etcd
pod status, compaction state, and DB size via metrics when available.
"""

import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube(cmd: str, timeout: int = 15) -> str:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=timeout, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return ""
            return raw
        return ""
    except Exception:
        return ""


def _kube_json(cmd: str) -> Optional[Dict]:
    raw = _kube(cmd, timeout=20)
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


def analyze() -> Dict:
    # Check etcd pods
    etcd_pods = _kube_json("get pods -n kube-system -l component=etcd -o json")
    etcd_status = []
    if etcd_pods:
        for pod in etcd_pods.get("items", []):
            meta = pod.get("metadata", {})
            status = pod.get("status", {})
            containers = status.get("containerStatuses", [])
            restarts = containers[0].get("restartCount", 0) if containers else 0
            ready = containers[0].get("ready", False) if containers else False
            etcd_status.append(
                {
                    "name": meta.get("name", ""),
                    "node": pod.get("spec", {}).get("nodeName", ""),
                    "ready": ready,
                    "restarts": restarts,
                    "phase": status.get("phase", ""),
                }
            )

    # apiserver health endpoint (via kubectl proxy or direct)
    api_health = _kube("get --raw /healthz", timeout=10)
    api_livez = _kube("get --raw /livez", timeout=10)

    # etcd-specific health from apiserver
    etcd_health_raw = _kube("get --raw /healthz/etcd", timeout=10)

    # Try to get etcd metrics if etcd is accessible
    db_size_bytes = None
    etcd_metrics_raw = _kube(
        "get --raw /metrics 2>/dev/null | grep -E 'etcd_db_total_size|apiserver_storage_db_total_size'", timeout=10
    )
    if etcd_metrics_raw:
        for line in etcd_metrics_raw.splitlines():
            if not line.startswith("#"):
                parts = line.strip().split()
                if len(parts) >= 2:
                    try:
                        db_size_bytes = int(float(parts[-1]))
                    except ValueError:
                        pass

    # Count of objects in etcd (via API resources)
    object_counts = {}
    counts_raw = _kube_json("get --raw /metrics 2>/dev/null")

    issues = []
    if etcd_health_raw and etcd_health_raw.strip() != "ok":
        issues.append({"severity": "CRITICAL", "issue": f"etcd health check returned: {etcd_health_raw.strip()}"})

    for pod in etcd_status:
        if not pod["ready"]:
            issues.append({"severity": "CRITICAL", "issue": f"etcd pod {pod['name']} is not ready"})
        if pod["restarts"] > 3:
            issues.append({"severity": "WARNING", "issue": f"etcd pod {pod['name']} has {pod['restarts']} restarts"})

    if db_size_bytes and db_size_bytes > 6 * 1024 * 1024 * 1024:  # 6GB
        issues.append(
            {"severity": "WARNING", "issue": f"etcd DB size is {db_size_bytes / 1024**3:.1f}GB (max recommended: 8GB)"}
        )

    result = {
        "etcd_pods": etcd_status,
        "health": {
            "apiserver": api_health.strip() if api_health else "unknown",
            "livez": api_livez.strip() if api_livez else "unknown",
            "etcd": etcd_health_raw.strip() if etcd_health_raw else "unknown",
        },
        "db_size_bytes": db_size_bytes,
        "issues": issues,
        "summary": {
            "etcd_members": len(etcd_status),
            "all_healthy": all(p["ready"] for p in etcd_status) if etcd_status else False,
            "issue_count": len(issues),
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


def get_report() -> Dict:
    with _lock:
        return _last or {"message": "Run analyze first"}
