"""Pod status waffle chart — proportional grid visualization.

Produces waffle/unit chart data representing each pod as a cell
colored by status, giving an at-a-glance cluster health overview
similar to GitHub contribution grids.
"""

import json
import logging
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

_STATUS_COLORS = {
    "Running": "#22c55e",
    "Succeeded": "#86efac",
    "Pending": "#f59e0b",
    "Failed": "#ef4444",
    "CrashLoopBackOff": "#dc2626",
    "Unknown": "#9ca3af",
    "Terminating": "#6b7280",
    "ContainerCreating": "#38bdf8",
    "ImagePullBackOff": "#f97316",
    "Init": "#a78bfa",
}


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


def _classify_pod(pod: Dict) -> str:
    phase = pod.get("status", {}).get("phase", "Unknown")
    if phase == "Running":
        for cs in pod.get("status", {}).get("containerStatuses", []):
            waiting = cs.get("state", {}).get("waiting", {})
            reason = waiting.get("reason", "")
            if reason == "CrashLoopBackOff":
                return "CrashLoopBackOff"
            if reason == "ImagePullBackOff":
                return "ImagePullBackOff"
            if not cs.get("ready", False):
                return "Pending"
    elif phase == "Pending":
        for cs in pod.get("status", {}).get("initContainerStatuses", []):
            if cs.get("state", {}).get("running"):
                return "Init"
        for cs in pod.get("status", {}).get("containerStatuses", []):
            waiting = cs.get("state", {}).get("waiting", {})
            if waiting.get("reason") == "ContainerCreating":
                return "ContainerCreating"
    if pod.get("metadata", {}).get("deletionTimestamp"):
        return "Terminating"
    return phase


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"waffle": {}, "summary": {}}

    # Classify all pods
    cells = []
    ns_status = Counter()
    status_counts = Counter()

    for pod in pods.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        name = pod.get("metadata", {}).get("name", "")
        status = _classify_pod(pod)
        status_counts[status] += 1
        ns_status[(ns, status)] += 1
        cells.append(
            {
                "namespace": ns,
                "pod": name,
                "status": status,
                "color": _STATUS_COLORS.get(status, "#9ca3af"),
            }
        )

    # Grid layout: fill left-to-right, top-to-bottom, grouped by status
    cells.sort(
        key=lambda c: (
            0
            if c["status"] in ("Failed", "CrashLoopBackOff")
            else 1
            if c["status"] in ("Pending", "ImagePullBackOff")
            else 2,
            c["namespace"],
            c["pod"],
        )
    )

    # Calculate grid dimensions (aim for ~square)
    total = len(cells)
    cols = max(1, int(total**0.5) + 1)
    rows = (total + cols - 1) // cols

    # Assign grid positions
    for i, cell in enumerate(cells):
        cell["row"] = i // cols
        cell["col"] = i % cols

    # Build legend
    legend = [
        {"status": s, "count": c, "color": _STATUS_COLORS.get(s, "#9ca3af"), "pct": round(c / total * 100, 1)}
        for s, c in status_counts.most_common()
    ]

    waffle = {
        "cells": cells[:2000],
        "grid": {"rows": rows, "cols": cols, "total": total},
        "legend": legend,
        "chart_type": "waffle",
        "cell_size": max(4, min(20, int(400 / cols))),
        "gap": 1,
    }

    # Per-namespace breakdown
    ns_breakdown = {}
    for (ns, status), count in ns_status.items():
        if ns not in ns_breakdown:
            ns_breakdown[ns] = {}
        ns_breakdown[ns][status] = count

    result = {
        "waffle": waffle,
        "namespace_breakdown": ns_breakdown,
        "summary": {
            "total_pods": total,
            "healthy_pct": round(status_counts.get("Running", 0) / max(total, 1) * 100, 1),
            "statuses": dict(status_counts),
            "problematic": status_counts.get("CrashLoopBackOff", 0)
            + status_counts.get("Failed", 0)
            + status_counts.get("ImagePullBackOff", 0),
            "grid_dimensions": f"{rows}×{cols}",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_waffle() -> Dict:
    with _lock:
        return _last.get("waffle", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
