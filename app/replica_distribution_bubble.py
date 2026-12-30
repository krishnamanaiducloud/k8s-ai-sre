"""Replica distribution bubble chart — workload sizing visualization.

Produces bubble chart data where each bubble represents a workload,
with x=CPU requests, y=memory requests, and size=replica count.
"""

import json
import logging
import re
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

_PALETTE = [
    "#3b82f6",
    "#10b981",
    "#f59e0b",
    "#ef4444",
    "#8b5cf6",
    "#06b6d4",
    "#ec4899",
    "#84cc16",
    "#f97316",
    "#6366f1",
]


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


def _parse_cpu_m(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("n"):
        return float(s[:-1]) / 1e6
    if s.endswith("m"):
        return float(s[:-1])
    return float(s) * 1000


def _parse_mem_mi(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("Ki"):
        return float(s[:-2]) / 1024
    if s.endswith("Mi"):
        return float(s[:-2])
    if s.endswith("Gi"):
        return float(s[:-2]) * 1024
    return float(s) / (1024 * 1024)


def analyze() -> Dict:
    deploys = _kube_json("get deployments --all-namespaces -o json")
    if not deploys:
        return {"bubbles": [], "summary": {}}

    bubbles = []
    ns_colors: Dict[str, str] = {}
    color_idx = 0

    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        replicas = dep.get("spec", {}).get("replicas", 1)
        containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])

        total_cpu_m = 0.0
        total_mem_mi = 0.0
        for c in containers:
            req = c.get("resources", {}).get("requests", {})
            total_cpu_m += _parse_cpu_m(req.get("cpu", "0"))
            total_mem_mi += _parse_mem_mi(req.get("memory", "0"))

        if ns not in ns_colors:
            ns_colors[ns] = _PALETTE[color_idx % len(_PALETTE)]
            color_idx += 1

        bubbles.append(
            {
                "id": f"{ns}/{name}",
                "label": name,
                "namespace": ns,
                "x": round(total_cpu_m, 0),
                "y": round(total_mem_mi, 0),
                "size": max(replicas * 5, 8),
                "replicas": replicas,
                "color": ns_colors[ns],
                "cpu_millicores": round(total_cpu_m, 0),
                "memory_mi": round(total_mem_mi, 0),
            }
        )

    bubbles.sort(key=lambda b: -(b["replicas"] * b["x"]))

    result = {
        "bubbles": bubbles[:100],
        "chart_config": {
            "chart_type": "bubble",
            "x_axis": {"label": "CPU Requests (millicores)", "unit": "m"},
            "y_axis": {"label": "Memory Requests (Mi)", "unit": "Mi"},
            "size_axis": {"label": "Replicas"},
            "legend": [{"namespace": ns, "color": c} for ns, c in list(ns_colors.items())[:10]],
        },
        "summary": {
            "total_workloads": len(bubbles),
            "namespaces": len(ns_colors),
            "largest_by_replicas": max(bubbles, key=lambda b: b["replicas"])["id"] if bubbles else "",
            "largest_by_cpu": max(bubbles, key=lambda b: b["x"])["id"] if bubbles else "",
            "total_replicas": sum(b["replicas"] for b in bubbles),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_bubbles() -> List[Dict]:
    with _lock:
        return _last.get("bubbles", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
