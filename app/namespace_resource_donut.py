"""Namespace resource donut charts — proportional allocation rings.

Produces donut/ring chart data showing resource allocation proportions
per namespace for CPU, memory, and pod counts side-by-side.
"""

import json
import logging
import re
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
    "#14b8a6",
    "#a855f7",
    "#f43f5e",
    "#22d3ee",
    "#facc15",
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


def _parse_cpu(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("n"):
        return float(s[:-1]) / 1e9
    if s.endswith("m"):
        return float(s[:-1]) / 1000
    return float(s)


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
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"donuts": {}, "summary": {}}

    ns_cpu: Dict[str, float] = defaultdict(float)
    ns_mem: Dict[str, float] = defaultdict(float)
    ns_pods: Dict[str, int] = defaultdict(int)

    for pod in pods.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        phase = pod.get("status", {}).get("phase", "")
        if phase not in ("Running", "Pending"):
            continue
        ns_pods[ns] += 1
        for c in pod.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            ns_cpu[ns] += _parse_cpu(req.get("cpu", "0"))
            ns_mem[ns] += _parse_mem_mi(req.get("memory", "0"))

    # Build donut slices (top 12 + "other")
    def _build_donut(data: Dict[str, float], unit: str) -> Dict:
        sorted_items = sorted(data.items(), key=lambda x: -x[1])
        slices = []
        other = 0.0
        for i, (ns, val) in enumerate(sorted_items):
            if i < 12:
                slices.append(
                    {
                        "label": ns,
                        "value": round(val, 2),
                        "color": _PALETTE[i % len(_PALETTE)],
                    }
                )
            else:
                other += val
        if other > 0:
            slices.append({"label": "other", "value": round(other, 2), "color": "#9ca3af"})
        total = sum(s["value"] for s in slices)
        for s in slices:
            s["percentage"] = round(s["value"] / total * 100, 1) if total > 0 else 0
        return {"slices": slices, "total": round(total, 2), "unit": unit, "chart_type": "donut"}

    donuts = {
        "cpu": _build_donut(ns_cpu, "cores"),
        "memory": _build_donut(ns_mem, "Mi"),
        "pods": _build_donut({k: float(v) for k, v in ns_pods.items()}, "pods"),
    }

    result = {
        "donuts": donuts,
        "summary": {
            "namespaces": len(ns_pods),
            "total_cpu_cores": round(sum(ns_cpu.values()), 2),
            "total_memory_mi": round(sum(ns_mem.values()), 0),
            "total_pods": sum(ns_pods.values()),
            "largest_ns_by_cpu": max(ns_cpu, key=ns_cpu.get) if ns_cpu else "",
            "largest_ns_by_pods": max(ns_pods, key=ns_pods.get) if ns_pods else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_donuts() -> Dict:
    with _lock:
        return _last.get("donuts", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
