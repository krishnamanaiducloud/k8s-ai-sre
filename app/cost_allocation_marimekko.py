"""Cost allocation Marimekko chart — two-dimensional proportional view.

Produces Marimekko/Mosaic chart data where column width represents
namespace total cost and segment height represents cost breakdown
by resource type (CPU vs memory vs storage).
"""

import json
import logging
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_CPU_COST = float(os.environ.get("CPU_COST_PER_CORE_HOUR", "0.032"))
_MEM_COST = float(os.environ.get("MEM_COST_PER_GI_HOUR", "0.004"))
_DISK_COST = float(os.environ.get("DISK_COST_PER_GI_MONTH", "0.10"))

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


def _parse_cpu(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("n"):
        return float(s[:-1]) / 1e9
    if s.endswith("m"):
        return float(s[:-1]) / 1000
    return float(s)


def _parse_mem_gi(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("Ki"):
        return float(s[:-2]) / 1024 / 1024
    if s.endswith("Mi"):
        return float(s[:-2]) / 1024
    if s.endswith("Gi"):
        return float(s[:-2])
    return float(s) / (1024**3)


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    pvcs = _kube_json("get pvc --all-namespaces -o json")

    if not pods:
        return {"marimekko": {}, "summary": {}}

    ns_costs: Dict[str, Dict[str, float]] = defaultdict(lambda: {"cpu": 0.0, "memory": 0.0, "storage": 0.0})

    # Compute CPU and memory costs
    for pod in pods.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        for c in pod.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            cpu_cores = _parse_cpu(req.get("cpu", "0"))
            mem_gi = _parse_mem_gi(req.get("memory", "0"))
            ns_costs[ns]["cpu"] += cpu_cores * _CPU_COST * 730
            ns_costs[ns]["memory"] += mem_gi * _MEM_COST * 730

    # Compute storage costs from PVCs
    if pvcs:
        for pvc in pvcs.get("items", []):
            ns = pvc.get("metadata", {}).get("namespace", "")
            cap = pvc.get("status", {}).get("capacity", {}).get("storage", "")
            if not cap:
                cap = pvc.get("spec", {}).get("resources", {}).get("requests", {}).get("storage", "")
            gi = _parse_mem_gi(cap)
            ns_costs[ns]["storage"] += gi * _DISK_COST

    # Build Marimekko columns
    columns = []
    total_cost = sum(sum(v.values()) for v in ns_costs.values())

    for ns, costs in sorted(ns_costs.items(), key=lambda x: -sum(x[1].values())):
        ns_total = sum(costs.values())
        if ns_total < 0.01:
            continue
        columns.append(
            {
                "namespace": ns,
                "width": round(ns_total / max(total_cost, 1) * 100, 2),
                "total_cost": round(ns_total, 2),
                "segments": [
                    {
                        "category": "CPU",
                        "value": round(costs["cpu"], 2),
                        "height": round(costs["cpu"] / max(ns_total, 0.01) * 100, 1),
                        "color": "#3b82f6",
                    },
                    {
                        "category": "Memory",
                        "value": round(costs["memory"], 2),
                        "height": round(costs["memory"] / max(ns_total, 0.01) * 100, 1),
                        "color": "#10b981",
                    },
                    {
                        "category": "Storage",
                        "value": round(costs["storage"], 2),
                        "height": round(costs["storage"] / max(ns_total, 0.01) * 100, 1),
                        "color": "#f59e0b",
                    },
                ],
            }
        )

    marimekko = {
        "columns": columns[:20],
        "total_cost": round(total_cost, 2),
        "chart_type": "marimekko",
        "config": {
            "x_label": "Namespace (width = total cost proportion)",
            "y_label": "Resource Type Distribution",
            "unit": "USD/month",
            "gap": 2,
            "categories": [
                {"key": "CPU", "color": "#3b82f6"},
                {"key": "Memory", "color": "#10b981"},
                {"key": "Storage", "color": "#f59e0b"},
            ],
        },
    }

    result = {
        "marimekko": marimekko,
        "summary": {
            "total_monthly_cost": round(total_cost, 2),
            "namespaces": len(columns),
            "cpu_cost_pct": round(sum(c["cpu"] for c in ns_costs.values()) / max(total_cost, 1) * 100, 1),
            "memory_cost_pct": round(sum(c["memory"] for c in ns_costs.values()) / max(total_cost, 1) * 100, 1),
            "storage_cost_pct": round(sum(c["storage"] for c in ns_costs.values()) / max(total_cost, 1) * 100, 1),
            "costliest_namespace": columns[0]["namespace"] if columns else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_marimekko() -> Dict:
    with _lock:
        return _last.get("marimekko", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
