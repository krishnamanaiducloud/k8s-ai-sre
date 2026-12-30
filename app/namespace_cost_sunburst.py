"""Namespace cost sunburst — hierarchical cost visualization.

Produces sunburst/donut chart data showing cost distribution:
cluster → namespace → workload → container.
"""

import json
import logging
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_CPU_COST_HOUR = float(os.environ.get("CPU_COST_PER_CORE_HOUR", "0.032"))
_MEM_COST_HOUR = float(os.environ.get("MEM_COST_PER_GI_HOUR", "0.004"))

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
    if not pods:
        return {"sunburst": {}, "summary": {}}

    # Hierarchy: namespace → workload → container
    import re

    ns_data: Dict[str, Dict[str, Dict[str, Dict]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(lambda: {"cpu": 0.0, "mem_gi": 0.0}))
    )

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        owner = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)

        for c in pod.get("spec", {}).get("containers", []):
            cname = c.get("name", "")
            req = c.get("resources", {}).get("requests", {})
            cpu = _parse_cpu(req.get("cpu", "0"))
            mem = _parse_mem_gi(req.get("memory", "0"))
            ns_data[ns][owner_clean][cname]["cpu"] += cpu
            ns_data[ns][owner_clean][cname]["mem_gi"] += mem

    # Build sunburst
    total_cost = 0.0
    ns_children = []
    for ns, workloads in ns_data.items():
        wl_children = []
        ns_cost = 0.0
        for wl_name, containers in workloads.items():
            c_children = []
            wl_cost = 0.0
            for c_name, res in containers.items():
                cost = res["cpu"] * _CPU_COST_HOUR * 730 + res["mem_gi"] * _MEM_COST_HOUR * 730
                wl_cost += cost
                c_children.append(
                    {
                        "name": c_name,
                        "value": round(cost, 2),
                        "cpu_cores": round(res["cpu"], 3),
                        "memory_gi": round(res["mem_gi"], 3),
                    }
                )
            ns_cost += wl_cost
            wl_children.append(
                {
                    "name": wl_name,
                    "value": round(wl_cost, 2),
                    "children": c_children[:10],
                }
            )
        total_cost += ns_cost
        wl_children.sort(key=lambda w: -w["value"])
        ns_children.append(
            {
                "name": ns,
                "value": round(ns_cost, 2),
                "children": wl_children[:15],
            }
        )

    ns_children.sort(key=lambda n: -n["value"])

    sunburst = {
        "name": "cluster",
        "value": round(total_cost, 2),
        "children": ns_children[:30],
        "chart_type": "sunburst",
        "unit": "USD/month",
        "color_palette": [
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
        ],
    }

    result = {
        "sunburst": sunburst,
        "summary": {
            "total_monthly_cost_usd": round(total_cost, 2),
            "namespaces": len(ns_children),
            "top_namespace": ns_children[0]["name"] if ns_children else "",
            "top_namespace_cost": ns_children[0]["value"] if ns_children else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_sunburst() -> Dict:
    with _lock:
        return _last.get("sunburst", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
