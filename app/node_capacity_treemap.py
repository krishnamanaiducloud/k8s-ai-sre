"""Node capacity treemap — hierarchical resource visualization.

Produces treemap data showing cluster → node → namespace resource
allocation for rendering as nested rectangles proportional to usage.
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
    nodes = _kube_json("get nodes -o json")
    pods = _kube_json("get pods --all-namespaces -o json")

    if not nodes:
        return {"treemap": {}, "summary": {}}

    # Node capacities
    node_data = {}
    for node in nodes.get("items", []):
        name = node.get("metadata", {}).get("name", "")
        alloc = node.get("status", {}).get("allocatable", {})
        node_data[name] = {
            "cpu": _parse_cpu(alloc.get("cpu", "0")),
            "memory_gi": _parse_mem_gi(alloc.get("memory", "0")),
        }

    # Pod requests grouped by node → namespace
    node_ns_usage: Dict[str, Dict[str, Dict]] = defaultdict(
        lambda: defaultdict(lambda: {"cpu": 0.0, "mem_gi": 0.0, "pods": 0})
    )

    if pods:
        for pod in pods.get("items", []):
            node_name = pod.get("spec", {}).get("nodeName", "")
            ns = pod.get("metadata", {}).get("namespace", "")
            if not node_name:
                continue
            for c in pod.get("spec", {}).get("containers", []):
                req = c.get("resources", {}).get("requests", {})
                node_ns_usage[node_name][ns]["cpu"] += _parse_cpu(req.get("cpu", "0"))
                node_ns_usage[node_name][ns]["mem_gi"] += _parse_mem_gi(req.get("memory", "0"))
            node_ns_usage[node_name][ns]["pods"] += 1

    # Build treemap hierarchy: root → nodes → namespaces
    treemap_children = []
    for node_name, capacity in node_data.items():
        ns_children = []
        for ns, usage in node_ns_usage.get(node_name, {}).items():
            ns_children.append(
                {
                    "name": ns,
                    "value": round(usage["cpu"] * 1000, 0),  # millicores for sizing
                    "cpu_cores": round(usage["cpu"], 3),
                    "memory_gi": round(usage["mem_gi"], 2),
                    "pods": usage["pods"],
                    "color_intensity": round(usage["cpu"] / capacity["cpu"] * 100, 1) if capacity["cpu"] > 0 else 0,
                }
            )
        ns_children.sort(key=lambda c: -c["value"])

        total_used_cpu = sum(u["cpu"] for u in node_ns_usage.get(node_name, {}).values())
        treemap_children.append(
            {
                "name": node_name,
                "value": round(capacity["cpu"] * 1000, 0),
                "total_cpu": round(capacity["cpu"], 2),
                "total_memory_gi": round(capacity["memory_gi"], 2),
                "used_cpu_pct": round(total_used_cpu / capacity["cpu"] * 100, 1) if capacity["cpu"] > 0 else 0,
                "children": ns_children[:15],
            }
        )

    treemap = {
        "name": "cluster",
        "children": treemap_children,
        "chart_type": "treemap",
        "color_scale": {"low": "#dcfce7", "mid": "#fef08a", "high": "#fecaca"},
    }

    result = {
        "treemap": treemap,
        "summary": {
            "total_nodes": len(node_data),
            "total_cpu_cores": round(sum(n["cpu"] for n in node_data.values()), 1),
            "total_memory_gi": round(sum(n["memory_gi"] for n in node_data.values()), 1),
            "namespaces_on_nodes": sum(len(ns) for ns in node_ns_usage.values()),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_treemap() -> Dict:
    with _lock:
        return _last.get("treemap", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
