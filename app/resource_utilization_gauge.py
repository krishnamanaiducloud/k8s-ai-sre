"""Resource utilization gauges — real-time cluster gauge panel.

Produces gauge/donut chart data for CPU, memory, pod count, and PVC
utilization at cluster and per-node level.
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
        return {"gauges": [], "summary": {}}

    total_cpu = 0.0
    total_mem = 0.0
    total_pods_cap = 0
    req_cpu = 0.0
    req_mem = 0.0
    running_pods = 0

    for node in nodes.get("items", []):
        alloc = node.get("status", {}).get("allocatable", {})
        total_cpu += _parse_cpu(alloc.get("cpu", "0"))
        total_mem += _parse_mem_gi(alloc.get("memory", "0"))
        total_pods_cap += int(alloc.get("pods", "110"))

    if pods:
        for pod in pods.get("items", []):
            if pod.get("status", {}).get("phase") == "Running":
                running_pods += 1
            for c in pod.get("spec", {}).get("containers", []):
                req = c.get("resources", {}).get("requests", {})
                req_cpu += _parse_cpu(req.get("cpu", "0"))
                req_mem += _parse_mem_gi(req.get("memory", "0"))

    cpu_pct = round(req_cpu / total_cpu * 100, 1) if total_cpu > 0 else 0
    mem_pct = round(req_mem / total_mem * 100, 1) if total_mem > 0 else 0
    pod_pct = round(running_pods / total_pods_cap * 100, 1) if total_pods_cap > 0 else 0

    gauges = [
        {
            "id": "cpu",
            "label": "CPU Requests",
            "value": cpu_pct,
            "max": 100,
            "unit": "%",
            "used": round(req_cpu, 2),
            "total": round(total_cpu, 2),
            "used_unit": "cores",
            "color": _gauge_color(cpu_pct),
            "chart_type": "gauge",
        },
        {
            "id": "memory",
            "label": "Memory Requests",
            "value": mem_pct,
            "max": 100,
            "unit": "%",
            "used": round(req_mem, 1),
            "total": round(total_mem, 1),
            "used_unit": "Gi",
            "color": _gauge_color(mem_pct),
            "chart_type": "gauge",
        },
        {
            "id": "pods",
            "label": "Pod Capacity",
            "value": pod_pct,
            "max": 100,
            "unit": "%",
            "used": running_pods,
            "total": total_pods_cap,
            "used_unit": "pods",
            "color": _gauge_color(pod_pct),
            "chart_type": "gauge",
        },
        {
            "id": "nodes",
            "label": "Node Health",
            "value": _node_health_pct(nodes),
            "max": 100,
            "unit": "%",
            "color": _gauge_color(_node_health_pct(nodes)),
            "chart_type": "gauge",
        },
    ]

    result = {
        "gauges": gauges,
        "summary": {
            "cpu_pct": cpu_pct,
            "memory_pct": mem_pct,
            "pod_pct": pod_pct,
            "node_health_pct": _node_health_pct(nodes),
            "total_nodes": len(nodes.get("items", [])),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _gauge_color(pct: float) -> str:
    if pct < 60:
        return "#22c55e"
    if pct < 80:
        return "#f59e0b"
    return "#ef4444"


def _node_health_pct(nodes: Dict) -> float:
    items = nodes.get("items", [])
    if not items:
        return 0
    ready = sum(
        1
        for n in items
        if any(
            c.get("type") == "Ready" and c.get("status") == "True" for c in n.get("status", {}).get("conditions", [])
        )
    )
    return round(ready / len(items) * 100, 1)


def get_gauges() -> List[Dict]:
    with _lock:
        return _last.get("gauges", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
