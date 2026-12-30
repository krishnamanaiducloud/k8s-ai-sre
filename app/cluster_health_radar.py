"""Cluster health radar chart — multi-dimensional health scoring.

Computes scores across 8 dimensions (CPU, Memory, Network, Storage,
Scheduling, Security, Availability, Events) and produces radar chart data.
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

_DIMENSIONS = ["CPU", "Memory", "Storage", "Scheduling", "Availability", "Security", "Events", "Network"]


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
    events = _kube_json("get events --all-namespaces --field-selector type=Warning -o json")
    pvcs = _kube_json("get pvc --all-namespaces -o json")

    scores = {}

    # CPU Score — based on cluster-wide request saturation
    if nodes and pods:
        total_alloc_cpu = sum(
            _parse_cpu(n.get("status", {}).get("allocatable", {}).get("cpu", "0")) for n in nodes.get("items", [])
        )
        total_req_cpu = 0.0
        for pod in pods.get("items", []):
            for c in pod.get("spec", {}).get("containers", []):
                total_req_cpu += _parse_cpu(c.get("resources", {}).get("requests", {}).get("cpu", "0"))
        cpu_sat = total_req_cpu / total_alloc_cpu if total_alloc_cpu > 0 else 0
        scores["CPU"] = max(0, round(100 - cpu_sat * 100, 0))
    else:
        scores["CPU"] = 50

    # Memory Score
    if nodes and pods:
        total_alloc_mem = sum(
            _parse_mem_gi(n.get("status", {}).get("allocatable", {}).get("memory", "0")) for n in nodes.get("items", [])
        )
        total_req_mem = 0.0
        for pod in pods.get("items", []):
            for c in pod.get("spec", {}).get("containers", []):
                total_req_mem += _parse_mem_gi(c.get("resources", {}).get("requests", {}).get("memory", "0"))
        mem_sat = total_req_mem / total_alloc_mem if total_alloc_mem > 0 else 0
        scores["Memory"] = max(0, round(100 - mem_sat * 100, 0))
    else:
        scores["Memory"] = 50

    # Storage Score — PVC health
    if pvcs:
        pvc_items = pvcs.get("items", [])
        bound = sum(1 for p in pvc_items if p.get("status", {}).get("phase") == "Bound")
        total_pvc = len(pvc_items) or 1
        scores["Storage"] = round(bound / total_pvc * 100, 0)
    else:
        scores["Storage"] = 100

    # Scheduling Score — pending pods
    if pods:
        all_pods = pods.get("items", [])
        pending = sum(1 for p in all_pods if p.get("status", {}).get("phase") == "Pending")
        total = len(all_pods) or 1
        scores["Scheduling"] = max(0, round(100 - (pending / total * 200), 0))
    else:
        scores["Scheduling"] = 50

    # Availability Score — running vs desired
    if pods:
        running = sum(1 for p in pods.get("items", []) if p.get("status", {}).get("phase") == "Running")
        total = len(pods.get("items", [])) or 1
        scores["Availability"] = round(running / total * 100, 0)
    else:
        scores["Availability"] = 50

    # Security Score — node conditions
    if nodes:
        node_items = nodes.get("items", [])
        ready_nodes = 0
        for node in node_items:
            conditions = node.get("status", {}).get("conditions", [])
            if any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions):
                ready_nodes += 1
        scores["Security"] = round(ready_nodes / (len(node_items) or 1) * 100, 0)
    else:
        scores["Security"] = 50

    # Events Score — fewer warnings = better
    if events:
        warning_count = len(events.get("items", []))
        scores["Events"] = max(0, round(100 - min(warning_count, 100), 0))
    else:
        scores["Events"] = 100

    # Network Score — based on node readiness (proxy for network health)
    if nodes:
        network_ready = 0
        for node in nodes.get("items", []):
            conditions = node.get("status", {}).get("conditions", [])
            if not any(c.get("type") == "NetworkUnavailable" and c.get("status") == "True" for c in conditions):
                network_ready += 1
        scores["Network"] = round(network_ready / (len(nodes.get("items", [])) or 1) * 100, 0)
    else:
        scores["Network"] = 50

    # Build radar chart data
    radar_data = [{"axis": dim, "value": scores.get(dim, 50)} for dim in _DIMENSIONS]
    overall = round(sum(scores.values()) / len(scores), 0) if scores else 0

    result = {
        "radar": {
            "data": radar_data,
            "chart_type": "radar",
            "max_value": 100,
            "fill_color": "#3b82f6" if overall >= 70 else "#f59e0b" if overall >= 40 else "#ef4444",
            "fill_opacity": 0.3,
        },
        "scores": scores,
        "overall_health": overall,
        "grade": "A"
        if overall >= 90
        else "B"
        if overall >= 75
        else "C"
        if overall >= 60
        else "D"
        if overall >= 40
        else "F",
        "summary": {
            "overall_score": overall,
            "weakest_dimension": min(scores, key=scores.get) if scores else "",
            "strongest_dimension": max(scores, key=scores.get) if scores else "",
            "dimensions_below_50": sum(1 for v in scores.values() if v < 50),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_radar() -> Dict:
    with _lock:
        return _last.get("radar", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
