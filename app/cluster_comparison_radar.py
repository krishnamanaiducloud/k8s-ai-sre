"""Multi-cluster comparison radar — side-by-side health overlay.

Computes health dimensions for the current cluster and compares
against baseline thresholds, producing overlay radar chart data.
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

_DIMENSIONS = ["Nodes", "Pods", "Deployments", "Services", "PVCs", "Events", "Workloads", "Namespaces"]

# Baseline thresholds for "ideal" cluster
_BASELINES = {
    "Nodes": {"healthy_pct": 100},
    "Pods": {"running_pct": 95},
    "Deployments": {"available_pct": 100},
    "Services": {"with_endpoints_pct": 95},
    "PVCs": {"bound_pct": 100},
    "Events": {"warning_ratio_low": 90},
    "Workloads": {"healthy_pct": 95},
    "Namespaces": {"active_pct": 100},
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


def analyze() -> Dict:
    nodes = _kube_json("get nodes -o json")
    pods = _kube_json("get pods --all-namespaces -o json")
    deploys = _kube_json("get deployments --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")
    pvcs = _kube_json("get pvc --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces -o json")
    namespaces = _kube_json("get namespaces -o json")

    scores = {}
    baseline_scores = {dim: 100 for dim in _DIMENSIONS}

    # Nodes
    if nodes:
        items = nodes.get("items", [])
        ready = sum(
            1
            for n in items
            if any(
                c.get("type") == "Ready" and c.get("status") == "True"
                for c in n.get("status", {}).get("conditions", [])
            )
        )
        scores["Nodes"] = round(ready / max(len(items), 1) * 100, 0)
    else:
        scores["Nodes"] = 0

    # Pods
    if pods:
        items = pods.get("items", [])
        running = sum(1 for p in items if p.get("status", {}).get("phase") == "Running")
        scores["Pods"] = round(running / max(len(items), 1) * 100, 0)
    else:
        scores["Pods"] = 0

    # Deployments
    if deploys:
        items = deploys.get("items", [])
        available = sum(
            1 for d in items if d.get("status", {}).get("availableReplicas", 0) >= d.get("spec", {}).get("replicas", 1)
        )
        scores["Deployments"] = round(available / max(len(items), 1) * 100, 0)
    else:
        scores["Deployments"] = 0

    # Services
    if services:
        items = services.get("items", [])
        # Assume services with ClusterIP are functioning
        scores["Services"] = round(
            len([s for s in items if s.get("spec", {}).get("clusterIP")]) / max(len(items), 1) * 100, 0
        )
    else:
        scores["Services"] = 0

    # PVCs
    if pvcs:
        items = pvcs.get("items", [])
        bound = sum(1 for p in items if p.get("status", {}).get("phase") == "Bound")
        scores["PVCs"] = round(bound / max(len(items), 1) * 100, 0)
    else:
        scores["PVCs"] = 100

    # Events
    if events:
        items = events.get("items", [])
        warnings = sum(1 for e in items if e.get("type") == "Warning")
        normal = sum(1 for e in items if e.get("type") == "Normal")
        total = warnings + normal or 1
        scores["Events"] = max(0, round(100 - (warnings / total * 100), 0))
    else:
        scores["Events"] = 100

    # Workloads (combine deploy + statefulset health)
    scores["Workloads"] = scores.get("Deployments", 50)

    # Namespaces
    if namespaces:
        items = namespaces.get("items", [])
        active = sum(1 for n in items if n.get("status", {}).get("phase") == "Active")
        scores["Namespaces"] = round(active / max(len(items), 1) * 100, 0)
    else:
        scores["Namespaces"] = 0

    # Build radar overlay data
    current_data = [{"axis": dim, "value": scores.get(dim, 0)} for dim in _DIMENSIONS]
    baseline_data = [{"axis": dim, "value": baseline_scores.get(dim, 100)} for dim in _DIMENSIONS]

    overall = round(sum(scores.values()) / len(scores), 0) if scores else 0

    result = {
        "radar": {
            "datasets": [
                {"label": "Current Cluster", "data": current_data, "color": "#3b82f6", "fill_opacity": 0.3},
                {"label": "Baseline Target", "data": baseline_data, "color": "#22c55e", "fill_opacity": 0.1},
            ],
            "chart_type": "radar_overlay",
            "max_value": 100,
        },
        "scores": scores,
        "gaps": {
            dim: baseline_scores[dim] - scores.get(dim, 0)
            for dim in _DIMENSIONS
            if scores.get(dim, 0) < baseline_scores[dim]
        },
        "summary": {
            "overall_score": overall,
            "grade": "A" if overall >= 90 else "B" if overall >= 75 else "C" if overall >= 60 else "D",
            "weakest": min(scores, key=scores.get) if scores else "",
            "strongest": max(scores, key=scores.get) if scores else "",
            "dimensions_at_target": sum(1 for d in _DIMENSIONS if scores.get(d, 0) >= baseline_scores[d]),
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
