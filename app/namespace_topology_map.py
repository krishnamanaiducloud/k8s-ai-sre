"""Namespace topology map — zoomable circle-pack layout.

Produces circle packing data where the outermost circle is the cluster,
intermediate circles are namespaces (sized by resource), and innermost
circles are individual workloads. Supports drill-down interactions.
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


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"circle_pack": {}, "summary": {}}

    # Build hierarchy: namespace → workload → pods
    ns_workloads: Dict[str, Dict[str, Dict]] = defaultdict(
        lambda: defaultdict(lambda: {"cpu_m": 0.0, "pods": 0, "healthy": 0})
    )

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        owner = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
        phase = pod.get("status", {}).get("phase", "")

        cpu_total = 0.0
        for c in pod.get("spec", {}).get("containers", []):
            cpu_total += _parse_cpu_m(c.get("resources", {}).get("requests", {}).get("cpu", "0"))

        ns_workloads[ns][owner_clean]["cpu_m"] += cpu_total
        ns_workloads[ns][owner_clean]["pods"] += 1
        if phase == "Running":
            ns_workloads[ns][owner_clean]["healthy"] += 1

    # Build circle pack hierarchy
    palette = [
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

    ns_children = []
    color_idx = 0

    for ns, workloads in sorted(ns_workloads.items(), key=lambda x: -sum(w["cpu_m"] for w in x[1].values())):
        ns_color = palette[color_idx % len(palette)]
        color_idx += 1

        wl_children = []
        for wl_name, data in sorted(workloads.items(), key=lambda x: -x[1]["cpu_m"])[:20]:
            health_ratio = data["healthy"] / max(data["pods"], 1)
            wl_children.append(
                {
                    "name": wl_name,
                    "value": max(round(data["cpu_m"], 0), 1),
                    "pods": data["pods"],
                    "healthy": data["healthy"],
                    "health_color": "#22c55e"
                    if health_ratio >= 0.9
                    else "#f59e0b"
                    if health_ratio >= 0.5
                    else "#ef4444",
                }
            )

        ns_cpu = sum(w["cpu_m"] for w in workloads.values())
        ns_pods = sum(w["pods"] for w in workloads.values())

        ns_children.append(
            {
                "name": ns,
                "value": max(round(ns_cpu, 0), 1),
                "pods": ns_pods,
                "workloads": len(workloads),
                "color": ns_color,
                "children": wl_children,
            }
        )

    ns_children.sort(key=lambda n: -n["value"])

    circle_pack = {
        "name": "cluster",
        "children": ns_children[:25],
        "chart_type": "circle_pack",
        "config": {
            "padding": 3,
            "label_min_radius": 20,
            "zoom_enabled": True,
            "tooltip_fields": ["pods", "workloads", "value"],
            "opacity_depth": [1.0, 0.7, 0.5],
        },
    }

    result = {
        "circle_pack": circle_pack,
        "summary": {
            "namespaces": len(ns_children),
            "total_workloads": sum(n["workloads"] for n in ns_children),
            "total_pods": sum(n["pods"] for n in ns_children),
            "largest_namespace": ns_children[0]["name"] if ns_children else "",
            "largest_ns_cpu_m": ns_children[0]["value"] if ns_children else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_circle_pack() -> Dict:
    with _lock:
        return _last.get("circle_pack", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
