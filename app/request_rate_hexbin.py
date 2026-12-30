"""Request rate hexbin — density scatter for resource vs performance.

Produces hexagonal binning data mapping workloads on a 2D plane
(x=CPU usage, y=restart rate) with hexagon color/opacity showing
density. Ideal for spotting clusters of misbehaving workloads.
"""

import json
import logging
import math
import re
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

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


def _hex_bin(points: List[Tuple[float, float]], hex_size: float = 50) -> List[Dict]:
    """Compute hexagonal bins for a set of 2D points."""
    bins: Dict[Tuple[int, int], List[Tuple[float, float]]] = defaultdict(list)

    for x, y in points:
        # Axial hex coordinates
        q = (2.0 / 3.0 * x) / hex_size
        r = (-1.0 / 3.0 * x + math.sqrt(3) / 3.0 * y) / hex_size
        # Round to nearest hex
        rq, rr = round(q), round(r)
        bins[(rq, rr)].append((x, y))

    hexagons = []
    for (q, r), pts in bins.items():
        # Convert back to pixel center
        cx = hex_size * (3.0 / 2.0 * q)
        cy = hex_size * (math.sqrt(3) / 2.0 * q + math.sqrt(3) * r)
        hexagons.append(
            {
                "q": q,
                "r": r,
                "cx": round(cx, 1),
                "cy": round(cy, 1),
                "count": len(pts),
                "avg_x": round(sum(p[0] for p in pts) / len(pts), 1),
                "avg_y": round(sum(p[1] for p in pts) / len(pts), 1),
            }
        )

    return hexagons


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"hexbin": {}, "summary": {}}

    # Compute per-workload: (total CPU millicores, total restarts)
    workloads: Dict[str, Dict] = {}

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        owner = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
        key = f"{ns}/{owner_clean}"

        if key not in workloads:
            workloads[key] = {"cpu_m": 0.0, "restarts": 0, "pods": 0}

        workloads[key]["pods"] += 1
        for cs in pod.get("status", {}).get("containerStatuses", []):
            workloads[key]["restarts"] += cs.get("restartCount", 0)
        for c in pod.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            workloads[key]["cpu_m"] += _parse_cpu_m(req.get("cpu", "0"))

    # Create point cloud
    points = []
    point_data = []
    for key, data in workloads.items():
        x = data["cpu_m"]
        y = float(data["restarts"])
        points.append((x, y))
        point_data.append({"id": key, "x": round(x, 1), "y": y, "pods": data["pods"]})

    # Compute hexbins
    max_x = max(p[0] for p in points) if points else 100
    hex_size = max(max_x / 15, 10)
    hexagons = _hex_bin(points, hex_size)

    # Color hexagons by count (density)
    max_count = max(h["count"] for h in hexagons) if hexagons else 1
    for h in hexagons:
        intensity = h["count"] / max_count
        h["color"] = _density_color(intensity)
        h["opacity"] = round(0.3 + intensity * 0.7, 2)

    hexagons.sort(key=lambda h: -h["count"])

    result = {
        "hexbin": {
            "hexagons": hexagons[:200],
            "points": point_data[:300],
            "hex_size": round(hex_size, 1),
            "chart_type": "hexbin",
            "x_axis": {"label": "CPU Requests (millicores)", "unit": "m"},
            "y_axis": {"label": "Container Restarts", "unit": ""},
            "color_scale": {"low": "#dbeafe", "mid": "#3b82f6", "high": "#1e3a8a"},
        },
        "hotspots": [{"center_x": h["avg_x"], "center_y": h["avg_y"], "count": h["count"]} for h in hexagons[:5]],
        "summary": {
            "workloads_plotted": len(point_data),
            "hexagons_rendered": len(hexagons),
            "densest_cluster_count": hexagons[0]["count"] if hexagons else 0,
            "high_restart_workloads": sum(1 for d in point_data if d["y"] > 10),
            "zero_request_workloads": sum(1 for d in point_data if d["x"] == 0),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _density_color(intensity: float) -> str:
    if intensity < 0.25:
        return "#dbeafe"
    if intensity < 0.5:
        return "#93c5fd"
    if intensity < 0.75:
        return "#3b82f6"
    return "#1e3a8a"


def get_hexbin() -> Dict:
    with _lock:
        return _last.get("hexbin", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
