"""Resource parallel coordinates — multi-dimensional workload comparison.

Produces parallel coordinates plot data where each axis represents a
resource dimension (CPU req, CPU limit, mem req, mem limit, replicas,
restarts) enabling pattern detection across workloads.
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
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"parallel_coords": {}, "summary": {}}

    # Group by workload
    workloads: Dict[str, Dict] = {}

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        owner = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
        key = f"{ns}/{owner_clean}"

        if key not in workloads:
            workloads[key] = {
                "cpu_req": 0,
                "cpu_lim": 0,
                "mem_req": 0,
                "mem_lim": 0,
                "replicas": 0,
                "restarts": 0,
                "containers": 0,
            }

        workloads[key]["replicas"] += 1
        for cs in pod.get("status", {}).get("containerStatuses", []):
            workloads[key]["restarts"] += cs.get("restartCount", 0)

        for c in pod.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            lim = c.get("resources", {}).get("limits", {})
            workloads[key]["cpu_req"] += _parse_cpu_m(req.get("cpu", "0"))
            workloads[key]["cpu_lim"] += _parse_cpu_m(lim.get("cpu", "0"))
            workloads[key]["mem_req"] += _parse_mem_mi(req.get("memory", "0"))
            workloads[key]["mem_lim"] += _parse_mem_mi(lim.get("memory", "0"))
            workloads[key]["containers"] += 1

    # Build axes and lines
    axes = [
        {"key": "cpu_req", "label": "CPU Request (m)", "unit": "m", "color": "#3b82f6"},
        {"key": "cpu_lim", "label": "CPU Limit (m)", "unit": "m", "color": "#6366f1"},
        {"key": "mem_req", "label": "Mem Request (Mi)", "unit": "Mi", "color": "#10b981"},
        {"key": "mem_lim", "label": "Mem Limit (Mi)", "unit": "Mi", "color": "#14b8a6"},
        {"key": "replicas", "label": "Replicas", "unit": "", "color": "#f59e0b"},
        {"key": "restarts", "label": "Restarts", "unit": "", "color": "#ef4444"},
    ]

    # Compute min/max for normalization
    for axis in axes:
        values = [w[axis["key"]] for w in workloads.values()]
        axis["min"] = round(min(values), 1) if values else 0
        axis["max"] = round(max(values), 1) if values else 1

    # Build lines (each workload = one polyline)
    lines = []
    sorted_wl = sorted(workloads.items(), key=lambda x: -x[1]["cpu_req"])[:80]

    for wl_key, vals in sorted_wl:
        ns, name = wl_key.split("/", 1) if "/" in wl_key else ("", wl_key)
        # Normalize values to 0-1 for rendering
        normalized = {}
        for axis in axes:
            range_val = axis["max"] - axis["min"]
            normalized[axis["key"]] = round((vals[axis["key"]] - axis["min"]) / range_val if range_val > 0 else 0.5, 3)

        # Color by health: green if no restarts, yellow if some, red if many
        health_color = "#22c55e" if vals["restarts"] == 0 else "#f59e0b" if vals["restarts"] < 10 else "#ef4444"

        lines.append(
            {
                "id": wl_key,
                "name": name,
                "namespace": ns,
                "values": {k: round(v, 1) for k, v in vals.items()},
                "normalized": normalized,
                "color": health_color,
                "opacity": 0.6,
            }
        )

    result = {
        "parallel_coords": {
            "axes": axes,
            "lines": lines,
            "chart_type": "parallel_coordinates",
            "config": {
                "brush_enabled": True,
                "highlight_on_hover": True,
                "axis_spacing": 120,
            },
        },
        "summary": {
            "workloads_plotted": len(lines),
            "axes_count": len(axes),
            "high_restart_workloads": sum(1 for line in lines if line["values"]["restarts"] > 10),
            "over_provisioned": sum(1 for line in lines if line["values"]["cpu_lim"] > line["values"]["cpu_req"] * 3),
            "no_limits_set": sum(
                1 for line in lines if line["values"]["cpu_lim"] == 0 and line["values"]["cpu_req"] > 0
            ),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_parallel_coords() -> Dict:
    with _lock:
        return _last.get("parallel_coords", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
