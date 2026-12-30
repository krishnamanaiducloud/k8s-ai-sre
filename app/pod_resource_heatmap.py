"""Pod resource utilization heatmap — visual node×pod CPU/memory grid.

Produces heatmap data showing resource saturation per pod per node,
suitable for rendering as a color-coded grid in the UI.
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
    nodes = _kube_json("get nodes -o json")
    pods = _kube_json("get pods --all-namespaces -o json")
    top_pods = _kube_json("top pods --all-namespaces --no-headers -o json") if False else None

    if not nodes or not pods:
        return {"heatmap": {"rows": [], "columns": []}, "summary": {}}

    node_alloc = {}
    node_names = []
    for node in nodes.get("items", []):
        name = node.get("metadata", {}).get("name", "")
        alloc = node.get("status", {}).get("allocatable", {})
        node_alloc[name] = {
            "cpu": _parse_cpu(alloc.get("cpu", "0")),
            "memory_mi": _parse_mem_mi(alloc.get("memory", "0")),
        }
        node_names.append(name)

    # Build pod-level request/limit data per node
    cells = []
    node_usage = {n: {"cpu_req": 0, "mem_req": 0, "pod_count": 0} for n in node_names}

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        pname = meta.get("name", "")
        node_name = pod.get("spec", {}).get("nodeName", "")
        phase = pod.get("status", {}).get("phase", "")

        if not node_name or phase not in ("Running", "Pending"):
            continue

        pod_cpu_req = 0.0
        pod_mem_req = 0.0
        for c in pod.get("spec", {}).get("containers", []):
            res = c.get("resources", {})
            req = res.get("requests", {})
            pod_cpu_req += _parse_cpu(req.get("cpu", "0"))
            pod_mem_req += _parse_mem_mi(req.get("memory", "0"))

        na = node_alloc.get(node_name, {"cpu": 1, "memory_mi": 1024})
        cpu_pct = round(pod_cpu_req / na["cpu"] * 100, 1) if na["cpu"] > 0 else 0
        mem_pct = round(pod_mem_req / na["memory_mi"] * 100, 1) if na["memory_mi"] > 0 else 0

        cells.append(
            {
                "node": node_name,
                "namespace": ns,
                "pod": pname,
                "cpu_request_cores": round(pod_cpu_req, 3),
                "mem_request_mi": round(pod_mem_req, 1),
                "cpu_pct_of_node": cpu_pct,
                "mem_pct_of_node": mem_pct,
                "intensity": round((cpu_pct + mem_pct) / 2, 1),
            }
        )

        if node_name in node_usage:
            node_usage[node_name]["cpu_req"] += pod_cpu_req
            node_usage[node_name]["mem_req"] += pod_mem_req
            node_usage[node_name]["pod_count"] += 1

    # Node-level aggregation for column summary
    columns = []
    for n in node_names:
        na = node_alloc[n]
        nu = node_usage[n]
        columns.append(
            {
                "node": n,
                "total_cpu": round(na["cpu"], 2),
                "total_mem_mi": round(na["memory_mi"], 0),
                "used_cpu": round(nu["cpu_req"], 2),
                "used_mem_mi": round(nu["mem_req"], 0),
                "cpu_saturation_pct": round(nu["cpu_req"] / na["cpu"] * 100, 1) if na["cpu"] > 0 else 0,
                "mem_saturation_pct": round(nu["mem_req"] / na["memory_mi"] * 100, 1) if na["memory_mi"] > 0 else 0,
                "pod_count": nu["pod_count"],
            }
        )

    cells.sort(key=lambda c: -c["intensity"])

    result = {
        "heatmap": {
            "cells": cells[:200],
            "columns": columns,
            "color_scale": {"low": "#22c55e", "mid": "#eab308", "high": "#ef4444"},
        },
        "summary": {
            "total_nodes": len(node_names),
            "total_pods": len(cells),
            "hottest_node": max(columns, key=lambda c: c["cpu_saturation_pct"])["node"] if columns else "",
            "avg_cpu_saturation": round(sum(c["cpu_saturation_pct"] for c in columns) / len(columns), 1)
            if columns
            else 0,
            "avg_mem_saturation": round(sum(c["mem_saturation_pct"] for c in columns) / len(columns), 1)
            if columns
            else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_heatmap() -> Dict:
    with _lock:
        return _last.get("heatmap", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
