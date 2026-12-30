"""Resource flame graph — hierarchical CPU/memory consumption profiling.

Produces flame graph data showing resource consumption stacked:
cluster → node → namespace → workload → container, with width
proportional to resource consumption and depth showing hierarchy.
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


def analyze(metric: str = "cpu") -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    nodes = _kube_json("get nodes -o json")

    if not pods:
        return {"flamegraph": {}, "summary": {}}

    # Build hierarchy: node → namespace → workload → container
    tree: Dict[str, Dict[str, Dict[str, Dict[str, float]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(float)))
    )

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        node_name = pod.get("spec", {}).get("nodeName", "_unscheduled")
        owners = meta.get("ownerReferences", [])
        owner = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)

        for c in pod.get("spec", {}).get("containers", []):
            cname = c.get("name", "")
            req = c.get("resources", {}).get("requests", {})
            if metric == "cpu":
                val = _parse_cpu_m(req.get("cpu", "0"))
            else:
                val = _parse_mem_mi(req.get("memory", "0"))
            tree[node_name][ns][owner_clean][cname] += val

    # Build flame graph frames
    frames = []
    total_value = 0.0

    for node_name, namespaces in tree.items():
        node_val = 0.0
        for ns, workloads in namespaces.items():
            ns_val = 0.0
            for wl, containers in workloads.items():
                wl_val = 0.0
                for cname, val in containers.items():
                    frames.append(
                        {
                            "name": cname,
                            "value": round(val, 1),
                            "depth": 3,
                            "path": f"{node_name};{ns};{wl};{cname}",
                        }
                    )
                    wl_val += val
                frames.append(
                    {
                        "name": wl,
                        "value": round(wl_val, 1),
                        "depth": 2,
                        "path": f"{node_name};{ns};{wl}",
                    }
                )
                ns_val += wl_val
            frames.append(
                {
                    "name": ns,
                    "value": round(ns_val, 1),
                    "depth": 1,
                    "path": f"{node_name};{ns}",
                }
            )
            node_val += ns_val
        frames.append(
            {
                "name": node_name,
                "value": round(node_val, 1),
                "depth": 0,
                "path": node_name,
            }
        )
        total_value += node_val

    # Sort frames for consistent rendering
    frames.sort(key=lambda f: (-f["depth"], -f["value"]))

    flamegraph = {
        "frames": frames[:500],
        "total_value": round(total_value, 1),
        "metric": metric,
        "unit": "millicores" if metric == "cpu" else "Mi",
        "chart_type": "flamegraph",
        "color_scheme": "warm" if metric == "cpu" else "cool",
        "depth_labels": ["Node", "Namespace", "Workload", "Container"],
    }

    result = {
        "flamegraph": flamegraph,
        "summary": {
            "total_value": round(total_value, 1),
            "metric": metric,
            "nodes": len(tree),
            "namespaces": sum(len(ns) for ns in tree.values()),
            "frames_generated": len(frames),
            "hottest_node": max(
                tree, key=lambda n: sum(sum(sum(c.values()) for c in wl.values()) for wl in tree[n].values())
            )
            if tree
            else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_flamegraph() -> Dict:
    with _lock:
        return _last.get("flamegraph", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
