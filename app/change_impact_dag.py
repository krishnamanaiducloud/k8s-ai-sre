"""Change impact DAG — directed acyclic graph of blast radius.

Produces DAG data showing how a change to one workload cascades
through dependencies. Highlights direct, indirect, and potential
impact zones with depth-colored layers for risk visualization.
"""

import json
import logging
import re
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

_SVC_RE = re.compile(r"([a-z0-9][-a-z0-9]*)\.([a-z0-9][-a-z0-9]*)\.svc", re.IGNORECASE)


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


def analyze(source_workload: str = "") -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")

    if not pods:
        return {"dag": {"nodes": [], "edges": []}, "summary": {}}

    # Build dependency graph: workload → set of workloads it depends on
    deps: Dict[str, Set[str]] = defaultdict(set)
    reverse_deps: Dict[str, Set[str]] = defaultdict(set)
    workload_meta: Dict[str, Dict] = {}

    # Service → workload selector map
    svc_to_workload: Dict[str, str] = {}
    if services:
        for svc in services.get("items", []):
            meta = svc.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            svc_to_workload[f"{name}.{ns}"] = f"{ns}/{name}"

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        if not owners:
            continue
        owner = owners[0].get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
        src = f"{ns}/{owner_clean}"

        if src not in workload_meta:
            workload_meta[src] = {
                "namespace": ns,
                "name": owner_clean,
                "kind": owners[0].get("kind", ""),
                "replicas": 0,
            }
        workload_meta[src]["replicas"] += 1

        # Find dependencies from env vars
        for c in pod.get("spec", {}).get("containers", []):
            for env in c.get("env", []):
                val = env.get("value", "")
                for match in _SVC_RE.findall(val):
                    svc_name, svc_ns = match
                    svc_key = f"{svc_name}.{svc_ns}"
                    target_wl = svc_to_workload.get(svc_key, f"{svc_ns}/{svc_name}")
                    if target_wl != src:
                        deps[src].add(target_wl)
                        reverse_deps[target_wl].add(src)

    # Compute blast radius from source (BFS on reverse deps)
    impact_layers: List[List[str]] = []
    if source_workload and source_workload in reverse_deps:
        visited: Set[str] = {source_workload}
        queue = deque([(source_workload, 0)])
        while queue:
            node, depth = queue.popleft()
            while len(impact_layers) <= depth:
                impact_layers.append([])
            if node != source_workload:
                impact_layers[depth].append(node)
            for dependent in reverse_deps.get(node, set()):
                if dependent not in visited:
                    visited.add(dependent)
                    queue.append((dependent, depth + 1))

    # Build DAG nodes and edges
    depth_colors = ["#ef4444", "#f97316", "#f59e0b", "#eab308", "#84cc16", "#22c55e"]
    dag_nodes = []
    dag_edges = []

    # Add all workloads as nodes
    all_workloads = set(list(deps.keys()) + list(reverse_deps.keys()))
    for wl in list(all_workloads)[:100]:
        # Determine depth from source
        depth = -1
        if wl == source_workload:
            depth = 0
        else:
            for d, layer in enumerate(impact_layers):
                if wl in layer:
                    depth = d + 1
                    break

        dag_nodes.append(
            {
                "id": wl,
                "label": wl.split("/")[-1] if "/" in wl else wl,
                "namespace": wl.split("/")[0] if "/" in wl else "",
                "depth": depth,
                "color": depth_colors[min(depth, len(depth_colors) - 1)] if depth >= 0 else "#94a3b8",
                "size": 16 if depth == 0 else max(8, 14 - depth * 2),
                "dependents": len(reverse_deps.get(wl, set())),
                "dependencies": len(deps.get(wl, set())),
            }
        )

    # Edges
    for src, targets in deps.items():
        for tgt in targets:
            if src in all_workloads and tgt in all_workloads:
                dag_edges.append(
                    {
                        "source": src,
                        "target": tgt,
                        "type": "depends_on",
                        "animated": source_workload and (src == source_workload or tgt == source_workload),
                    }
                )

    dag = {
        "nodes": dag_nodes[:150],
        "edges": dag_edges[:300],
        "chart_type": "dag",
        "config": {
            "layout": "dagre",
            "direction": "TB",
            "node_spacing": 50,
            "rank_spacing": 100,
            "edge_style": "bezier",
            "animate_impact": True,
        },
        "impact_layers": impact_layers[:5],
        "source": source_workload,
    }

    result = {
        "dag": dag,
        "summary": {
            "total_workloads": len(all_workloads),
            "total_dependencies": sum(len(d) for d in deps.values()),
            "source_workload": source_workload,
            "blast_radius": sum(len(layer) for layer in impact_layers),
            "max_depth": len(impact_layers),
            "most_depended_on": max(reverse_deps, key=lambda k: len(reverse_deps[k])) if reverse_deps else "",
            "most_dependent": max(deps, key=lambda k: len(deps[k])) if deps else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_dag() -> Dict:
    with _lock:
        return _last.get("dag", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
