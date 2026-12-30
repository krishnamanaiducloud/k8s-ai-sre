"""Node adjacency matrix — node-to-node communication density.

Produces an adjacency/connectivity matrix showing which nodes host
pods that communicate with each other, using endpoint and service
data to infer inter-node traffic density.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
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


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    endpoints = _kube_json("get endpoints --all-namespaces -o json")
    nodes = _kube_json("get nodes -o json")

    if not pods or not nodes:
        return {"matrix": {}, "summary": {}}

    # Build pod IP → node name map
    ip_to_node: Dict[str, str] = {}
    pod_to_node: Dict[str, str] = {}

    for pod in pods.get("items", []):
        ip = pod.get("status", {}).get("podIP", "")
        node = pod.get("spec", {}).get("nodeName", "")
        name = pod.get("metadata", {}).get("name", "")
        ns = pod.get("metadata", {}).get("namespace", "")
        if ip and node:
            ip_to_node[ip] = node
            pod_to_node[f"{ns}/{name}"] = node

    # Get node list
    node_names = sorted(set(n.get("metadata", {}).get("name", "") for n in nodes.get("items", [])))
    node_idx = {name: i for i, name in enumerate(node_names)}
    n = len(node_names)

    # Infer node-to-node connections from endpoints
    node_traffic: Counter = Counter()

    if endpoints:
        for ep in endpoints.get("items", []):
            ep_ns = ep.get("metadata", {}).get("namespace", "")
            for subset in ep.get("subsets", []):
                # All addresses in this subset are backends for the same service
                ep_nodes = set()
                for addr in subset.get("addresses", []):
                    ip = addr.get("ip", "")
                    target_ref = addr.get("targetRef", {})
                    pod_name = target_ref.get("name", "")
                    pod_ns = target_ref.get("namespace", ep_ns)

                    node = ip_to_node.get(ip) or pod_to_node.get(f"{pod_ns}/{pod_name}", "")
                    if node:
                        ep_nodes.add(node)

                # Each pair of nodes in the same endpoint = potential communication
                ep_node_list = list(ep_nodes)
                for i in range(len(ep_node_list)):
                    for j in range(len(ep_node_list)):
                        if i != j:
                            node_traffic[(ep_node_list[i], ep_node_list[j])] += 1

    # Build matrix
    matrix = [[0] * n for _ in range(n)]
    for (src, tgt), count in node_traffic.items():
        if src in node_idx and tgt in node_idx:
            matrix[node_idx[src]][node_idx[tgt]] += count

    # Normalize for color intensity
    max_val = max(max(row) for row in matrix) if matrix and n > 0 else 1
    normalized = [[round(v / max_val, 2) if max_val > 0 else 0 for v in row] for row in matrix]

    # Node metadata
    node_meta = []
    for node in nodes.get("items", []):
        name = node.get("metadata", {}).get("name", "")
        labels = node.get("metadata", {}).get("labels", {})
        node_meta.append(
            {
                "name": name,
                "zone": labels.get("topology.kubernetes.io/zone", ""),
                "instance_type": labels.get("node.kubernetes.io/instance-type", ""),
                "pods_hosted": sum(1 for pn, nn in pod_to_node.items() if nn == name),
            }
        )

    result = {
        "matrix": {
            "labels": node_names,
            "data": matrix,
            "normalized": normalized,
            "chart_type": "adjacency_matrix",
            "config": {
                "color_scale": {"zero": "#f8fafc", "low": "#bfdbfe", "mid": "#3b82f6", "high": "#1e3a8a"},
                "cell_size": max(20, min(60, 600 // max(n, 1))),
                "show_values": n <= 10,
                "diagonal_highlight": True,
            },
        },
        "node_metadata": node_meta,
        "top_links": [{"source": s, "target": t, "weight": w} for (s, t), w in node_traffic.most_common(20)],
        "summary": {
            "nodes": n,
            "total_connections": sum(node_traffic.values()),
            "most_connected_node": max(node_names, key=lambda name: sum(matrix[node_idx[name]])) if node_names else "",
            "isolated_nodes": sum(1 for i in range(n) if sum(matrix[i]) == 0 and sum(row[i] for row in matrix) == 0),
            "density": round(sum(1 for row in matrix for v in row if v > 0) / max(n * n, 1), 3),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_matrix() -> Dict:
    with _lock:
        return _last.get("matrix", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
