"""Traffic flow chord diagram — namespace-to-namespace traffic matrix.

Produces chord diagram data showing inter-namespace communication
intensity based on service endpoints and network connections.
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
    services = _kube_json("get services --all-namespaces -o json")
    endpoints = _kube_json("get endpoints --all-namespaces -o json")

    if not pods or not services:
        return {"chord": {"matrix": [], "names": []}, "summary": {}}

    # Build IP → namespace map
    ip_ns: Dict[str, str] = {}
    if pods:
        for pod in pods.get("items", []):
            ip = pod.get("status", {}).get("podIP", "")
            ns = pod.get("metadata", {}).get("namespace", "")
            if ip:
                ip_ns[ip] = ns

    # Infer traffic from service→endpoint relationships
    # If pods in namespace A connect to service in namespace B, that's traffic A→B
    ns_traffic: Dict[Tuple[str, str], int] = Counter()
    ns_set = set()

    if endpoints:
        for ep in endpoints.get("items", []):
            ep_ns = ep.get("metadata", {}).get("namespace", "")
            ns_set.add(ep_ns)
            for subset in ep.get("subsets", []):
                for addr in subset.get("addresses", []):
                    pod_ip = addr.get("ip", "")
                    pod_ns = ip_ns.get(pod_ip, ep_ns)
                    if pod_ns != ep_ns:
                        ns_traffic[(pod_ns, ep_ns)] += 1
                    ns_set.add(pod_ns)

    # Also infer from env vars referencing cross-namespace services
    if pods:
        import re

        svc_re = re.compile(r"([a-z0-9-]+)\.([a-z0-9-]+)\.svc", re.IGNORECASE)
        for pod in pods.get("items", []):
            src_ns = pod.get("metadata", {}).get("namespace", "")
            for c in pod.get("spec", {}).get("containers", []):
                for env in c.get("env", []):
                    val = env.get("value", "")
                    for match in svc_re.findall(val):
                        tgt_ns = match[1]
                        if tgt_ns != src_ns:
                            ns_traffic[(src_ns, tgt_ns)] += 1
                            ns_set.add(src_ns)
                            ns_set.add(tgt_ns)

    # Build chord matrix
    ns_list = sorted(ns_set)
    ns_idx = {ns: i for i, ns in enumerate(ns_list)}
    n = len(ns_list)
    matrix = [[0] * n for _ in range(n)]

    for (src, tgt), count in ns_traffic.items():
        if src in ns_idx and tgt in ns_idx:
            matrix[ns_idx[src]][ns_idx[tgt]] += count

    # Colors for namespaces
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
        "#14b8a6",
        "#a855f7",
        "#f43f5e",
        "#22d3ee",
        "#facc15",
    ]

    chord = {
        "matrix": matrix,
        "names": ns_list,
        "colors": [palette[i % len(palette)] for i in range(n)],
        "chart_type": "chord",
        "total_flows": sum(sum(row) for row in matrix),
    }

    # Top flows
    top_flows = sorted(
        [{"source": src, "target": tgt, "weight": w} for (src, tgt), w in ns_traffic.items()],
        key=lambda f: -f["weight"],
    )[:20]

    result = {
        "chord": chord,
        "top_flows": top_flows,
        "summary": {
            "namespaces": n,
            "total_cross_ns_connections": sum(sum(row) for row in matrix),
            "top_source": top_flows[0]["source"] if top_flows else "",
            "top_target": top_flows[0]["target"] if top_flows else "",
            "isolated_namespaces": sum(
                1 for i in range(n) if sum(matrix[i]) == 0 and sum(row[i] for row in matrix) == 0
            ),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_chord() -> Dict:
    with _lock:
        return _last.get("chord", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
