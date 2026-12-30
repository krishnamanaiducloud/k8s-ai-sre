"""Network flow visualizer — pod-to-pod connection graph.

Builds a force-directed graph of network connections inferred from
services, endpoints, and network policies for visual rendering.
"""

import json
import logging
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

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
    services = _kube_json("get services --all-namespaces -o json")
    endpoints = _kube_json("get endpoints --all-namespaces -o json")
    netpols = _kube_json("get networkpolicies --all-namespaces -o json")
    pods = _kube_json("get pods --all-namespaces -o json")

    nodes_map: Dict[str, Dict] = {}
    edges: List[Dict] = []
    clusters: Dict[str, List[str]] = defaultdict(list)

    # Build pod nodes
    if pods:
        for pod in pods.get("items", []):
            meta = pod.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            node_id = f"pod:{ns}/{name}"
            ip = pod.get("status", {}).get("podIP", "")
            labels = meta.get("labels", {})
            app_label = labels.get("app", labels.get("app.kubernetes.io/name", name[:20]))
            nodes_map[node_id] = {
                "id": node_id,
                "label": app_label,
                "type": "pod",
                "namespace": ns,
                "ip": ip,
                "group": ns,
            }
            clusters[ns].append(node_id)

    # Build service nodes + edges from endpoints
    if services and endpoints:
        ep_map = {}
        for ep in endpoints.get("items", []):
            ep_name = ep.get("metadata", {}).get("name", "")
            ep_ns = ep.get("metadata", {}).get("namespace", "")
            addrs = []
            for subset in ep.get("subsets", []):
                for addr in subset.get("addresses", []):
                    target = addr.get("targetRef", {})
                    if target.get("kind") == "Pod":
                        addrs.append(f"pod:{ep_ns}/{target.get('name', '')}")
                    addrs.append(addr.get("ip", ""))
            ep_map[f"{ep_ns}/{ep_name}"] = addrs

        for svc in services.get("items", []):
            meta = svc.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            svc_id = f"svc:{ns}/{name}"
            nodes_map[svc_id] = {
                "id": svc_id,
                "label": name,
                "type": "service",
                "namespace": ns,
                "group": ns,
                "cluster_ip": svc.get("spec", {}).get("clusterIP", ""),
            }

            # Connect service to backing pods
            backing_pods = ep_map.get(f"{ns}/{name}", [])
            for pod_ref in backing_pods:
                if pod_ref.startswith("pod:") and pod_ref in nodes_map:
                    edges.append(
                        {
                            "source": svc_id,
                            "target": pod_ref,
                            "type": "backs",
                            "animated": True,
                        }
                    )

    # Network policy edges (ingress/egress rules)
    if netpols:
        for pol in netpols.get("items", []):
            meta = pol.get("metadata", {})
            ns = meta.get("namespace", "")
            pol_name = meta.get("name", "")
            spec = pol.get("spec", {})
            pod_selector = spec.get("podSelector", {}).get("matchLabels", {})

            # Find pods matching this policy selector
            target_pods = _find_matching_pods(pods, ns, pod_selector) if pods else []

            for ingress in spec.get("ingress", []):
                for from_rule in ingress.get("from", []):
                    peer_selector = from_rule.get("podSelector", {}).get("matchLabels", {})
                    peer_ns_selector = from_rule.get("namespaceSelector", {})
                    peer_ns = ns  # same namespace unless specified
                    source_pods = _find_matching_pods(pods, peer_ns, peer_selector) if pods else []

                    for src in source_pods[:5]:
                        for tgt in target_pods[:5]:
                            edges.append(
                                {
                                    "source": src,
                                    "target": tgt,
                                    "type": "netpol_allow",
                                    "policy": pol_name,
                                }
                            )

    result = {
        "graph": {
            "nodes": list(nodes_map.values())[:300],
            "edges": edges[:500],
            "clusters": {k: v[:20] for k, v in list(clusters.items())[:20]},
        },
        "layout": "force-directed",
        "config": {
            "node_colors": {"pod": "#3b82f6", "service": "#10b981"},
            "edge_colors": {"backs": "#6b7280", "netpol_allow": "#22c55e"},
        },
        "summary": {
            "total_nodes": len(nodes_map),
            "total_edges": len(edges),
            "namespaces": len(clusters),
            "services": sum(1 for n in nodes_map.values() if n["type"] == "service"),
            "pods": sum(1 for n in nodes_map.values() if n["type"] == "pod"),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _find_matching_pods(pods: Dict, namespace: str, selector: Dict) -> List[str]:
    if not selector:
        return []
    result = []
    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        if meta.get("namespace") != namespace:
            continue
        labels = meta.get("labels", {})
        if all(labels.get(k) == v for k, v in selector.items()):
            result.append(f"pod:{namespace}/{meta.get('name', '')}")
    return result[:10]


def get_graph() -> Dict:
    with _lock:
        return _last.get("graph", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
