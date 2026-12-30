"""DNS query flow — CoreDNS metrics and resolution graph.

Analyzes CoreDNS pod health, DNS-related events, and service DNS
resolution patterns to build a visual query flow diagram.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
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


def analyze() -> Dict:
    # CoreDNS pods
    dns_pods = _kube_json("get pods -n kube-system -l k8s-app=kube-dns -o json")
    services = _kube_json("get services --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces -o json")

    # DNS pod health
    dns_status = []
    if dns_pods:
        for pod in dns_pods.get("items", []):
            meta = pod.get("metadata", {})
            status = pod.get("status", {})
            dns_status.append(
                {
                    "name": meta.get("name", ""),
                    "node": pod.get("spec", {}).get("nodeName", ""),
                    "phase": status.get("phase", ""),
                    "ready": all(cs.get("ready", False) for cs in status.get("containerStatuses", [])),
                    "restarts": sum(cs.get("restartCount", 0) for cs in status.get("containerStatuses", [])),
                    "ip": status.get("podIP", ""),
                }
            )

    # DNS-related events
    dns_events = []
    dns_failures = Counter()
    if events:
        for ev in events.get("items", []):
            msg = ev.get("message", "").lower()
            reason = ev.get("reason", "")
            if any(term in msg for term in ("dns", "resolve", "lookup", "nxdomain", "coredns")):
                ns = ev.get("metadata", {}).get("namespace", "")
                dns_events.append(
                    {
                        "namespace": ns,
                        "reason": reason,
                        "message": ev.get("message", "")[:200],
                        "count": ev.get("count", 1),
                        "timestamp": ev.get("lastTimestamp", ""),
                    }
                )
                dns_failures[reason] += ev.get("count", 1)

    # Service DNS entry map (for flow visualization)
    svc_dns_entries = []
    if services:
        for svc in services.get("items", []):
            meta = svc.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            cluster_ip = svc.get("spec", {}).get("clusterIP", "")
            svc_type = svc.get("spec", {}).get("type", "ClusterIP")

            if cluster_ip and cluster_ip != "None":
                svc_dns_entries.append(
                    {
                        "dns_name": f"{name}.{ns}.svc.cluster.local",
                        "short_name": f"{name}.{ns}",
                        "cluster_ip": cluster_ip,
                        "type": svc_type,
                        "namespace": ns,
                    }
                )

    # Build flow graph: Pod → CoreDNS → Service
    graph_nodes = []
    graph_edges = []

    # CoreDNS nodes
    for dp in dns_status:
        graph_nodes.append(
            {
                "id": f"dns:{dp['name']}",
                "label": dp["name"],
                "type": "dns",
                "color": "#22c55e" if dp["ready"] else "#ef4444",
            }
        )

    # Service nodes (top 20)
    for svc in svc_dns_entries[:20]:
        graph_nodes.append(
            {"id": f"svc:{svc['short_name']}", "label": svc["short_name"], "type": "service", "color": "#3b82f6"}
        )
        for dp in dns_status:
            graph_edges.append(
                {"source": f"dns:{dp['name']}", "target": f"svc:{svc['short_name']}", "type": "resolves"}
            )

    result = {
        "dns_pods": dns_status,
        "dns_events": dns_events[:30],
        "service_dns_entries": svc_dns_entries[:100],
        "graph": {"nodes": graph_nodes, "edges": graph_edges[:200], "chart_type": "force-directed"},
        "summary": {
            "coredns_pods": len(dns_status),
            "coredns_healthy": sum(1 for d in dns_status if d["ready"]),
            "dns_related_events": len(dns_events),
            "total_dns_entries": len(svc_dns_entries),
            "dns_failure_reasons": dict(dns_failures.most_common(5)),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_graph() -> Dict:
    with _lock:
        return _last.get("graph", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
