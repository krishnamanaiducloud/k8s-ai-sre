"""Workload dependency force graph — interactive D3 force layout data.

Builds a force-directed graph of workload dependencies by analyzing
services, env vars, and volume mounts. Produces nodes with charge/radius
and links with strength for physics-based layout rendering.
"""

import json
import logging
import re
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

_SVC_RE = re.compile(r"([a-z0-9][-a-z0-9]*)\.([a-z0-9][-a-z0-9]*)\.svc", re.IGNORECASE)


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=25, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")
    deploys = _kube_json("get deployments --all-namespaces -o json")

    if not pods:
        return {"graph": {"nodes": [], "links": []}, "summary": {}}

    # Build workload node set from deployments
    workloads: Dict[str, Dict] = {}
    if deploys:
        for dep in deploys.get("items", []):
            meta = dep.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            key = f"{ns}/{name}"
            replicas = dep.get("spec", {}).get("replicas", 1)
            workloads[key] = {
                "id": key,
                "label": name,
                "namespace": ns,
                "type": "deployment",
                "replicas": replicas,
                "radius": max(8, min(replicas * 4, 30)),
                "color": "#3b82f6",
            }

    # Service nodes
    svc_set: Dict[str, Dict] = {}
    if services:
        for svc in services.get("items", []):
            meta = svc.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            key = f"{ns}/{name}"
            svc_set[key] = {
                "id": f"svc:{key}",
                "label": name,
                "namespace": ns,
                "type": "service",
                "radius": 12,
                "color": "#10b981",
            }

    # Discover dependencies from pod env vars
    links: List[Dict] = []
    link_set: Set[tuple] = set()

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        if not owners:
            continue
        owner = owners[0].get("name", "")
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
        src_key = f"{ns}/{owner_clean}"

        if src_key not in workloads:
            workloads[src_key] = {
                "id": src_key,
                "label": owner_clean,
                "namespace": ns,
                "type": "workload",
                "replicas": 1,
                "radius": 10,
                "color": "#6366f1",
            }

        for c in pod.get("spec", {}).get("containers", []):
            for env in c.get("env", []):
                val = env.get("value", "")
                for match in _SVC_RE.findall(val):
                    svc_name, svc_ns = match
                    tgt_key = f"svc:{svc_ns}/{svc_name}"
                    link_key = (src_key, tgt_key)
                    if link_key not in link_set:
                        link_set.add(link_key)
                        links.append(
                            {
                                "source": src_key,
                                "target": tgt_key,
                                "type": "depends_on",
                                "strength": 0.5,
                            }
                        )

    # Combine all nodes
    all_nodes = list(workloads.values()) + list(svc_set.values())

    # Calculate connectivity for node sizing
    connection_count = defaultdict(int)
    for link in links:
        connection_count[link["source"]] += 1
        connection_count[link["target"]] += 1

    for node in all_nodes:
        node["connections"] = connection_count.get(node["id"], 0)
        node["charge"] = -(node.get("radius", 10) * 5)

    result = {
        "graph": {
            "nodes": all_nodes[:150],
            "links": links[:300],
            "chart_type": "force_directed",
            "config": {
                "charge_strength": -100,
                "link_distance": 80,
                "collision_radius": 15,
                "center_strength": 0.05,
            },
        },
        "summary": {
            "total_nodes": len(all_nodes),
            "workloads": len(workloads),
            "services": len(svc_set),
            "dependency_links": len(links),
            "most_connected": max(connection_count, key=connection_count.get) if connection_count else "",
            "isolated_workloads": sum(1 for w in workloads if connection_count.get(w, 0) == 0),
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
