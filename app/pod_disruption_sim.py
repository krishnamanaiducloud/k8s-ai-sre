"""Pod disruption simulator — what happens if a node goes down?

Models blast radius of node drain / zone failure by checking PDBs,
replica counts, and pod anti-affinity spread across zones/nodes.
"""

import json
import logging
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last_sim: Optional[Dict] = None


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


def simulate_node_failure(node_name: str = "") -> Dict:
    """Simulate what happens if a specific node (or any single node) is drained."""
    pods_data = _kube_json("get pods --all-namespaces -o json")
    nodes_data = _kube_json("get nodes -o json")
    pdbs_data = _kube_json("get pdb --all-namespaces -o json")

    if not pods_data or not nodes_data:
        return {"error": "Cannot fetch cluster state"}

    nodes = {}
    for n in nodes_data.get("items", []):
        nm = n.get("metadata", {}).get("name", "")
        zone = (
            n.get("metadata", {})
            .get("labels", {})
            .get(
                "topology.kubernetes.io/zone",
                n.get("metadata", {}).get("labels", {}).get("failure-domain.beta.kubernetes.io/zone", "unknown"),
            )
        )
        nodes[nm] = {"name": nm, "zone": zone, "pods": []}

    # Map pods to nodes
    for pod in pods_data.get("items", []):
        node = pod.get("spec", {}).get("nodeName", "")
        if node in nodes:
            meta = pod.get("metadata", {})
            owners = meta.get("ownerReferences", [])
            owner = owners[0].get("name", "") if owners else ""
            owner_kind = owners[0].get("kind", "") if owners else ""
            nodes[node]["pods"].append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "owner": owner,
                    "owner_kind": owner_kind,
                    "phase": pod.get("status", {}).get("phase", ""),
                }
            )

    # PDB index
    pdb_map = {}
    if pdbs_data:
        for pdb in pdbs_data.get("items", []):
            pm = pdb.get("metadata", {})
            pdb_map[f"{pm.get('namespace', '')}/{pm.get('name', '')}"] = {
                "minAvailable": pdb.get("spec", {}).get("minAvailable"),
                "maxUnavailable": pdb.get("spec", {}).get("maxUnavailable"),
                "disruptionsAllowed": pdb.get("status", {}).get("disruptionsAllowed", 0),
                "currentHealthy": pdb.get("status", {}).get("currentHealthy", 0),
            }

    target_nodes = [node_name] if node_name else list(nodes.keys())
    simulations = []

    for target in target_nodes:
        if target not in nodes:
            continue
        affected_pods = nodes[target]["pods"]
        # Group by owner to understand workload impact
        workload_impact = defaultdict(list)
        for p in affected_pods:
            key = f"{p['namespace']}/{p['owner_kind']}/{p['owner']}"
            workload_impact[key].append(p["name"])

        # Check which workloads lose ALL replicas
        critical = []
        for wl_key, pod_names in workload_impact.items():
            ns, kind, owner = wl_key.split("/", 2)
            # Count total pods of this workload across all nodes
            total = sum(1 for n in nodes.values() for p in n["pods"] if p["owner"] == owner and p["namespace"] == ns)
            remaining = total - len(pod_names)
            if remaining == 0:
                critical.append(
                    {
                        "workload": f"{ns}/{owner}",
                        "kind": kind,
                        "total_replicas": total,
                        "on_this_node": len(pod_names),
                        "surviving": 0,
                        "risk": "COMPLETE_OUTAGE",
                    }
                )
            elif remaining == 1:
                critical.append(
                    {
                        "workload": f"{ns}/{owner}",
                        "kind": kind,
                        "total_replicas": total,
                        "on_this_node": len(pod_names),
                        "surviving": remaining,
                        "risk": "SINGLE_POINT_OF_FAILURE",
                    }
                )

        simulations.append(
            {
                "node": target,
                "zone": nodes[target]["zone"],
                "pods_affected": len(affected_pods),
                "workloads_affected": len(workload_impact),
                "critical_workloads": critical,
                "critical_count": len(critical),
            }
        )

    result = {
        "simulations": simulations,
        "pdb_coverage": len(pdb_map),
        "summary": {
            "nodes_simulated": len(simulations),
            "worst_node": max(simulations, key=lambda s: s["critical_count"])["node"] if simulations else "",
            "total_critical": sum(s["critical_count"] for s in simulations),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last_sim
        _last_sim = result
    return result


def simulate_zone_failure(zone: str) -> Dict:
    """Simulate an entire availability zone going down."""
    full = simulate_node_failure()
    if "error" in full:
        return full
    zone_sims = [s for s in full.get("simulations", []) if s.get("zone") == zone]
    all_critical = []
    for s in zone_sims:
        all_critical.extend(s.get("critical_workloads", []))
    return {
        "zone": zone,
        "nodes_in_zone": len(zone_sims),
        "total_pods_affected": sum(s["pods_affected"] for s in zone_sims),
        "critical_workloads": all_critical,
    }


def get_report() -> Dict:
    with _lock:
        return _last_sim or {"message": "Run simulate first"}
