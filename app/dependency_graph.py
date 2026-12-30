"""
Kubernetes dependency graph, blast-radius mapping, alert grouping,
and timeline correlation from raw kubectl event text.

No external graph libraries required — pure Python dicts/sets.
"""

import re
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Set


# =========================================================
# GRAPH BUILDER
# =========================================================


def build_graph(scan_data: Dict) -> Dict:
    """
    Build an in-memory dependency graph from cluster scan data.

    Keys returned:
      node_pods        — node_name → [ns/pod, ...]
      pod_node         — ns/pod   → node_name
      ns_pods          — namespace → [ns/pod, ...]
      deployment_pods  — ns/deployment → [ns/pod, ...]
      pod_pvcs         — ns/pod → [ns/pvc, ...]
      pvc_pv           — ns/pvc → pv_name
      pvc_status       — ns/pvc → status string
    """
    node_pods: Dict[str, List[str]] = defaultdict(list)
    pod_node: Dict[str, str] = {}
    ns_pods: Dict[str, List[str]] = defaultdict(list)
    deployment_pods: Dict[str, List[str]] = defaultdict(list)
    pod_pvcs: Dict[str, List[str]] = defaultdict(list)
    pvc_pv: Dict[str, str] = {}
    pvc_status: Dict[str, str] = {}

    # Pods-by-node: "ns pod status node" (from pods_by_node scan key)
    for line in (scan_data.get("pods_by_node", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            ns, pod, _status, node = parts[0], parts[1], parts[2], parts[3]
            key = f"{ns}/{pod}"
            node_pods[node].append(key)
            pod_node[key] = node
            ns_pods[ns].append(key)

    # Deployment → pods via name-prefix heuristic: <deploy>-<rs-hash>-<pod-hash>
    for key in pod_node:
        ns, pod = key.split("/", 1)
        segments = pod.rsplit("-", 2)
        if len(segments) == 3:
            dep_key = f"{ns}/{segments[0]}"
            deployment_pods[dep_key].append(key)

    # Pod → PVC claims
    for line in (scan_data.get("pods_with_pvc_claims", "") or "").splitlines():
        m = re.match(r"(\S+)\s+(\S+)\s+pvc=(.+)", line)
        if m:
            ns, pod, claims = m.group(1), m.group(2), m.group(3).strip()
            key = f"{ns}/{pod}"
            for claim in claims.split():
                if claim and claim != "<no":
                    pod_pvcs[key].append(f"{ns}/{claim}")

    # PVC → PV + status (from "kubectl get pvc -A" text)
    for line in (scan_data.get("pvcs", "") or "").splitlines():
        parts = line.split()
        # FORMAT: NAMESPACE  NAME  STATUS  VOLUME  CAPACITY  ACCESS  STORAGECLASS  AGE
        if len(parts) >= 3 and parts[0] not in ("NAMESPACE", "NAME"):
            ns, pvc, status = parts[0], parts[1], parts[2]
            pvc_key = f"{ns}/{pvc}"
            pvc_status[pvc_key] = status
            if len(parts) >= 4:
                pvc_pv[pvc_key] = parts[3]

    return {
        "node_pods": dict(node_pods),
        "pod_node": pod_node,
        "ns_pods": dict(ns_pods),
        "deployment_pods": dict(deployment_pods),
        "pod_pvcs": dict(pod_pvcs),
        "pvc_pv": pvc_pv,
        "pvc_status": pvc_status,
    }


# =========================================================
# BLAST RADIUS
# =========================================================


def compute_blast_radius(
    graph: Dict,
    failing_pods: List[Dict],
    failing_nodes: Optional[List[str]] = None,
) -> Dict:
    """
    Given failing pods and nodes, compute everything else at risk.

    Returns:
      directly_failing_pods     — pods already failing
      at_risk_pods_on_same_node — healthy pods co-located on impacted nodes
      affected_namespaces       — all namespaces touched
      affected_deployments      — deployments with at least one failing pod
      affected_pvcs             — PVCs bound to failing pods
      affected_nodes            — nodes with failures
      cascading_risk            — CRITICAL / HIGH / MEDIUM / LOW
      total_impact_pods         — direct + at-risk count
    """
    failing_nodes = failing_nodes or []

    directly_failing: Set[str] = set()
    affected_namespaces: Set[str] = set()
    affected_nodes: Set[str] = set(failing_nodes)
    affected_pvcs: Set[str] = set()

    for pod_info in failing_pods:
        ns = pod_info.get("namespace", "")
        pod = pod_info.get("pod", "")
        key = f"{ns}/{pod}"
        directly_failing.add(key)
        affected_namespaces.add(ns)
        node = graph.get("pod_node", {}).get(key)
        if node:
            affected_nodes.add(node)
        for pvc in graph.get("pod_pvcs", {}).get(key, []):
            affected_pvcs.add(pvc)

    # Healthy pods co-located on affected nodes
    at_risk: Set[str] = set()
    for node in affected_nodes:
        for pod_key in graph.get("node_pods", {}).get(node, []):
            if pod_key not in directly_failing:
                at_risk.add(pod_key)
                ns = pod_key.split("/")[0] if "/" in pod_key else ""
                if ns:
                    affected_namespaces.add(ns)

    # Deployments with any failing replica
    affected_deployments: Set[str] = set()
    for dep, pods in graph.get("deployment_pods", {}).items():
        if any(p in directly_failing for p in pods):
            affected_deployments.add(dep)

    # Risk scoring
    if affected_nodes and len(at_risk) > 10:
        risk = "CRITICAL"
    elif len(at_risk) > 5 or len(affected_nodes) > 1:
        risk = "HIGH"
    elif at_risk or affected_pvcs:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "directly_failing_pods": sorted(directly_failing),
        "at_risk_pods_on_same_node": sorted(at_risk),
        "affected_namespaces": sorted(affected_namespaces),
        "affected_deployments": sorted(affected_deployments),
        "affected_pvcs": sorted(affected_pvcs),
        "affected_nodes": sorted(affected_nodes),
        "cascading_risk": risk,
        "total_impact_pods": len(directly_failing) + len(at_risk),
    }


# =========================================================
# ALERT GROUPING
# =========================================================

_PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def group_alerts(
    failing_pods: List[Dict],
    storage_facts: Dict,
    node_facts: Dict,
) -> List[Dict]:
    """
    Group all detected problems into labelled alert groups ordered by priority.

    Each group: group_key, title, priority, members, reasons, member_count
    """
    groups: Dict[str, Dict] = {}

    def _add(key: str, title: str, priority: str, member: str, reason: str):
        if key not in groups:
            groups[key] = {
                "group_key": key,
                "title": title,
                "priority": priority,
                "members": [],
                "reasons": set(),
            }
        if member and member not in groups[key]["members"]:
            groups[key]["members"].append(member)
        groups[key]["reasons"].add(reason)

    # ---- Pod-level grouping ----
    for pod in failing_pods:
        ns = pod.get("namespace", "")
        name = pod.get("pod", "")
        status = pod.get("status", "")
        key = f"{ns}/{name}"

        if status == "OOMKilled":
            _add("oom", "OOMKilled — Memory Limit Exceeded", "CRITICAL", key, status)
        elif status == "CrashLoopBackOff":
            _add("crashloop", "CrashLoopBackOff — Application Error", "HIGH", key, status)
        elif status in ("ImagePullBackOff", "ErrImagePull"):
            _add("imagepull", "Image Pull Failure", "MEDIUM", key, status)
        elif status == "Pending":
            _add("pending", "Pods Stuck in Pending", "MEDIUM", key, status)
        elif status == "ContainerCreating":
            _add("creating", "Container Creation Stalled", "MEDIUM", key, status)
        elif status in ("Error", "RunContainerError", "CreateContainerConfigError"):
            _add("container_error", "Container Runtime Error", "HIGH", key, status)
        else:
            _add("other_failure", "Other Pod Failures", "LOW", key, status)

    # ---- Storage grouping ----
    for node in storage_facts.get("disk_pressure_nodes", []):
        _add("disk_pressure", "Node DiskPressure Detected", "CRITICAL", node, "DiskPressure=True")

    if storage_facts.get("evictions_detected"):
        reasons = storage_facts.get("eviction_reasons", ["Evicted"])
        for r in reasons[:3]:
            _add("eviction", "Pod Eviction Events", "HIGH", "cluster", r[:120])

    for pvc_line in storage_facts.get("pvc_pending", []):
        _add("pvc_pending", "PVC Pending — Provisioning Blocked", "HIGH", pvc_line.strip(), "Pending")

    if storage_facts.get("mount_failures_detected"):
        _add("mount_fail", "Volume Mount Failures", "HIGH", "cluster", "FailedMount")

    if storage_facts.get("pvc_node_affinity_conflict"):
        _add(
            "node_affinity",
            "PVC Node Affinity Conflict — One-Node-Only Storage",
            "HIGH",
            "cluster",
            "volume node affinity conflict",
        )

    if storage_facts.get("unbound_pvcs_detected"):
        _add(
            "unbound_pvc",
            "Unbound PVC — Scheduling Blocked",
            "HIGH",
            "cluster",
            "unbound immediate PersistentVolumeClaims",
        )

    if storage_facts.get("emptydir_detected"):
        _add("emptydir", "emptyDir Usage — Ephemeral Storage Risk", "MEDIUM", "cluster", "emptyDir volumes present")

    for node in storage_facts.get("hotspot_nodes", []):
        _add("hotspot", "Node Pod Hotspot — Unbalanced Scheduling", "MEDIUM", node, "pod count > 10")

    # ---- Node grouping ----
    all_nodes = node_facts.get("nodes_list", [])
    ready_nodes = node_facts.get("ready_nodes", [])
    for node in all_nodes:
        if node not in ready_nodes:
            _add("node_notready", "Nodes Not Ready", "CRITICAL", node, "NotReady")

    # Finalise
    result = []
    for g in groups.values():
        g["reasons"] = sorted(g["reasons"])
        g["member_count"] = len(g["members"])
        result.append(g)

    return sorted(result, key=lambda x: _PRIORITY_ORDER.get(x["priority"], 9))


# =========================================================
# TIMELINE CORRELATION FROM KUBECTL EVENTS TEXT
# =========================================================


def correlate_timeline(events_raw: str, lookback_lines: int = 200) -> List[Dict]:
    """
    Parse kubectl events text, bucket by minute, and return clusters
    where ≥2 events occurred in the same minute (likely related).
    """
    buckets: Dict[str, List[str]] = defaultdict(list)

    lines = events_raw.splitlines()
    for line in lines[-lookback_lines:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        ts_raw = parts[0]
        # kubectl events timestamps: "2024-01-15T10:23:45Z" or relative like "5m"
        # Keep only ISO timestamps for correlation
        if "T" in ts_raw and ":" in ts_raw:
            bucket = ts_raw[:16]  # truncate to minute: "2024-01-15T10:23"
        else:
            continue
        msg = " ".join(parts[4:])
        buckets[bucket].append(msg)

    clusters = []
    for ts, msgs in sorted(buckets.items()):
        if len(msgs) >= 2:
            clusters.append(
                {
                    "timestamp": ts,
                    "event_count": len(msgs),
                    "events": msgs[:5],
                }
            )

    return clusters


# =========================================================
# DEPENDENCY SUMMARY FOR LLM
# =========================================================


def summarize_graph(graph: Dict) -> Dict:
    """Compact summary of the graph for embedding in LLM facts."""
    node_pod_counts = {node: len(pods) for node, pods in graph.get("node_pods", {}).items()}
    ns_pod_counts = {ns: len(pods) for ns, pods in graph.get("ns_pods", {}).items()}
    pvc_states = {pvc: graph["pvc_status"].get(pvc, "Unknown") for pvc in graph.get("pvc_status", {})}
    return {
        "pods_per_node": node_pod_counts,
        "pods_per_namespace": ns_pod_counts,
        "total_tracked_pods": len(graph.get("pod_node", {})),
        "total_pvcs": len(graph.get("pvc_status", {})),
        "pvc_states": pvc_states,
    }
