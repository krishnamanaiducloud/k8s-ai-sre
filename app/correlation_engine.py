"""Deterministic signal correlation engine.

Collects signals from all observability sources (metrics, logs, traces,
events, synthetic probes, deploy changes) and builds an entity graph +
causal timeline for RCA. No LLM involved — same input, same output.
"""

import json
import logging
import os
import subprocess
import threading
import time as _time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

import k8s_resources as _k8s_res
import kubectl_tool as _kubectl_tool

log = logging.getLogger(__name__)

_lock = threading.Lock()
_last_correlation: Optional[Dict] = None
_correlation_history: List[Dict] = []
_MAX_HISTORY = 50
# NOTE: context is now threaded as a parameter — no global state, race-condition free


def _ctx_args(context: str = "") -> List[str]:
    """Return --context args if a specific context is set."""
    return ["--context", context] if context else []


# SignalTypes


class CorrelationSignalKind:
    """Kinds of signals that enter the correlation engine.

    Renamed from ``SignalType`` to avoid a confusing collision with
    ``rca_session.SignalType`` (which tags signal *modalities* like
    metrics/logs/traces). The old name is still exported below for
    backward compatibility.
    """

    METRIC_ANOMALY = "metric_anomaly"
    LOG_ERROR = "log_error"
    TRACE_FAILURE = "trace_failure"
    SYNTHETIC_FAILURE = "synthetic_failure"
    K8S_EVENT = "k8s_event"
    DEPLOYMENT_CHANGE = "deployment_change"
    CONFIG_CHANGE = "config_change"
    SECURITY_EVENT = "security_event"
    NETWORK_ERROR = "network_error"
    RESOURCE_QUOTA = "resource_quota"
    SLO_BREACH = "slo_breach"
    CERT_EXPIRY = "cert_expiry"
    JOB_FAILURE = "job_failure"
    NODE_RESOURCE = "node_resource"


# Backward-compat alias for anything that may reach for the old name via
# `correlation_engine.SignalType` (not used within this repo — grep-verified —
# but safe to keep for downstream callers or reflection-based code).
SignalType = CorrelationSignalKind


class EntityType:
    POD = "pod"
    NODE = "node"
    SERVICE = "service"
    DEPLOYMENT = "deployment"
    NAMESPACE = "namespace"
    PVC = "pvc"
    INGRESS = "ingress"
    HPA = "hpa"
    JOB = "job"
    CRONJOB = "cronjob"
    CERTIFICATE = "certificate"


class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


# DynatraceDavis AI-style Problem Classification


class ProblemCategory:
    """Dynatrace-compatible problem categories."""

    AVAILABILITY = "AVAILABILITY"
    ERROR = "ERROR"
    SLOWDOWN = "SLOWDOWN"
    RESOURCE = "RESOURCE"
    CUSTOM_ALERT = "CUSTOM_ALERT"


class ProblemStatus:
    """Problem lifecycle states."""

    OPEN = "OPEN"
    CONFIRMED = "CONFIRMED"
    RESOLVED = "RESOLVED"


_PROBLEM_CATEGORY_RULES = {
    "NotReady": ProblemCategory.AVAILABILITY,
    "CrashLoopBackOff": ProblemCategory.AVAILABILITY,
    "OOMKilled": ProblemCategory.RESOURCE,
    "MemoryPressure": ProblemCategory.RESOURCE,
    "DiskPressure": ProblemCategory.RESOURCE,
    "PIDPressure": ProblemCategory.RESOURCE,
    "ImagePull": ProblemCategory.ERROR,
    "FailedScheduling": ProblemCategory.AVAILABILITY,
    "Pending": ProblemCategory.AVAILABILITY,
    "Unhealthy": ProblemCategory.AVAILABILITY,
    "latency": ProblemCategory.SLOWDOWN,
    "timeout": ProblemCategory.SLOWDOWN,
    "slow": ProblemCategory.SLOWDOWN,
    "Evicted": ProblemCategory.RESOURCE,
    "FailedMount": ProblemCategory.ERROR,
    "BackOff": ProblemCategory.ERROR,
    "blackholed": ProblemCategory.AVAILABILITY,
    "endpoint": ProblemCategory.AVAILABILITY,
    "DNS": ProblemCategory.AVAILABILITY,
    "certificate": ProblemCategory.ERROR,
    "EXPIRED": ProblemCategory.AVAILABILITY,
    "TLS": ProblemCategory.ERROR,
    "quota": ProblemCategory.RESOURCE,
    "saturated": ProblemCategory.RESOURCE,
    "SLO breach": ProblemCategory.SLOWDOWN,
    "BackoffLimitExceeded": ProblemCategory.ERROR,
    "Job": ProblemCategory.ERROR,
}

_TEMPORAL_WINDOW_SEC = 300  # 5-minute window for grouping related signals


def _classify_problem_category(description: str) -> str:
    """Classify a signal into a Dynatrace-style problem category."""
    desc_lower = description.lower()
    for keyword, category in _PROBLEM_CATEGORY_RULES.items():
        if keyword.lower() in desc_lower:
            return category
    if any(w in desc_lower for w in ("error", "fail", "exception", "panic")):
        return ProblemCategory.ERROR
    if any(w in desc_lower for w in ("slow", "latency", "timeout", "duration")):
        return ProblemCategory.SLOWDOWN
    if any(w in desc_lower for w in ("cpu", "memory", "disk", "quota", "limit")):
        return ProblemCategory.RESOURCE
    return ProblemCategory.CUSTOM_ALERT


def _deduplicate_signals(signals: List[Dict]) -> List[Dict]:
    """
    Remove duplicate signals from multiple collectors.
    Dedup key = (entity_type, entity_name, namespace, description_prefix).
    Keeps the signal with the highest severity.
    """
    seen: Dict[str, Dict] = {}
    for sig in signals:
        desc_prefix = sig["description"][:80]
        key = f"{sig['entity_type']}:{sig.get('namespace', '')}/{sig['entity_name']}|{desc_prefix}"
        if key not in seen:
            seen[key] = sig
        else:
            if _SEVERITY_RANK.get(sig["severity"], 0) > _SEVERITY_RANK.get(seen[key]["severity"], 0):
                seen[key] = sig
    return list(seen.values())


def _parse_iso_ts(ts_str: str) -> float:
    """Parse ISO timestamp to epoch seconds. Returns 0 on failure."""
    if not ts_str:
        return 0.0
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return 0.0


def _group_problems(signals: List[Dict], entity_graph: Dict) -> List[Dict]:
    """
    Group related signals into Dynatrace-style Problems.

    Grouping rules:
    1. Signals on the same entity within the temporal window → same problem
    2. Signals on entities connected by dependency edges → same problem
    3. Node signals + all pod signals on that node → same problem
    """
    if not signals:
        return []

    # Build adjacency from entity graph edges
    adjacency: Dict[str, Set[str]] = defaultdict(set)
    for edge in entity_graph.get("edges", []):
        src, tgt = edge["source"], edge["target"]
        adjacency[src].add(tgt)
        adjacency[tgt].add(src)

    # Assign each signal to its entity key
    sig_entities = []
    for sig in signals:
        ns = sig.get("namespace", "")
        key = f"{sig['entity_type']}:{ns}/{sig['entity_name']}" if ns else f"{sig['entity_type']}:{sig['entity_name']}"
        sig_entities.append((sig, key))

    # Union-Find for grouping
    parent: Dict[int, int] = {}

    def find(x):
        while parent.get(x, x) != x:
            parent[x] = parent.get(parent[x], parent[x])
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(len(sig_entities)):
        parent[i] = i

    for i in range(len(sig_entities)):
        sig_i, key_i = sig_entities[i]
        ts_i = _parse_iso_ts(sig_i.get("timestamp", ""))
        for j in range(i + 1, len(sig_entities)):
            sig_j, key_j = sig_entities[j]
            ts_j = _parse_iso_ts(sig_j.get("timestamp", ""))

            # Rule 1: Same entity within time window
            if key_i == key_j and abs(ts_i - ts_j) < _TEMPORAL_WINDOW_SEC:
                union(i, j)
                continue

            # Rule 2: Connected entities within time window
            if key_j in adjacency.get(key_i, set()) and abs(ts_i - ts_j) < _TEMPORAL_WINDOW_SEC:
                union(i, j)
                continue

            # Rule 3: Node → Pod on that node
            if sig_i["entity_type"] == EntityType.NODE and sig_j.get("node") == sig_i["entity_name"]:
                union(i, j)
            elif sig_j["entity_type"] == EntityType.NODE and sig_i.get("node") == sig_j["entity_name"]:
                union(i, j)

    # Group by root
    groups: Dict[int, List[int]] = defaultdict(list)
    for i in range(len(sig_entities)):
        groups[find(i)].append(i)

    # Build problems
    problems = []
    for group_id, indices in groups.items():
        group_sigs = [sig_entities[i][0] for i in indices]
        group_entities = list(set(sig_entities[i][1] for i in indices))

        # Problem severity = max signal severity
        max_sev = max(group_sigs, key=lambda s: _SEVERITY_RANK.get(s["severity"], 0))["severity"]

        # Problem category from highest-severity signal
        top_sig = max(group_sigs, key=lambda s: _SEVERITY_RANK.get(s["severity"], 0))
        category = _classify_problem_category(top_sig["description"])

        # Root cause entity = earliest signal with highest severity
        critical_sigs = [s for s in group_sigs if s["severity"] == max_sev]
        critical_sigs.sort(key=lambda s: _parse_iso_ts(s.get("timestamp", "")))
        root_entity_sig = critical_sigs[0] if critical_sigs else group_sigs[0]

        # Problem title (Dynatrace style)
        title = _build_problem_title(category, root_entity_sig, len(group_entities))

        problems.append(
            {
                "problem_id": f"P-{group_id:04d}",
                "title": title,
                "category": category,
                "severity": max_sev,
                "status": ProblemStatus.OPEN,
                "root_entity": f"{root_entity_sig['entity_type']}:{root_entity_sig.get('namespace', '')}/{root_entity_sig['entity_name']}",
                "affected_entities": group_entities,
                "affected_count": len(group_entities),
                "signal_count": len(group_sigs),
                "signals": [
                    {
                        "type": s["signal_type"],
                        "severity": s["severity"],
                        "entity": s["entity_name"],
                        "description": s["description"][:150],
                        "timestamp": s.get("timestamp", ""),
                    }
                    for s in sorted(group_sigs, key=lambda s: _parse_iso_ts(s.get("timestamp", "")))
                ],
                "start_time": min((s.get("timestamp", "") for s in group_sigs), default=""),
                "end_time": max((s.get("timestamp", "") for s in group_sigs), default=""),
            }
        )

    # Set CONFIRMED status for problems with 3+ corroborating signals (multiple signal types)
    for p in problems:
        signal_types = set(s["type"] for s in p.get("signals", []))
        if p["signal_count"] >= 3 or len(signal_types) >= 2:
            p["status"] = ProblemStatus.CONFIRMED

    # Sort problems by severity then signal count
    problems.sort(key=lambda p: (-_SEVERITY_RANK.get(p["severity"], 0), -p["signal_count"]))
    return problems


def _build_problem_title(category: str, root_sig: Dict, entity_count: int) -> str:
    """Build a Dynatrace-style problem title."""
    name = root_sig.get("entity_name", "unknown")
    ns = root_sig.get("namespace", "")
    prefix = f"{ns}/" if ns else ""

    if category == ProblemCategory.AVAILABILITY:
        return f"Availability problem on {prefix}{name} affecting {entity_count} entities"
    elif category == ProblemCategory.RESOURCE:
        return f"Resource contention on {prefix}{name} affecting {entity_count} entities"
    elif category == ProblemCategory.SLOWDOWN:
        return f"Slowdown detected on {prefix}{name} affecting {entity_count} entities"
    elif category == ProblemCategory.ERROR:
        return f"Error rate increase on {prefix}{name} affecting {entity_count} entities"
    return f"Custom alert on {prefix}{name} affecting {entity_count} entities"


def _build_affected_entity_tree(
    root_entity_key: str,
    entity_graph: Dict,
) -> List[Dict]:
    """
    Build Dynatrace-style affected entity tree from root cause outward.
    BFS traversal of entity graph from the root cause entity.
    """
    entities = entity_graph.get("entities", {})
    edges = entity_graph.get("edges", [])

    # Build adjacency (directed: source → target)
    children: Dict[str, List[Dict]] = defaultdict(list)
    for edge in edges:
        children[edge["source"]].append(
            {
                "target": edge["target"],
                "relation": edge["relation"],
            }
        )
        # Reverse edges too (e.g., pod → node means node affects pod)
        children[edge["target"]].append(
            {
                "target": edge["source"],
                "relation": f"inverse_{edge['relation']}",
            }
        )

    tree = []
    visited = set()
    queue = [(root_entity_key, 0)]  # (entity_key, depth)

    while queue:
        current, depth = queue.pop(0)
        if current in visited or depth > 5:
            continue
        visited.add(current)

        entity_info = entities.get(current, {})
        tree.append(
            {
                "entity": current,
                "depth": depth,
                "type": entity_info.get("type", "unknown"),
                "name": entity_info.get("name", current.split("/")[-1] if "/" in current else current),
                "namespace": entity_info.get("namespace", ""),
                "severity": entity_info.get("severity", "INFO"),
                "signal_count": len(entity_info.get("signals", [])),
            }
        )

        for child in children.get(current, []):
            if child["target"] not in visited:
                queue.append((child["target"], depth + 1))

    return tree


# SignalData Structure


def _make_signal(
    signal_type: str,
    entity_type: str,
    entity_name: str,
    namespace: str,
    severity: str,
    description: str,
    timestamp: str = "",
    raw_data: Optional[Dict] = None,
    node: str = "",
) -> Dict:
    """Create a normalized signal entry."""
    return {
        "signal_type": signal_type,
        "entity_type": entity_type,
        "entity_name": entity_name,
        "namespace": namespace,
        "node": node,
        "severity": severity,
        "description": description,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "raw_data": raw_data or {},
    }


# EntityGraph Builder


def _build_entity_graph(signals: List[Dict], k8s_data: Dict) -> Dict:
    """Build entity dependency graph from signals and K8s resource data."""
    entities: Dict[str, Dict] = {}
    edges: List[Dict] = []
    _seen_edges: Set[str] = set()

    def _add_entity(etype: str, name: str, namespace: str = "", node: str = "", metadata: Optional[Dict] = None):
        key = f"{etype}:{namespace}/{name}" if namespace else f"{etype}:{name}"
        if key not in entities:
            entities[key] = {
                "id": key,
                "type": etype,
                "name": name,
                "namespace": namespace,
                "node": node,
                "signals": [],
                "severity": "INFO",
                "metadata": metadata or {},
            }
        return key

    def _add_edge(src: str, dst: str, relation: str, weight: float = 1.0):
        edge_key = f"{src}->{dst}:{relation}"
        if edge_key not in _seen_edges:
            _seen_edges.add(edge_key)
            edges.append(
                {
                    "source": src,
                    "target": dst,
                    "relation": relation,
                    "weight": weight,
                }
            )

    # Build entities from K8s data
    # Nodes
    for line in (k8s_data.get("nodes", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            node_name = parts[0]
            status = parts[1] if len(parts) > 1 else "Unknown"
            _add_entity(EntityType.NODE, node_name, metadata={"status": status})

    # Pods with node placement
    for line in (k8s_data.get("pods_by_node", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            ns, pod, status, node = parts[0], parts[1], parts[2], parts[3]
            pod_key = _add_entity(EntityType.POD, pod, ns, node, {"status": status})
            node_key = _add_entity(EntityType.NODE, node)
            _add_edge(pod_key, node_key, "runs_on")
            # Infer deployment
            segments = pod.rsplit("-", 2)
            if len(segments) == 3:
                dep_name = segments[0]
                dep_key = _add_entity(EntityType.DEPLOYMENT, dep_name, ns)
                _add_edge(dep_key, pod_key, "manages")

    # Services → Pods (from endpoints or label selectors)
    for line in (k8s_data.get("services", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            ns = parts[0]
            svc = parts[1]
            svc_key = _add_entity(EntityType.SERVICE, svc, ns)
            # Link to deployments with matching name prefix
            for ek, ev in entities.items():
                if ev["type"] == EntityType.DEPLOYMENT and ev["namespace"] == ns:
                    if ev["name"] in svc or svc in ev["name"]:
                        _add_edge(svc_key, ek, "routes_to", 0.8)

    # PVCs
    for line in (k8s_data.get("pvcs", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            ns, pvc_name, status = parts[0], parts[1], parts[2]
            pvc_key = _add_entity(EntityType.PVC, pvc_name, ns, metadata={"status": status})

    # HPAs — link to target deployment
    for line in (k8s_data.get("hpas", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            ns, hpa_name, target = parts[0], parts[1], parts[2]
            hpa_key = _add_entity(EntityType.HPA, hpa_name, ns, metadata={"target": target})
            # Link HPA → target deployment
            dep_key = f"{EntityType.DEPLOYMENT}:{ns}/{target}"
            if dep_key in entities:
                _add_edge(hpa_key, dep_key, "scales", 0.9)

    # Ingresses — link to backend services
    for line in (k8s_data.get("ingresses", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            ns, ing_name = parts[0], parts[1]
            ing_class = parts[2] if len(parts) >= 3 else ""
            ing_key = _add_entity(EntityType.INGRESS, ing_name, ns, metadata={"class": ing_class})
            # Try to link ingress → services in same namespace
            for ek, ev in entities.items():
                if ev.get("type") == EntityType.SERVICE and ev.get("namespace") == ns:
                    _add_edge(ing_key, ek, "routes_to", 0.7)

    # Jobs
    for line in (k8s_data.get("jobs", "") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            ns, job_name = parts[0], parts[1]
            job_status = parts[2] if len(parts) >= 3 else ""
            _add_entity(EntityType.JOB, job_name, ns, metadata={"status": job_status})

    # Attach signals to entities
    for sig in signals:
        ns = sig.get("namespace", "")
        name = sig.get("entity_name", "")
        etype = sig.get("entity_type", EntityType.POD)
        key = f"{etype}:{ns}/{name}" if ns else f"{etype}:{name}"
        if key in entities:
            entities[key]["signals"].append(sig)
            # Upgrade severity
            if _SEVERITY_RANK.get(sig["severity"], 0) > _SEVERITY_RANK.get(entities[key]["severity"], 0):
                entities[key]["severity"] = sig["severity"]
        else:
            ek = _add_entity(etype, name, ns, sig.get("node", ""))
            entities[ek]["signals"].append(sig)
            entities[ek]["severity"] = sig["severity"]

    return {"entities": entities, "edges": edges}


# SignalCollectors


def _collect_k8s_events(context: str = "", lookback_min: int = 30) -> List[Dict]:
    """Collect recent K8s warning/error events."""
    signals = []
    try:
        data = _kubectl_tool.run_json(
            ["get", "events", "-A", "--field-selector", "type!=Normal", "--sort-by=.lastTimestamp"]
            + _ctx_args(context),
            timeout=10,
        )
        if data:
            for ev in data.get("items", [])[-200:]:
                meta = ev.get("metadata", {})
                ns = meta.get("namespace", "")
                reason = ev.get("reason", "")
                message = ev.get("message", "")
                involved = ev.get("involvedObject", {})
                kind = involved.get("kind", "Pod").lower()
                name = involved.get("name", "")
                ts = ev.get("lastTimestamp") or meta.get("creationTimestamp", "")

                severity = Severity.LOW
                if reason in ("OOMKilling", "OOMKilled", "FailedMount", "NodeNotReady"):
                    severity = Severity.CRITICAL
                elif reason in ("CrashLoopBackOff", "BackOff", "Unhealthy", "FailedScheduling"):
                    severity = Severity.HIGH
                elif reason in ("Killing", "Evicted", "Pulled"):
                    severity = Severity.MEDIUM

                etype = EntityType.POD
                if kind == "node":
                    etype = EntityType.NODE
                elif kind == "deployment":
                    etype = EntityType.DEPLOYMENT
                elif kind == "service":
                    etype = EntityType.SERVICE

                signals.append(
                    _make_signal(
                        CorrelationSignalKind.K8S_EVENT,
                        etype,
                        name,
                        ns,
                        severity,
                        f"[{reason}] {message[:200]}",
                        timestamp=ts,
                        raw_data={"reason": reason, "count": ev.get("count", 1)},
                        node=involved.get("name", "") if kind == "node" else "",
                    )
                )
    except Exception as e:
        log.warning("correlation: k8s events collection failed: %s", e)
    return signals


def _collect_pod_anomalies(context: str = "") -> List[Dict]:
    """Collect pod-level anomalies: CrashLoop, OOMKilled, ImagePull, Pending."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "pods", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for pod in data.get("items", []):
                meta = pod.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                spec = pod.get("spec", {})
                node = spec.get("nodeName", "")
                status = pod.get("status", {})
                phase = status.get("phase", "")

                for cs in status.get("containerStatuses", []):
                    restarts = cs.get("restartCount", 0)
                    waiting = cs.get("state", {}).get("waiting", {})
                    terminated = cs.get("state", {}).get("terminated", {})
                    last_terminated = cs.get("lastState", {}).get("terminated", {})

                    # CrashLoopBackOff
                    if waiting.get("reason") == "CrashLoopBackOff":
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.K8S_EVENT,
                                EntityType.POD,
                                name,
                                ns,
                                Severity.HIGH,
                                f"CrashLoopBackOff (restarts={restarts})",
                                node=node,
                                raw_data={"restarts": restarts, "container": cs.get("name", "")},
                            )
                        )

                    # OOMKilled
                    for term in [terminated, last_terminated]:
                        if term.get("reason") == "OOMKilled" or term.get("exitCode") == 137:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.K8S_EVENT,
                                    EntityType.POD,
                                    name,
                                    ns,
                                    Severity.CRITICAL,
                                    f"OOMKilled (exit=137, restarts={restarts})",
                                    node=node,
                                    raw_data={"restarts": restarts, "exit_code": 137},
                                )
                            )
                            break

                    # ImagePullBackOff
                    if waiting.get("reason") in ("ImagePullBackOff", "ErrImagePull"):
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.K8S_EVENT,
                                EntityType.POD,
                                name,
                                ns,
                                Severity.HIGH,
                                f"ImagePull failure: {waiting.get('message', '')[:150]}",
                                node=node,
                                raw_data={"image": cs.get("image", "")},
                            )
                        )

                # Pending pods
                if phase == "Pending":
                    for cond in status.get("conditions", []):
                        if cond.get("type") == "PodScheduled" and cond.get("status") == "False":
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.K8S_EVENT,
                                    EntityType.POD,
                                    name,
                                    ns,
                                    Severity.HIGH,
                                    f"Pending: {cond.get('reason', '')} - {cond.get('message', '')[:150]}",
                                    raw_data={"reason": cond.get("reason", "")},
                                )
                            )
    except Exception as e:
        log.warning("correlation: pod anomaly collection failed: %s", e)
    return signals


def _collect_node_conditions(context: str = "") -> List[Dict]:
    """Collect node-level conditions: NotReady, DiskPressure, MemoryPressure."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "nodes"] + _ctx_args(context), timeout=10)
        if data:
            for node in data.get("items", []):
                name = node.get("metadata", {}).get("name", "")
                for cond in node.get("status", {}).get("conditions", []):
                    ctype = cond.get("type", "")
                    cstatus = cond.get("status", "")
                    if ctype == "Ready" and cstatus != "True":
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.K8S_EVENT,
                                EntityType.NODE,
                                name,
                                "",
                                Severity.CRITICAL,
                                f"Node NotReady: {cond.get('reason', '')} - {cond.get('message', '')[:150]}",
                                node=name,
                            )
                        )
                    elif ctype in ("DiskPressure", "MemoryPressure", "PIDPressure") and cstatus == "True":
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.K8S_EVENT,
                                EntityType.NODE,
                                name,
                                "",
                                Severity.HIGH,
                                f"{ctype}: {cond.get('reason', '')}",
                                node=name,
                            )
                        )
    except Exception as e:
        log.warning("correlation: node conditions collection failed: %s", e)
    return signals


def _collect_deployment_changes(context: str = "") -> List[Dict]:
    """Collect recent deployment rollout changes."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "replicasets", "-A"] + _ctx_args(context), timeout=10)
        if data:
            now = datetime.now(timezone.utc)
            for rs in data.get("items", []):
                meta = rs.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                creation = meta.get("creationTimestamp", "")
                revision = meta.get("annotations", {}).get("deployment.kubernetes.io/revision", "")
                owner_refs = meta.get("ownerReferences", [])
                dep_name = ""
                for ref in owner_refs:
                    if ref.get("kind") == "Deployment":
                        dep_name = ref.get("name", "")
                        break

                if creation and dep_name:
                    try:
                        ts = datetime.fromisoformat(creation.replace("Z", "+00:00"))
                        if (now - ts) < timedelta(hours=2):
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.DEPLOYMENT_CHANGE,
                                    EntityType.DEPLOYMENT,
                                    dep_name,
                                    ns,
                                    Severity.MEDIUM,
                                    f"Deployment rollout: {dep_name} rev={revision}",
                                    timestamp=creation,
                                    raw_data={"revision": revision, "replicaset": name},
                                )
                            )
                    except (ValueError, TypeError):
                        pass
    except Exception as e:
        log.warning("correlation: deployment changes collection failed: %s", e)
    return signals


def _collect_metric_anomalies() -> List[Dict]:
    """Collect metric anomalies from anomaly_detector module."""
    signals = []
    try:
        import anomaly_detector

        summary = anomaly_detector.get_summary()
        if summary.get("scanned"):
            for a in summary.get("active_anomalies", []):
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.METRIC_ANOMALY,
                        EntityType.POD,
                        a.get("entity", "unknown"),
                        a.get("namespace", ""),
                        Severity.CRITICAL if a.get("score", 0) < -0.3 else Severity.HIGH,
                        f"Metric anomaly: {a.get('metric', '')} score={a.get('score', 'N/A')}",
                        raw_data=a,
                    )
                )
    except Exception as e:
        log.debug("correlation: anomaly_detector not available: %s", e)
    return signals


def _collect_synthetic_failures() -> List[Dict]:
    """Collect synthetic monitoring probe failures."""
    signals = []
    try:
        import synthetic_monitor

        probes = synthetic_monitor.list_probes()
        for probe in probes:
            results = synthetic_monitor.get_latest_results(probe["id"], limit=5)
            for result in results:
                if not result.get("success"):
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.SYNTHETIC_FAILURE,
                            EntityType.SERVICE,
                            probe.get("name", ""),
                            "",
                            Severity.HIGH if result.get("status_code", 0) >= 500 else Severity.MEDIUM,
                            f"Synthetic probe failed: {probe.get('name', '')} → {result.get('reason', 'unknown')}",
                            timestamp=result.get("ts", ""),
                            raw_data={"url": probe.get("url", ""), "status_code": result.get("status_code")},
                        )
                    )
    except Exception as e:
        log.debug("correlation: synthetic_monitor not available: %s", e)
    return signals


def _collect_gitops_changes() -> List[Dict]:
    """Collect GitOps reconciliation changes."""
    signals = []
    try:
        import gitops_reconcile

        summary = gitops_reconcile.get_summary()
        if summary.get("scanned"):
            for shadow in summary.get("shadows", [])[:10]:
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.CONFIG_CHANGE,
                        EntityType.DEPLOYMENT,
                        shadow.get("name", ""),
                        shadow.get("namespace", ""),
                        Severity.MEDIUM,
                        f"Shadow deployment (not in Git): {shadow.get('kind', '')}/{shadow.get('name', '')}",
                        raw_data=shadow,
                    )
                )
            for fail in summary.get("failed_applies", [])[:10]:
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.CONFIG_CHANGE,
                        EntityType.DEPLOYMENT,
                        fail.get("name", ""),
                        fail.get("namespace", ""),
                        Severity.HIGH,
                        f"Failed apply: {fail.get('source', '')} → {fail.get('error', '')[:100]}",
                        raw_data=fail,
                    )
                )
    except Exception as e:
        log.debug("correlation: gitops_reconcile not available: %s", e)
    return signals


def _collect_log_errors() -> List[Dict]:
    """Collect log-level errors from Loki, Elasticsearch, Splunk."""
    signals = []

    # Loki
    try:
        import loki_client

        if loki_client.test_connection().get("available"):
            errors = loki_client.query_errors(limit=20) if hasattr(loki_client, "query_errors") else []
            for entry in errors:
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.LOG_ERROR,
                        EntityType.POD,
                        entry.get("pod", entry.get("labels", {}).get("pod", "unknown")),
                        entry.get("namespace", entry.get("labels", {}).get("namespace", "")),
                        Severity.HIGH
                        if "fatal" in entry.get("message", "").lower() or "panic" in entry.get("message", "").lower()
                        else Severity.MEDIUM,
                        f"[Loki] {entry.get('message', '')[:200]}",
                        timestamp=entry.get("timestamp", ""),
                        raw_data={"source": "loki"},
                    )
                )
    except Exception as e:
        log.debug("correlation: loki log collection skipped: %s", e)

    # Elasticsearch
    try:
        import elastic_client

        if elastic_client.test_connection().get("available"):
            errors = elastic_client.query_errors(limit=20) if hasattr(elastic_client, "query_errors") else []
            for entry in errors:
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.LOG_ERROR,
                        EntityType.POD,
                        entry.get("pod", "unknown"),
                        entry.get("namespace", ""),
                        Severity.HIGH if entry.get("level", "").lower() in ("fatal", "critical") else Severity.MEDIUM,
                        f"[Elastic] {entry.get('message', '')[:200]}",
                        timestamp=entry.get("timestamp", ""),
                        raw_data={"source": "elasticsearch"},
                    )
                )
    except Exception as e:
        log.debug("correlation: elastic log collection skipped: %s", e)

    # Splunk
    try:
        import splunk_client

        if splunk_client.test_connection().get("available"):
            errors = splunk_client.query_errors(limit=20) if hasattr(splunk_client, "query_errors") else []
            for entry in errors:
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.LOG_ERROR,
                        EntityType.POD,
                        entry.get("pod", "unknown"),
                        entry.get("namespace", ""),
                        Severity.MEDIUM,
                        f"[Splunk] {entry.get('message', '')[:200]}",
                        timestamp=entry.get("timestamp", ""),
                        raw_data={"source": "splunk"},
                    )
                )
    except Exception as e:
        log.debug("correlation: splunk log collection skipped: %s", e)

    return signals


def _collect_trace_failures() -> List[Dict]:
    """Collect trace failures from Jaeger/Tempo."""
    signals = []
    try:
        import trace_client

        conn = trace_client.test_connection()
        if conn.get("available"):
            errors = trace_client.query_error_traces(limit=20) if hasattr(trace_client, "query_error_traces") else []
            for tr in errors:
                svc = tr.get("service", tr.get("serviceName", "unknown"))
                op = tr.get("operation", tr.get("operationName", ""))
                status = tr.get("status_code", tr.get("statusCode", 0))
                dur = tr.get("duration_ms", tr.get("duration", 0))
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.TRACE_FAILURE,
                        EntityType.SERVICE,
                        svc,
                        tr.get("namespace", ""),
                        Severity.HIGH if status >= 500 else Severity.MEDIUM,
                        f"Trace error: {svc}/{op} status={status} dur={dur}ms",
                        timestamp=tr.get("timestamp", ""),
                        raw_data={"trace_id": tr.get("traceID", ""), "source": conn.get("backend", "jaeger")},
                    )
                )
    except Exception as e:
        log.debug("correlation: trace collection skipped: %s", e)
    return signals


def _collect_security_events() -> List[Dict]:
    """Collect security events from RBAC, compliance, and network policy modules."""
    signals = []

    # RBAC violations
    try:
        import rbac_analyzer

        summary = rbac_analyzer.get_summary() if hasattr(rbac_analyzer, "get_summary") else {}
        for finding in summary.get("critical_findings", summary.get("findings", []))[:10]:
            signals.append(
                _make_signal(
                    CorrelationSignalKind.SECURITY_EVENT,
                    EntityType.NAMESPACE,
                    finding.get("subject", finding.get("name", "unknown")),
                    finding.get("namespace", ""),
                    Severity.HIGH if finding.get("severity", "").upper() in ("CRITICAL", "HIGH") else Severity.MEDIUM,
                    f"[RBAC] {finding.get('description', finding.get('message', 'RBAC finding'))}",
                    raw_data={"source": "rbac_analyzer"},
                )
            )
    except Exception as e:
        log.debug("correlation: rbac security collection skipped: %s", e)

    # Compliance failures
    try:
        import compliance as _comp

        summary = _comp.get_summary() if hasattr(_comp, "get_summary") else {}
        for fail in summary.get("failures", [])[:10]:
            signals.append(
                _make_signal(
                    CorrelationSignalKind.SECURITY_EVENT,
                    EntityType.NAMESPACE,
                    fail.get("resource", fail.get("name", "unknown")),
                    fail.get("namespace", ""),
                    Severity.HIGH,
                    f"[Compliance] {fail.get('rule', fail.get('check', ''))} — {fail.get('message', '')[:100]}",
                    raw_data={"source": "compliance"},
                )
            )
    except Exception as e:
        log.debug("correlation: compliance security collection skipped: %s", e)

    # Network Policy gaps
    try:
        import network_policy

        summary = network_policy.get_summary() if hasattr(network_policy, "get_summary") else {}
        for gap in summary.get("unprotected_namespaces", [])[:10]:
            ns = gap if isinstance(gap, str) else gap.get("namespace", "")
            signals.append(
                _make_signal(
                    CorrelationSignalKind.SECURITY_EVENT,
                    EntityType.NAMESPACE,
                    ns,
                    ns,
                    Severity.MEDIUM,
                    f"[NetPol] Namespace '{ns}' has no NetworkPolicy — all traffic allowed",
                    raw_data={"source": "network_policy"},
                )
            )
    except Exception as e:
        log.debug("correlation: network_policy security collection skipped: %s", e)

    return signals


def _collect_hpa_events(context: str = "") -> List[Dict]:
    """Collect HPA scaling failures: unable to scale, max replicas reached."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "hpa", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for hpa in data.get("items", []):
                meta = hpa.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                status = hpa.get("status", {})
                spec = hpa.get("spec", {})
                current = status.get("currentReplicas", 0)
                desired = status.get("desiredReplicas", 0)
                max_rep = spec.get("maxReplicas", 0)
                conditions = status.get("conditions", [])

                for cond in conditions:
                    if cond.get("status") == "False":
                        ctype = cond.get("type", "")
                        reason = cond.get("reason", "")
                        msg = cond.get("message", "")
                        sev = Severity.HIGH if ctype in ("AbleToScale", "ScalingActive") else Severity.MEDIUM
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.METRIC_ANOMALY,
                                EntityType.HPA,
                                name,
                                ns,
                                sev,
                                f"HPA {ctype} failed: {reason} — {msg[:150]}",
                                raw_data={"current": current, "desired": desired, "max": max_rep},
                            )
                        )

                # At max replicas but still needs more
                if max_rep > 0 and current == max_rep and desired >= max_rep:
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.METRIC_ANOMALY,
                            EntityType.HPA,
                            name,
                            ns,
                            Severity.HIGH,
                            f"HPA {name} at max replicas ({max_rep}) — cannot scale further",
                            raw_data={"current": current, "desired": desired, "max": max_rep},
                        )
                    )
    except Exception as e:
        log.warning("correlation: hpa events collection failed: %s", e)
    return signals


def _collect_pvc_issues(context: str = "") -> List[Dict]:
    """Collect PVC failures: Pending, Lost, Failed binding."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "pvc", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for pvc in data.get("items", []):
                meta = pvc.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                phase = pvc.get("status", {}).get("phase", "")
                storage_class = pvc.get("spec", {}).get("storageClassName", "")
                capacity = pvc.get("status", {}).get("capacity", {}).get("storage", "?")

                if phase == "Pending":
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.K8S_EVENT,
                            EntityType.PVC,
                            name,
                            ns,
                            Severity.HIGH,
                            f"PVC {name} stuck in Pending (storageClass={storage_class})",
                            raw_data={"phase": phase, "storage_class": storage_class},
                        )
                    )
                elif phase == "Lost":
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.K8S_EVENT,
                            EntityType.PVC,
                            name,
                            ns,
                            Severity.CRITICAL,
                            f"PVC {name} Lost — data may be inaccessible (capacity={capacity})",
                            raw_data={"phase": phase, "capacity": capacity},
                        )
                    )
    except Exception as e:
        log.warning("correlation: pvc issues collection failed: %s", e)
    return signals


def _collect_node_resource_pressure(context: str = "") -> List[Dict]:
    """Collect node-level CPU/memory/disk saturation from kubectl top + allocatable."""
    signals = []
    try:
        # Get node allocatable resources
        nodes_data = _kubectl_tool.run_json(["get", "nodes"] + _ctx_args(context), timeout=10)
        node_alloc = {}
        if nodes_data:
            for node in nodes_data.get("items", []):
                name = node.get("metadata", {}).get("name", "")
                alloc = node.get("status", {}).get("allocatable", {})
                cpu_str = alloc.get("cpu", "0")
                mem_str = alloc.get("memory", "0")
                cpu_m = (
                    int(cpu_str) * 1000
                    if cpu_str.isdigit()
                    else int(cpu_str.replace("m", ""))
                    if "m" in cpu_str
                    else 4000
                )
                mem_ki = (
                    int(mem_str.replace("Ki", ""))
                    if "Ki" in mem_str
                    else int(mem_str.replace("Gi", "")) * 1048576
                    if "Gi" in mem_str
                    else 8000000
                )
                node_alloc[name] = {"cpu_m": cpu_m, "mem_ki": mem_ki}

        # Get node usage from kubectl top
        top_raw = _kubectl_tool.run_text(["top", "nodes", "--no-headers"] + _ctx_args(context), timeout=10)
        if top_raw:
            for line in top_raw.strip().splitlines():
                parts = line.split()
                if len(parts) >= 5:
                    name = parts[0]
                    cpu_pct = parts[2].replace("%", "")
                    mem_pct = parts[4].replace("%", "")
                    try:
                        cpu_val = int(cpu_pct)
                        mem_val = int(mem_pct)
                    except ValueError:
                        continue

                    if cpu_val >= 90:
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.NODE_RESOURCE,
                                EntityType.NODE,
                                name,
                                "",
                                Severity.CRITICAL,
                                f"Node {name} CPU saturated: {cpu_val}% used",
                                node=name,
                                raw_data={"cpu_pct": cpu_val, "mem_pct": mem_val},
                            )
                        )
                    elif cpu_val >= 75:
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.NODE_RESOURCE,
                                EntityType.NODE,
                                name,
                                "",
                                Severity.HIGH,
                                f"Node {name} CPU high: {cpu_val}% used",
                                node=name,
                                raw_data={"cpu_pct": cpu_val, "mem_pct": mem_val},
                            )
                        )

                    if mem_val >= 90:
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.NODE_RESOURCE,
                                EntityType.NODE,
                                name,
                                "",
                                Severity.CRITICAL,
                                f"Node {name} memory saturated: {mem_val}% used",
                                node=name,
                                raw_data={"cpu_pct": cpu_val, "mem_pct": mem_val},
                            )
                        )
                    elif mem_val >= 80:
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.NODE_RESOURCE,
                                EntityType.NODE,
                                name,
                                "",
                                Severity.HIGH,
                                f"Node {name} memory high: {mem_val}% used",
                                node=name,
                                raw_data={"cpu_pct": cpu_val, "mem_pct": mem_val},
                            )
                        )
    except Exception as e:
        log.warning("correlation: node resource pressure collection failed: %s", e)
    return signals


def _collect_network_errors(context: str = "") -> List[Dict]:
    """Collect network-level errors: DNS failures, endpoint not ready, service mesh errors."""
    signals = []
    try:
        # Endpoints not ready — services pointing to no backends
        data = _kubectl_tool.run_json(["get", "endpoints", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for ep in data.get("items", []):
                meta = ep.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                subsets = ep.get("subsets", [])
                # Skip kube-system endpoints
                if ns in ("kube-system", "kube-public", "kube-node-lease"):
                    continue
                total_addresses = sum(len(s.get("addresses", [])) for s in subsets)
                not_ready = sum(len(s.get("notReadyAddresses", [])) for s in subsets)
                if total_addresses == 0 and not_ready == 0:
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.NETWORK_ERROR,
                            EntityType.SERVICE,
                            name,
                            ns,
                            Severity.HIGH,
                            f"Service {ns}/{name} has no ready endpoints — traffic blackholed",
                            raw_data={"ready": 0, "not_ready": 0},
                        )
                    )
                elif not_ready > 0 and not_ready >= total_addresses:
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.NETWORK_ERROR,
                            EntityType.SERVICE,
                            name,
                            ns,
                            Severity.MEDIUM,
                            f"Service {ns}/{name} has {not_ready} not-ready endpoints out of {total_addresses + not_ready}",
                            raw_data={"ready": total_addresses, "not_ready": not_ready},
                        )
                    )

        # DNS resolution issues from CoreDNS events
        dns_data = _kubectl_tool.run_json(
            ["get", "events", "-n", "kube-system", "--field-selector", "involvedObject.name=coredns"]
            + _ctx_args(context),
            timeout=10,
        )
        if dns_data:
            events = dns_data.get("items", [])
            for ev in events[-10:]:
                if ev.get("type", "") != "Normal":
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.NETWORK_ERROR,
                            EntityType.SERVICE,
                            "coredns",
                            "kube-system",
                            Severity.HIGH,
                            f"[DNS] CoreDNS: {ev.get('reason', '')} — {ev.get('message', '')[:150]}",
                            timestamp=ev.get("lastTimestamp", ""),
                        )
                    )
    except Exception as e:
        log.warning("correlation: network error collection failed: %s", e)

    # Service mesh errors (Istio proxy)
    try:
        data = _kubectl_tool.run_json(
            ["get", "pods", "-A", "-l", "sidecar.istio.io/status"] + _ctx_args(context), timeout=10
        )
        if data:
            for pod in data.get("items", []):
                meta = pod.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                for cs in pod.get("status", {}).get("containerStatuses", []):
                    if cs.get("name") == "istio-proxy" and not cs.get("ready", True):
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.NETWORK_ERROR,
                                EntityType.POD,
                                name,
                                ns,
                                Severity.HIGH,
                                f"Istio sidecar not ready on {ns}/{name} — mesh traffic disrupted",
                                node=pod.get("spec", {}).get("nodeName", ""),
                            )
                        )
    except Exception as e:
        log.debug("correlation: service mesh error collection skipped: %s", e)

    return signals


def _collect_ingress_errors(context: str = "") -> List[Dict]:
    """Collect ingress-level issues: missing backends, TLS misconfig, class mismatch."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "ingress", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for ing in data.get("items", []):
                meta = ing.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                spec = ing.get("spec", {})
                status = ing.get("status", {})

                # Check for missing load balancer IP (ingress not provisioned)
                lb_ingress = status.get("loadBalancer", {}).get("ingress", [])
                if not lb_ingress:
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.NETWORK_ERROR,
                            EntityType.INGRESS,
                            name,
                            ns,
                            Severity.MEDIUM,
                            f"Ingress {ns}/{name} has no loadBalancer IP — not yet provisioned or controller missing",
                            raw_data={"class": spec.get("ingressClassName", "")},
                        )
                    )

                # Check TLS configuration
                for tls in spec.get("tls", []):
                    secret_name = tls.get("secretName", "")
                    if not secret_name:
                        hosts = tls.get("hosts", [])
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.NETWORK_ERROR,
                                EntityType.INGRESS,
                                name,
                                ns,
                                Severity.HIGH,
                                f"Ingress {ns}/{name} TLS hosts {hosts} missing secretName — HTTPS will fail",
                            )
                        )

                # Check rules have valid backends
                for rule in spec.get("rules", []):
                    for path in rule.get("http", {}).get("paths", []):
                        backend = path.get("backend", {})
                        svc = backend.get("service", {})
                        svc_name = svc.get("name", "")
                        port = svc.get("port", {})
                        if svc_name and not port:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.NETWORK_ERROR,
                                    EntityType.INGRESS,
                                    name,
                                    ns,
                                    Severity.MEDIUM,
                                    f"Ingress {ns}/{name} rule → service {svc_name} missing port config",
                                )
                            )
    except Exception as e:
        log.warning("correlation: ingress error collection failed: %s", e)
    return signals


def _collect_job_failures(context: str = "") -> List[Dict]:
    """Collect failed Jobs and CronJobs that hit backoffLimit or are suspended."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "jobs", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for job in data.get("items", []):
                meta = job.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                status = job.get("status", {})
                spec = job.get("spec", {})

                failed = status.get("failed", 0)
                succeeded = status.get("succeeded", 0)
                conditions = status.get("conditions", [])

                for cond in conditions:
                    if cond.get("type") == "Failed" and cond.get("status") == "True":
                        reason = cond.get("reason", "")
                        msg = cond.get("message", "")
                        sev = Severity.HIGH if reason == "BackoffLimitExceeded" else Severity.MEDIUM
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.JOB_FAILURE,
                                EntityType.JOB,
                                name,
                                ns,
                                sev,
                                f"Job {name} failed: {reason} — {msg[:150]}",
                                raw_data={"failed": failed, "succeeded": succeeded, "reason": reason},
                            )
                        )

                # Active but no completions for too long
                active = status.get("active", 0)
                if active > 0 and not status.get("completionTime"):
                    deadline = spec.get("activeDeadlineSeconds", 0)
                    if deadline and deadline > 0:
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.JOB_FAILURE,
                                EntityType.JOB,
                                name,
                                ns,
                                Severity.LOW,
                                f"Job {name} still active (deadline={deadline}s, failed={failed})",
                                raw_data={"active": active, "deadline": deadline},
                            )
                        )

        # CronJob suspended or last schedule failed
        cj_data = _kubectl_tool.run_json(["get", "cronjobs", "-A"] + _ctx_args(context), timeout=10)
        if cj_data:
            data = cj_data
            for cj in data.get("items", []):
                meta = cj.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                spec = cj.get("spec", {})
                status = cj.get("status", {})

                if spec.get("suspend"):
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.JOB_FAILURE,
                            EntityType.CRONJOB,
                            name,
                            ns,
                            Severity.LOW,
                            f"CronJob {name} is suspended",
                            raw_data={"schedule": spec.get("schedule", "")},
                        )
                    )

                # Check if last scheduled time is too old
                last = status.get("lastScheduleTime", "")
                if last:
                    try:
                        last_dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
                        age_hours = (datetime.now(timezone.utc) - last_dt).total_seconds() / 3600
                        schedule = spec.get("schedule", "")
                        if age_hours > 48 and "* * *" not in schedule:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.JOB_FAILURE,
                                    EntityType.CRONJOB,
                                    name,
                                    ns,
                                    Severity.MEDIUM,
                                    f"CronJob {name} last ran {age_hours:.0f}h ago (schedule={schedule})",
                                    raw_data={"last_schedule": last, "schedule": schedule},
                                )
                            )
                    except (ValueError, TypeError):
                        pass
    except Exception as e:
        log.warning("correlation: job failure collection failed: %s", e)
    return signals


def _collect_resource_quota_violations(context: str = "") -> List[Dict]:
    """Collect ResourceQuota near-limit and exceeded violations."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "resourcequota", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for rq in data.get("items", []):
                meta = rq.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                hard = rq.get("status", {}).get("hard", {})
                used = rq.get("status", {}).get("used", {})

                for resource, limit_str in hard.items():
                    used_str = used.get(resource, "0")
                    try:
                        limit_val = _parse_resource_quantity(limit_str)
                        used_val = _parse_resource_quantity(used_str)
                        if limit_val <= 0:
                            continue
                        pct = (used_val / limit_val) * 100

                        if pct >= 100:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.RESOURCE_QUOTA,
                                    EntityType.NAMESPACE,
                                    ns,
                                    ns,
                                    Severity.CRITICAL,
                                    f"ResourceQuota '{name}' exceeded: {resource} {used_str}/{limit_str} ({pct:.0f}%)",
                                    raw_data={"resource": resource, "used": used_str, "limit": limit_str, "pct": pct},
                                )
                            )
                        elif pct >= 85:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.RESOURCE_QUOTA,
                                    EntityType.NAMESPACE,
                                    ns,
                                    ns,
                                    Severity.HIGH,
                                    f"ResourceQuota '{name}' near limit: {resource} {used_str}/{limit_str} ({pct:.0f}%)",
                                    raw_data={"resource": resource, "used": used_str, "limit": limit_str, "pct": pct},
                                )
                            )
                    except (ValueError, TypeError):
                        pass
    except Exception as e:
        log.warning("correlation: resource quota collection failed: %s", e)
    return signals


def _parse_resource_quantity(qty: str) -> float:
    """Parse K8s resource quantity (e.g. '500m', '2Gi', '100', '4Ki') to a float."""
    return _k8s_res.parse_resource_qty(qty)


def _collect_certificate_expiry(context: str = "") -> List[Dict]:
    """Collect TLS certificates expiring within 30 days (cert-manager or K8s secrets)."""
    signals = []
    try:
        # cert-manager Certificate resources
        data = _kubectl_tool.run_json(["get", "certificates.cert-manager.io", "-A"] + _ctx_args(context), timeout=10)
        if data:
            now = datetime.now(timezone.utc)
            for cert in data.get("items", []):
                meta = cert.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                status = cert.get("status", {})
                not_after = status.get("notAfter", "")
                ready = False
                for cond in status.get("conditions", []):
                    if cond.get("type") == "Ready" and cond.get("status") == "True":
                        ready = True

                if not ready:
                    signals.append(
                        _make_signal(
                            CorrelationSignalKind.CERT_EXPIRY,
                            EntityType.CERTIFICATE,
                            name,
                            ns,
                            Severity.HIGH,
                            f"Certificate {ns}/{name} not ready — TLS will fail",
                            raw_data={"ready": False},
                        )
                    )

                if not_after:
                    try:
                        exp = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                        days_left = (exp - now).days
                        if days_left < 0:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.CERT_EXPIRY,
                                    EntityType.CERTIFICATE,
                                    name,
                                    ns,
                                    Severity.CRITICAL,
                                    f"Certificate {ns}/{name} EXPIRED {abs(days_left)} days ago",
                                    raw_data={"expires": not_after, "days_left": days_left},
                                )
                            )
                        elif days_left <= 7:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.CERT_EXPIRY,
                                    EntityType.CERTIFICATE,
                                    name,
                                    ns,
                                    Severity.HIGH,
                                    f"Certificate {ns}/{name} expires in {days_left} days",
                                    raw_data={"expires": not_after, "days_left": days_left},
                                )
                            )
                        elif days_left <= 30:
                            signals.append(
                                _make_signal(
                                    CorrelationSignalKind.CERT_EXPIRY,
                                    EntityType.CERTIFICATE,
                                    name,
                                    ns,
                                    Severity.MEDIUM,
                                    f"Certificate {ns}/{name} expires in {days_left} days",
                                    raw_data={"expires": not_after, "days_left": days_left},
                                )
                            )
                    except (ValueError, TypeError):
                        pass
    except Exception as e:
        log.debug("correlation: certificate expiry collection skipped: %s", e)
    return signals


def _collect_pod_resource_anomalies(context: str = "") -> List[Dict]:
    """Collect pods with no resource limits, or requests exceeding node capacity."""
    signals = []
    try:
        data = _kubectl_tool.run_json(["get", "pods", "-A"] + _ctx_args(context), timeout=10)
        if data:
            for pod in data.get("items", []):
                meta = pod.get("metadata", {})
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                # Skip system namespaces
                if ns in ("kube-system", "kube-public", "kube-node-lease"):
                    continue
                phase = pod.get("status", {}).get("phase", "")
                if phase in ("Succeeded", "Failed"):
                    continue
                for container in pod.get("spec", {}).get("containers", []):
                    resources = container.get("resources", {})
                    limits = resources.get("limits", {})
                    requests = resources.get("requests", {})
                    cname = container.get("name", "")

                    # No memory limit set
                    if not limits.get("memory"):
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.METRIC_ANOMALY,
                                EntityType.POD,
                                name,
                                ns,
                                Severity.MEDIUM,
                                f"Container {cname} in {ns}/{name} has no memory limit — OOM risk",
                                raw_data={"container": cname, "issue": "no_memory_limit"},
                            )
                        )

                    # No CPU limit set
                    if not limits.get("cpu"):
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.METRIC_ANOMALY,
                                EntityType.POD,
                                name,
                                ns,
                                Severity.LOW,
                                f"Container {cname} in {ns}/{name} has no CPU limit — noisy neighbor risk",
                                raw_data={"container": cname, "issue": "no_cpu_limit"},
                            )
                        )
    except Exception as e:
        log.warning("correlation: pod resource anomaly collection failed: %s", e)
    return signals


def _collect_slo_breaches() -> List[Dict]:
    """Collect SLO breaches from synthetic_monitor module."""
    signals = []
    try:
        import synthetic_monitor

        probes = synthetic_monitor.list_probes() if hasattr(synthetic_monitor, "list_probes") else []
        for probe in probes:
            slo = probe.get("slo_target_pct", 0)
            if slo <= 0:
                continue
            results = (
                synthetic_monitor.get_latest_results(probe["id"], limit=20)
                if hasattr(synthetic_monitor, "get_latest_results")
                else []
            )
            if not results:
                continue
            success_count = sum(1 for r in results if r.get("success"))
            success_pct = (success_count / len(results)) * 100 if results else 100
            if success_pct < slo:
                gap = slo - success_pct
                sev = Severity.CRITICAL if gap > 10 else Severity.HIGH if gap > 5 else Severity.MEDIUM
                signals.append(
                    _make_signal(
                        CorrelationSignalKind.SLO_BREACH,
                        EntityType.SERVICE,
                        probe.get("name", ""),
                        "",
                        sev,
                        f"SLO breach: {probe.get('name', '')} at {success_pct:.1f}% (target={slo}%, gap={gap:.1f}%)",
                        raw_data={"slo_target": slo, "actual": success_pct, "gap": gap, "samples": len(results)},
                    )
                )

            # Latency SLO
            slo_latency = probe.get("slo_latency_ms", 0)
            if slo_latency > 0:
                latencies = [r.get("latency_ms", 0) for r in results if r.get("latency_ms")]
                if latencies:
                    p95 = sorted(latencies)[int(len(latencies) * 0.95)] if len(latencies) >= 5 else max(latencies)
                    if p95 > slo_latency:
                        signals.append(
                            _make_signal(
                                CorrelationSignalKind.SLO_BREACH,
                                EntityType.SERVICE,
                                probe.get("name", ""),
                                "",
                                Severity.HIGH,
                                f"Latency SLO breach: {probe.get('name', '')} p95={p95:.0f}ms (target={slo_latency}ms)",
                                raw_data={"slo_latency_ms": slo_latency, "p95_ms": p95},
                            )
                        )
    except Exception as e:
        log.debug("correlation: SLO breach detection skipped: %s", e)
    return signals


# TimelineBuilder


def _build_timeline(signals: List[Dict]) -> List[Dict]:
    """Order signals by timestamp to build T0→T1→T2 timeline."""

    def _parse_ts(sig):
        ts = sig.get("timestamp", "")
        if not ts:
            return 0
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt.timestamp()
        except (ValueError, TypeError):
            return 0

    sorted_signals = sorted(signals, key=_parse_ts)
    timeline = []
    for i, sig in enumerate(sorted_signals):
        timeline.append(
            {
                "seq": i,
                "label": f"T{i}",
                "timestamp": sig.get("timestamp", ""),
                "signal_type": sig["signal_type"],
                "entity": f"{sig['entity_type']}:{sig.get('namespace', '')}/{sig['entity_name']}",
                "severity": sig["severity"],
                "description": sig["description"],
            }
        )
    return timeline


# Cross-SignalCorrelation


def _correlate_signals(signals: List[Dict], entity_graph: Dict) -> Dict:
    """Compute cross-signal correlations."""
    correlations = {
        "deployment_to_failure": [],
        "node_to_pod": [],
        "cascade_chains": [],
        "co_occurring": [],
        "summary": {},
    }

    # Group signals by entity
    by_entity: Dict[str, List[Dict]] = defaultdict(list)
    for sig in signals:
        ns = sig.get("namespace", "")
        key = f"{sig['entity_type']}:{ns}/{sig['entity_name']}"
        by_entity[key].append(sig)

    # Group by namespace
    by_namespace: Dict[str, List[Dict]] = defaultdict(list)
    for sig in signals:
        ns = sig.get("namespace", "")
        if ns:
            by_namespace[ns].append(sig)

    # 1. Deployment → Failure correlation
    dep_signals = [s for s in signals if s["signal_type"] == CorrelationSignalKind.DEPLOYMENT_CHANGE]
    failure_signals = [s for s in signals if s["severity"] in ("CRITICAL", "HIGH")]
    for dep in dep_signals:
        dep_name = dep["entity_name"]
        dep_ns = dep.get("namespace", "")
        related_failures = [
            f
            for f in failure_signals
            if f.get("namespace") == dep_ns
            and (dep_name in f.get("entity_name", "") or f.get("entity_name", "").startswith(dep_name))
        ]
        if related_failures:
            correlations["deployment_to_failure"].append(
                {
                    "deployment": f"{dep_ns}/{dep_name}",
                    "revision": dep.get("raw_data", {}).get("revision", ""),
                    "failures": [
                        {
                            "entity": f"{f['entity_type']}:{f.get('namespace', '')}/{f['entity_name']}",
                            "description": f["description"],
                            "severity": f["severity"],
                        }
                        for f in related_failures[:10]
                    ],
                    "confidence": 0.85,
                    "relation": "deployment_caused_failure",
                }
            )

    # 2. Node → Pod cascade
    node_issues = [s for s in signals if s["entity_type"] == EntityType.NODE and s["severity"] in ("CRITICAL", "HIGH")]
    for ni in node_issues:
        node_name = ni["entity_name"]
        affected_pods = [s for s in signals if s["entity_type"] == EntityType.POD and s.get("node") == node_name]
        if affected_pods:
            correlations["node_to_pod"].append(
                {
                    "node": node_name,
                    "node_issue": ni["description"],
                    "affected_pods": [
                        {"name": p["entity_name"], "ns": p.get("namespace", ""), "issue": p["description"]}
                        for p in affected_pods[:20]
                    ],
                    "confidence": 0.9,
                    "relation": "node_caused_pod_failure",
                }
            )

    # 3. Cascade chain detection
    # Find entities with multiple signal types → likely in a cascade
    for entity_key, entity_signals in by_entity.items():
        signal_types = set(s["signal_type"] for s in entity_signals)
        if len(signal_types) >= 2:
            correlations["cascade_chains"].append(
                {
                    "entity": entity_key,
                    "signal_types": sorted(signal_types),
                    "signals": [
                        {"type": s["signal_type"], "severity": s["severity"], "description": s["description"]}
                        for s in entity_signals
                    ],
                    "confidence": min(0.6 + 0.1 * len(signal_types), 0.95),
                }
            )

    # 4. Co-occurring failures in same namespace
    for ns, ns_signals in by_namespace.items():
        critical = [s for s in ns_signals if s["severity"] in ("CRITICAL", "HIGH")]
        if len(critical) >= 2:
            entities_affected = set(f"{s['entity_type']}:{s['entity_name']}" for s in critical)
            if len(entities_affected) >= 2:
                correlations["co_occurring"].append(
                    {
                        "namespace": ns,
                        "affected_entities": sorted(entities_affected),
                        "signal_count": len(critical),
                        "signals": [
                            {"entity": s["entity_name"], "description": s["description"]} for s in critical[:10]
                        ],
                    }
                )

    # Summary
    correlations["summary"] = {
        "total_signals": len(signals),
        "critical": sum(1 for s in signals if s["severity"] == "CRITICAL"),
        "high": sum(1 for s in signals if s["severity"] == "HIGH"),
        "medium": sum(1 for s in signals if s["severity"] == "MEDIUM"),
        "low": sum(1 for s in signals if s["severity"] == "LOW"),
        "deployment_correlations": len(correlations["deployment_to_failure"]),
        "node_cascades": len(correlations["node_to_pod"]),
        "cascade_chains": len(correlations["cascade_chains"]),
        "co_occurring_namespaces": len(correlations["co_occurring"]),
    }

    return correlations


# DeterministicRCA


def _compute_deterministic_rca(
    signals: List[Dict],
    entity_graph: Dict,
    correlations: Dict,
    timeline: List[Dict],
) -> Dict:
    """
    Deterministic root cause analysis.

    Algorithm:
    1. Identify ALL anomalies/events
    2. Align them in TIME ORDER
    3. Map them to ENTITIES
    4. Traverse DEPENDENCY GRAPH
    5. Eliminate downstream symptoms
    6. Identify FIRST CAUSAL BREAKPOINT
    7. Validate with MULTIPLE SIGNALS
    8. Assign ROOT CAUSE
    """
    if not signals:
        return {
            "status": "INSUFFICIENT_DATA",
            "root_cause": None,
            "causal_chain": [],
            "evidence": {},
            "impact": {},
            "fix_commands": [],
        }

    # Step 1: Sort by severity then time
    ranked = sorted(
        signals,
        key=lambda s: (
            -_SEVERITY_RANK.get(s["severity"], 0),
            s.get("timestamp", ""),
        ),
    )

    # Step 2: Check for infrastructure root cause (node issues)
    node_issues = [s for s in ranked if s["entity_type"] == EntityType.NODE and s["severity"] in ("CRITICAL", "HIGH")]
    deployment_changes = [s for s in ranked if s["signal_type"] == CorrelationSignalKind.DEPLOYMENT_CHANGE]
    dep_correlations = correlations.get("deployment_to_failure", [])
    node_cascades = correlations.get("node_to_pod", [])

    root_cause = None
    causal_chain = []
    evidence = {"metrics": [], "logs": [], "traces": [], "events": [], "deployments": []}
    fix_commands = []

    # Priority 1: Node infrastructure failure
    if node_issues and node_cascades:
        ni = node_issues[0]
        cascade = node_cascades[0]
        root_cause = {
            "component": f"node/{ni['entity_name']}",
            "reason": ni["description"],
            "type": "infrastructure",
            "severity": ni["severity"],
            "confidence": 0.95,
        }
        causal_chain.append(f"T0: Node {ni['entity_name']} → {ni['description']}")
        for i, pod in enumerate(cascade.get("affected_pods", [])[:5]):
            causal_chain.append(f"T{i + 1}: Pod {pod['ns']}/{pod['name']} → {pod['issue']}")
        evidence["events"].append(ni["description"])
        fix_commands.extend(
            [
                f"kubectl describe node {ni['entity_name']}",
                f"kubectl get pods -A --field-selector spec.nodeName={ni['entity_name']}",
                f"kubectl cordon {ni['entity_name']}",
                f"kubectl drain {ni['entity_name']} --ignore-daemonsets --delete-emptydir-data",
            ]
        )

    # Priority 2: Deployment change caused failures
    elif dep_correlations:
        dc = dep_correlations[0]
        dep_ns_name = dc["deployment"]
        ns, dep_name = dep_ns_name.split("/", 1) if "/" in dep_ns_name else ("", dep_ns_name)
        root_cause = {
            "component": f"deployment/{dep_ns_name}",
            "reason": f"Deployment rollout rev={dc.get('revision', '?')} triggered failures",
            "type": "deployment_change",
            "severity": "HIGH",
            "confidence": dc.get("confidence", 0.85),
        }
        causal_chain.append(f"T0: Deployment {dep_ns_name} rolled out (rev={dc.get('revision', '?')})")
        for i, f in enumerate(dc.get("failures", [])[:5]):
            causal_chain.append(f"T{i + 1}: {f['entity']} → {f['description']}")
        evidence["deployments"].append(f"Rollout: {dep_ns_name} rev={dc.get('revision', '?')}")
        fix_commands.extend(
            [
                f"kubectl -n {ns} rollout undo deployment/{dep_name}",
                f"kubectl -n {ns} rollout status deployment/{dep_name}",
                f"kubectl -n {ns} get pods -l app={dep_name}",
            ]
        )

    # Priority 2.5: GitOps / config change caused failures
    elif any(
        s["signal_type"] == CorrelationSignalKind.CONFIG_CHANGE and s["severity"] in ("CRITICAL", "HIGH")
        for s in ranked
    ):
        cfg_sig = next(
            s
            for s in ranked
            if s["signal_type"] == CorrelationSignalKind.CONFIG_CHANGE and s["severity"] in ("CRITICAL", "HIGH")
        )
        ns = cfg_sig.get("namespace", "")
        name = cfg_sig.get("entity_name", "")
        root_cause = {
            "component": f"config/{ns}/{name}" if ns else f"config/{name}",
            "reason": cfg_sig["description"],
            "type": "config_change",
            "severity": cfg_sig["severity"],
            "confidence": 0.80,
        }
        causal_chain.append(f"T0: Config change → {cfg_sig['description']}")
        for i, sig in enumerate(ranked[:5]):
            if sig is not cfg_sig:
                sig_ns = sig.get("namespace", "")
                sig_name = sig.get("entity_name", "")
                causal_chain.append(f"T{i + 1}: {sig['entity_type']}/{sig_ns}/{sig_name} → {sig['description']}")
        evidence["deployments"].append(cfg_sig["description"])
        fix_commands.extend(
            [
                f"kubectl -n {ns} get events --sort-by=.lastTimestamp | tail -20",
                f"kubectl -n {ns} describe deployment {name}",
                "kubectl diff -f <(git show HEAD~1:deploy.yaml)",
            ]
        )

    # Priority 2.7: PVC storage failure
    elif any(s["entity_type"] == EntityType.PVC and s["severity"] in ("CRITICAL", "HIGH") for s in ranked):
        pvc_sig = next(
            s for s in ranked if s["entity_type"] == EntityType.PVC and s["severity"] in ("CRITICAL", "HIGH")
        )
        ns = pvc_sig.get("namespace", "")
        name = pvc_sig.get("entity_name", "")
        root_cause = {
            "component": f"pvc/{ns}/{name}" if ns else f"pvc/{name}",
            "reason": pvc_sig["description"],
            "type": "storage_failure",
            "severity": pvc_sig["severity"],
            "confidence": 0.85,
        }
        causal_chain.append(f"T0: PVC {name} → {pvc_sig['description']}")
        for i, sig in enumerate(ranked[:5]):
            if sig is not pvc_sig and sig["entity_type"] == EntityType.POD and sig.get("namespace") == ns:
                causal_chain.append(f"T{i + 1}: Pod {sig['entity_name']} → {sig['description']}")
        evidence["events"].append(pvc_sig["description"])
        sc = pvc_sig.get("raw_data", {}).get("storage_class", "")
        fix_commands.extend(
            [
                f"kubectl -n {ns} describe pvc {name}",
                f"kubectl get storageclass {sc}" if sc else "kubectl get storageclass",
                f"kubectl -n {ns} get events --field-selector involvedObject.name={name}",
                f"kubectl get pv | grep {name}",
            ]
        )

    # Priority 2.8: Network failure (blackholed traffic, DNS, mesh)
    elif any(
        s["signal_type"] == CorrelationSignalKind.NETWORK_ERROR and s["severity"] in ("CRITICAL", "HIGH")
        for s in ranked
    ):
        net_sig = next(
            s
            for s in ranked
            if s["signal_type"] == CorrelationSignalKind.NETWORK_ERROR and s["severity"] in ("CRITICAL", "HIGH")
        )
        ns = net_sig.get("namespace", "")
        name = net_sig.get("entity_name", "")
        root_cause = {
            "component": f"network/{ns}/{name}" if ns else f"network/{name}",
            "reason": net_sig["description"],
            "type": "network_failure",
            "severity": net_sig["severity"],
            "confidence": 0.80,
        }
        causal_chain.append(f"T0: Network issue → {net_sig['description']}")
        downstream = [
            s for s in ranked if s is not net_sig and s.get("namespace") == ns and s["severity"] in ("CRITICAL", "HIGH")
        ]
        for i, sig in enumerate(downstream[:5]):
            causal_chain.append(f"T{i + 1}: {sig['entity_type']}/{sig['entity_name']} → {sig['description']}")
        evidence["events"].append(net_sig["description"])
        fix_commands.extend(
            [
                f"kubectl -n {ns} get endpoints {name}" if ns else "kubectl get endpoints -A",
                f"kubectl -n {ns} describe svc {name}" if ns else "kubectl get svc -A",
                f"kubectl -n {ns} get events --sort-by=.lastTimestamp | head -20",
                "kubectl get pods -n kube-system -l k8s-app=kube-dns",
            ]
        )

    # Priority 2.85: Resource quota exceeded (namespace starvation)
    elif any(
        s["signal_type"] == CorrelationSignalKind.RESOURCE_QUOTA and s["severity"] in ("CRITICAL", "HIGH")
        for s in ranked
    ):
        rq_sig = next(
            s
            for s in ranked
            if s["signal_type"] == CorrelationSignalKind.RESOURCE_QUOTA and s["severity"] in ("CRITICAL", "HIGH")
        )
        ns = rq_sig.get("namespace", "")
        root_cause = {
            "component": f"resourcequota/{ns}",
            "reason": rq_sig["description"],
            "type": "resource_quota_exceeded",
            "severity": rq_sig["severity"],
            "confidence": 0.85,
        }
        causal_chain.append(f"T0: ResourceQuota → {rq_sig['description']}")
        pending_pods = [
            s for s in ranked if s["entity_type"] == EntityType.POD and "Pending" in s.get("description", "")
        ]
        for i, sig in enumerate(pending_pods[:5]):
            causal_chain.append(f"T{i + 1}: Pod {sig['entity_name']} cannot schedule → {sig['description']}")
        evidence["events"].append(rq_sig["description"])
        fix_commands.extend(
            [
                f"kubectl -n {ns} get resourcequota",
                f"kubectl -n {ns} describe resourcequota",
                f"kubectl -n {ns} get pods --field-selector=status.phase=Pending",
                f"kubectl -n {ns} get limitrange",
            ]
        )

    # Priority 2.88: Node resource saturation (CPU/memory > 90%)
    elif any(s["signal_type"] == CorrelationSignalKind.NODE_RESOURCE and s["severity"] == "CRITICAL" for s in ranked):
        nr_sig = next(
            s for s in ranked if s["signal_type"] == CorrelationSignalKind.NODE_RESOURCE and s["severity"] == "CRITICAL"
        )
        name = nr_sig.get("entity_name", "")
        root_cause = {
            "component": f"node/{name}",
            "reason": nr_sig["description"],
            "type": "node_resource_saturation",
            "severity": nr_sig["severity"],
            "confidence": 0.90,
        }
        cpu_pct = nr_sig.get("raw_data", {}).get("cpu_pct", 0)
        mem_pct = nr_sig.get("raw_data", {}).get("mem_pct", 0)
        causal_chain.append(f"T0: Node {name} saturated → CPU={cpu_pct}%, MEM={mem_pct}%")
        evicted = [s for s in ranked if s.get("node") == name and s["entity_type"] == EntityType.POD]
        for i, sig in enumerate(evicted[:5]):
            causal_chain.append(f"T{i + 1}: Pod {sig.get('namespace', '')}/{sig['entity_name']} → {sig['description']}")
        evidence["metrics"].append(nr_sig["description"])
        fix_commands.extend(
            [
                f"kubectl top nodes {name}",
                "kubectl top pods -A --sort-by=cpu | head -20",
                f"kubectl get pods -A --field-selector spec.nodeName={name} -o wide",
                f"kubectl cordon {name}",
            ]
        )

    # Priority 2.9: Certificate expired/expiring
    elif any(
        s["signal_type"] == CorrelationSignalKind.CERT_EXPIRY and s["severity"] in ("CRITICAL", "HIGH") for s in ranked
    ):
        cert_sig = next(
            s
            for s in ranked
            if s["signal_type"] == CorrelationSignalKind.CERT_EXPIRY and s["severity"] in ("CRITICAL", "HIGH")
        )
        ns = cert_sig.get("namespace", "")
        name = cert_sig.get("entity_name", "")
        root_cause = {
            "component": f"certificate/{ns}/{name}" if ns else f"certificate/{name}",
            "reason": cert_sig["description"],
            "type": "certificate_failure",
            "severity": cert_sig["severity"],
            "confidence": 0.90,
        }
        days_left = cert_sig.get("raw_data", {}).get("days_left", "?")
        causal_chain.append(f"T0: Certificate {ns}/{name} → {cert_sig['description']}")
        causal_chain.append("T1: TLS termination failure → HTTPS traffic rejected")
        causal_chain.append("T2: Dependent services experience connection errors")
        evidence["events"].append(cert_sig["description"])
        fix_commands.extend(
            [
                f"kubectl -n {ns} describe certificate {name}",
                f"kubectl -n {ns} get secret | grep {name}",
                f"kubectl -n {ns} delete certificate {name}  # triggers cert-manager renewal",
                "kubectl get clusterissuer,issuer -A",
            ]
        )

    # Priority 3: Highest severity signal as root cause
    elif ranked:
        top = ranked[0]
        ns = top.get("namespace", "")
        name = top.get("entity_name", "")
        root_cause = {
            "component": f"{top['entity_type']}/{ns}/{name}" if ns else f"{top['entity_type']}/{name}",
            "reason": top["description"],
            "type": top["signal_type"],
            "severity": top["severity"],
            "confidence": 0.7,
        }
        causal_chain.append(f"T0: {root_cause['component']} → {top['description']}")
        # Add subsequent signals in timeline
        for i, sig in enumerate(ranked[1:5]):
            sig_ns = sig.get("namespace", "")
            sig_name = sig.get("entity_name", "")
            comp = f"{sig['entity_type']}/{sig_ns}/{sig_name}" if sig_ns else f"{sig['entity_type']}/{sig_name}"
            causal_chain.append(f"T{i + 1}: {comp} → {sig['description']}")

        # Generate fix commands based on signal type
        if "OOMKilled" in top["description"]:
            fix_commands.extend(
                [
                    f"kubectl -n {ns} describe pod {name}",
                    f"kubectl -n {ns} top pod {name}",
                    f"kubectl -n {ns} get pod {name} -o jsonpath='{{.spec.containers[*].resources}}'",
                    f'kubectl -n {ns} patch deployment {name.rsplit("-", 2)[0] if "-" in name else name} --type=json -p=\'[{{"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/memory","value":"512Mi"}}]\'',
                ]
            )
        elif "CrashLoopBackOff" in top["description"]:
            fix_commands.extend(
                [
                    f"kubectl -n {ns} logs {name} --previous --tail=50",
                    f"kubectl -n {ns} describe pod {name}",
                    f"kubectl -n {ns} get events --field-selector involvedObject.name={name}",
                ]
            )
        elif "ImagePull" in top["description"]:
            fix_commands.extend(
                [
                    f"kubectl -n {ns} describe pod {name}",
                    f"kubectl -n {ns} get pod {name} -o jsonpath='{{.spec.containers[*].image}}'",
                ]
            )
        elif "Pending" in top["description"]:
            fix_commands.extend(
                [
                    f"kubectl -n {ns} describe pod {name}",
                    "kubectl get nodes -o wide",
                    "kubectl describe nodes | grep -A5 Allocatable",
                ]
            )

    # Classify evidence across all signal types
    evidence["synthetic"] = []
    evidence["security"] = []
    evidence["network"] = []
    evidence["slo"] = []
    evidence["certificates"] = []
    evidence["jobs"] = []
    evidence["node_resources"] = []
    evidence["quotas"] = []
    for sig in signals[:40]:
        stype = sig["signal_type"]
        desc = sig["description"]
        if stype == CorrelationSignalKind.METRIC_ANOMALY:
            evidence["metrics"].append(desc)
        elif stype == CorrelationSignalKind.LOG_ERROR:
            evidence["logs"].append(desc)
        elif stype == CorrelationSignalKind.TRACE_FAILURE:
            evidence["traces"].append(desc)
        elif stype == CorrelationSignalKind.SYNTHETIC_FAILURE:
            evidence["synthetic"].append(desc)
        elif stype == CorrelationSignalKind.SECURITY_EVENT:
            evidence["security"].append(desc)
        elif stype == CorrelationSignalKind.K8S_EVENT:
            evidence["events"].append(desc)
        elif stype in (CorrelationSignalKind.DEPLOYMENT_CHANGE, CorrelationSignalKind.CONFIG_CHANGE):
            evidence["deployments"].append(desc)
        elif stype == CorrelationSignalKind.NETWORK_ERROR:
            evidence["network"].append(desc)
        elif stype == CorrelationSignalKind.RESOURCE_QUOTA:
            evidence["quotas"].append(desc)
        elif stype == CorrelationSignalKind.SLO_BREACH:
            evidence["slo"].append(desc)
        elif stype == CorrelationSignalKind.CERT_EXPIRY:
            evidence["certificates"].append(desc)
        elif stype == CorrelationSignalKind.JOB_FAILURE:
            evidence["jobs"].append(desc)
        elif stype == CorrelationSignalKind.NODE_RESOURCE:
            evidence["node_resources"].append(desc)

    # Compute impact
    affected_entities = set()
    affected_namespaces = set()
    for sig in signals:
        if sig["severity"] in ("CRITICAL", "HIGH"):
            ns = sig.get("namespace", "")
            if ns:
                affected_namespaces.add(ns)
            affected_entities.add(f"{sig['entity_type']}:{sig.get('namespace', '')}/{sig['entity_name']}")

    impact = {
        "affected_services": sorted(affected_entities),
        "blast_radius": len(affected_entities),
        "affected_namespaces": sorted(affected_namespaces),
        "user_impact": "Service degradation"
        if len(affected_entities) < 5
        else "Widespread service disruption"
        if len(affected_entities) < 20
        else "Critical infrastructure failure",
    }

    return {
        "status": "RCA_COMPLETE",
        "root_cause": root_cause,
        "causal_chain": causal_chain,
        "evidence": evidence,
        "impact": impact,
        "fix_commands": fix_commands,
    }


# BuildLLM-Ready Correlation Summary


def _build_rca_prompt_data(
    signals: List[Dict],
    entity_graph: Dict,
    correlations: Dict,
    timeline: List[Dict],
    rca: Dict,
) -> str:
    """Build structured data for the deterministic RCA system prompt."""
    lines = []

    lines.append("### ENTITY GRAPH")
    entities = entity_graph.get("entities", {})
    edges = entity_graph.get("edges", [])
    for ek, ev in sorted(entities.items()):
        sigs_count = len(ev.get("signals", []))
        sev = ev.get("severity", "INFO")
        meta_str = ""
        if ev.get("node"):
            meta_str = f" node={ev['node']}"
        if sigs_count > 0:
            lines.append(f"  {ek} [severity={sev}, signals={sigs_count}{meta_str}]")
    if edges:
        lines.append("  Dependencies:")
        for e in edges[:30]:
            lines.append(f"    {e['source']} --{e['relation']}--> {e['target']}")

    lines.append("\n### SIGNALS")
    by_type: Dict[str, List] = defaultdict(list)
    for sig in signals:
        by_type[sig["signal_type"]].append(sig)
    for stype, sigs in sorted(by_type.items()):
        lines.append(f"  [{stype}] ({len(sigs)} signals)")
        for s in sigs[:10]:
            ns = s.get("namespace", "")
            lines.append(f"    - [{s['severity']}] {s['entity_type']}:{ns}/{s['entity_name']} → {s['description']}")

    lines.append("\n### TIMELINE")
    for t in timeline[:30]:
        lines.append(
            f"  {t['label']} ({t.get('timestamp', 'N/A')[:19]}): [{t['severity']}] {t['entity']} → {t['description']}"
        )

    lines.append("\n### CORRELATION OUTPUT")
    corr_summary = correlations.get("summary", {})
    lines.append(f"  Total signals: {corr_summary.get('total_signals', 0)}")
    lines.append(f"  Critical: {corr_summary.get('critical', 0)} | High: {corr_summary.get('high', 0)}")
    lines.append(f"  Deployment→Failure correlations: {corr_summary.get('deployment_correlations', 0)}")
    lines.append(f"  Node→Pod cascades: {corr_summary.get('node_cascades', 0)}")

    for dc in correlations.get("deployment_to_failure", [])[:5]:
        lines.append(
            f"  DEPLOY-CORR: {dc['deployment']} rev={dc.get('revision', '?')} → "
            f"{len(dc.get('failures', []))} failures (confidence={dc.get('confidence', 0):.0%})"
        )
    for nc in correlations.get("node_to_pod", [])[:5]:
        lines.append(f"  NODE-CASCADE: {nc['node']} → {len(nc.get('affected_pods', []))} pods affected")
    for cc in correlations.get("cascade_chains", [])[:5]:
        lines.append(
            f"  CASCADE: {cc['entity']} → {len(cc.get('signals', []))} signals, types={cc.get('signal_types', [])}"
        )

    lines.append("\n### DETERMINISTIC RCA RESULT")
    if rca.get("root_cause"):
        rc = rca["root_cause"]
        lines.append(f"  Root Cause: {rc['component']} — {rc['reason']}")
        lines.append(f"  Type: {rc['type']} | Severity: {rc['severity']} | Confidence: {rc.get('confidence', 0):.0%}")
    else:
        lines.append("  Root Cause: INSUFFICIENT DATA")
    if rca.get("causal_chain"):
        lines.append("  Causal Chain:")
        for step in rca["causal_chain"]:
            lines.append(f"    {step}")

    return "\n".join(lines)


# PublicAPI


def run_correlation(context: str = "", tenant: str = "") -> Dict:
    """
    Run full signal correlation for a cluster.

    Returns:
        Full correlation result with entity_graph, signals, timeline,
        correlations, rca, and rca_prompt_data.
    """
    global _last_correlation
    now = datetime.now(timezone.utc).isoformat()

    log.info("correlation: starting signal collection (context=%s, tenant=%s)", context, tenant)
    t0 = _time.time()

    # Collect all signals IN PARALLEL — context passed per-call (thread-safe, no global)
    from concurrent.futures import ThreadPoolExecutor, as_completed

    # (collector_fn, kwargs) pairs
    collector_jobs = [
        # K8s resource collectors (need kubectl context)
        (_collect_k8s_events, {"context": context}),
        (_collect_pod_anomalies, {"context": context}),
        (_collect_node_conditions, {"context": context}),
        (_collect_deployment_changes, {"context": context}),
        (_collect_hpa_events, {"context": context}),
        (_collect_pvc_issues, {"context": context}),
        (_collect_node_resource_pressure, {"context": context}),
        (_collect_network_errors, {"context": context}),
        (_collect_ingress_errors, {"context": context}),
        (_collect_job_failures, {"context": context}),
        (_collect_resource_quota_violations, {"context": context}),
        (_collect_certificate_expiry, {"context": context}),
        (_collect_pod_resource_anomalies, {"context": context}),
        # Module-based collectors (no kubectl context needed)
        (_collect_metric_anomalies, {}),
        (_collect_synthetic_failures, {}),
        (_collect_gitops_changes, {}),
        (_collect_log_errors, {}),
        (_collect_trace_failures, {}),
        (_collect_security_events, {}),
        (_collect_slo_breaches, {}),
    ]
    signals: List[Dict] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fn, **kw): fn.__name__ for fn, kw in collector_jobs}
        for future in as_completed(futures):
            try:
                result_sigs = future.result(timeout=20)
                signals.extend(result_sigs)
            except Exception as e:
                log.warning("correlation: collector %s failed: %s", futures[future], e)

    # Ingest signals from remote agents (push-based client-server architecture)
    try:
        import multi_cluster as _mc

        remote_sigs = _mc.get_all_remote_signals()
        if remote_sigs:
            signals.extend(remote_sigs)
            log.info(
                "correlation: ingested %d signals from %d remote agents",
                len(remote_sigs),
                len(set(s.get("source_agent", "") for s in remote_sigs)),
            )
    except Exception as e:
        log.debug("correlation: remote agent signal ingestion skipped: %s", e)

    # Deduplicate signals (same entity + same description from multiple collectors)
    signals = _deduplicate_signals(signals)

    # Collect raw K8s data for entity graph (also parallelized internally)
    k8s_data = _collect_k8s_raw(context)

    # Build entity graph
    entity_graph = _build_entity_graph(signals, k8s_data)

    # Build timeline
    timeline = _build_timeline(signals)

    # Cross-signal correlation
    correlations = _correlate_signals(signals, entity_graph)

    # Dynatrace Davis AI-style problem grouping
    problems = _group_problems(signals, entity_graph)

    # Deterministic RCA
    rca = _compute_deterministic_rca(signals, entity_graph, correlations, timeline)

    # Build affected entity tree from root cause
    affected_tree = []
    if rca.get("root_cause"):
        rc_component = rca["root_cause"]["component"]
        # Try to find the entity key in the graph
        for ek in entity_graph.get("entities", {}):
            if rc_component.replace("/", ":", 1) in ek or rc_component.split("/")[-1] in ek:
                affected_tree = _build_affected_entity_tree(ek, entity_graph)
                break
    rca["affected_entity_tree"] = affected_tree

    # Build LLM prompt data
    rca_prompt = _build_rca_prompt_data(signals, entity_graph, correlations, timeline, rca)

    elapsed = round(_time.time() - t0, 2)
    log.info(
        "correlation: completed in %.2fs — %d signals, %d entities",
        elapsed,
        len(signals),
        len(entity_graph.get("entities", {})),
    )

    result = {
        "ts": now,
        "context": context,
        "tenant": tenant,
        "elapsed_sec": elapsed,
        "signals": signals,
        "signal_count": len(signals),
        "entity_graph": entity_graph,
        "timeline": timeline,
        "correlations": correlations,
        "problems": problems,
        "problem_count": len(problems),
        "rca": rca,
        "rca_prompt_data": rca_prompt,
    }

    with _lock:
        _last_correlation = result
        _correlation_history.append(
            {
                "ts": now,
                "context": context,
                "tenant": tenant,
                "signal_count": len(signals),
                "rca_status": rca.get("status", ""),
                "root_cause": rca.get("root_cause", {}).get("component", "") if rca.get("root_cause") else "",
            }
        )
        if len(_correlation_history) > _MAX_HISTORY:
            _correlation_history[:] = _correlation_history[-_MAX_HISTORY:]

    return result


def _collect_k8s_raw(context: str = "") -> Dict:
    """Collect raw K8s data for entity graph building (parallelized)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    extra = ["--context", context] if context else []
    cmds = {
        "nodes": ["kubectl", "get", "nodes", "--no-headers"] + extra,
        "pods_by_node": [
            "kubectl",
            "get",
            "pods",
            "-A",
            "-o",
            "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName",
            "--no-headers",
        ]
        + extra,
        "services": [
            "kubectl",
            "get",
            "services",
            "-A",
            "--no-headers",
            "-o",
            "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,TYPE:.spec.type",
        ]
        + extra,
        "pvcs": [
            "kubectl",
            "get",
            "pvc",
            "-A",
            "--no-headers",
            "-o",
            "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,STATUS:.status.phase",
        ]
        + extra,
        "hpas": [
            "kubectl",
            "get",
            "hpa",
            "-A",
            "--no-headers",
            "-o",
            "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,TARGET:.spec.scaleTargetRef.name",
        ]
        + extra,
        "ingresses": [
            "kubectl",
            "get",
            "ingress",
            "-A",
            "--no-headers",
            "-o",
            "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,CLASS:.spec.ingressClassName",
        ]
        + extra,
        "jobs": [
            "kubectl",
            "get",
            "jobs",
            "-A",
            "--no-headers",
            "-o",
            "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,STATUS:.status.conditions[0].type",
        ]
        + extra,
    }

    def _run_cmd(key_cmd):
        key, cmd = key_cmd
        try:
            # cmd is a full ["kubectl", ...] list — strip "kubectl" prefix for run_text
            args = cmd[1:] if cmd and cmd[0] == "kubectl" else cmd
            return key, _kubectl_tool.run_text(args, timeout=10)
        except Exception:
            return key, ""

    data = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for key, stdout in pool.map(_run_cmd, cmds.items()):
            data[key] = stdout
    return data


def get_last_correlation() -> Optional[Dict]:
    """Return the last correlation result."""
    return _last_correlation


def get_correlation_history() -> List[Dict]:
    """Return correlation run history."""
    return list(_correlation_history)


def get_summary() -> Dict:
    """Return summary of last correlation for LLM/dashboard."""
    if not _last_correlation:
        return {"scanned": False}
    c = _last_correlation
    rca = c.get("rca", {})
    corr = c.get("correlations", {}).get("summary", {})
    problems = c.get("problems", [])
    top_problem = problems[0] if problems else {}
    return {
        "scanned": True,
        "ts": c["ts"],
        "signal_count": c["signal_count"],
        "critical": corr.get("critical", 0),
        "high": corr.get("high", 0),
        "problem_count": c.get("problem_count", 0),
        "confirmed_problems": sum(1 for p in problems if p.get("status") == ProblemStatus.CONFIRMED),
        "top_problem_title": top_problem.get("title", ""),
        "top_problem_category": top_problem.get("category", ""),
        "rca_status": rca.get("status", ""),
        "root_cause": rca.get("root_cause", {}).get("component", "") if rca.get("root_cause") else "",
        "root_reason": rca.get("root_cause", {}).get("reason", "") if rca.get("root_cause") else "",
        "causal_chain": rca.get("causal_chain", []),
        "fix_commands": rca.get("fix_commands", []),
        "impact": rca.get("impact", {}),
    }


def build_llm_summary() -> str:
    """Build comprehensive LLM summary from last correlation."""
    if not _last_correlation:
        return "No correlation data available. Run correlation first."
    return _last_correlation.get("rca_prompt_data", "No RCA prompt data generated.")
