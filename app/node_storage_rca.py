"""
node_storage_rca.py — Deterministic 6-step node/storage correlation pipeline.

Implements the operator-requested diagnostic flow:

    STEP 1  Detect Symptoms          — failing pods (CrashLoopBackOff,
                                       Pending, OOMKilled, Evicted, etc.)
    STEP 2  Map to Node              — which node is each failing pod on?
    STEP 3  Node-Level Correlation   — DiskPressure / MemoryPressure /
                                       PIDPressure / CPU+memory saturation
    STEP 4  Storage Correlation      — PVC Pending/Lost, FailedMount,
                                       volume-binding & affinity conflicts
    STEP 5  Event Correlation        — FailedScheduling / Evicted /
                                       ImagePullBackOff / FailedMount events
    STEP 6  Pattern Detection        — multi-pod-same-node clusters,
                                       shared storage-class failures,
                                       post-deployment regression windows

Design:
    * Purely additive.  Does NOT modify rca_engine.py, correlation_v2.py,
      or any existing RCA surface.
    * All cluster data comes from `cluster_state` (uses its cache +
      stale-serve-on-fail behaviour — zero new kubectl calls).
    * Each step is a small pure function so it can be unit-tested in
      isolation.  `run_scan()` is the orchestrator that produces
      `Incident` records with all six evidence sections populated.
    * Deterministic output: stable incident ids, sorted lists, no clocks
      leak into the hash — re-running the scan on unchanged state
      yields byte-identical output (modulo `generated_at`).

Public API:
    run_scan(max_age_s=60) -> List[Incident]
    detect_symptoms(pods=None) -> List[FailingPod]
    map_to_nodes(failing) -> Dict[str, List[FailingPod]]
    node_conditions(nodes=None, only=None) -> List[NodeCondition]
    storage_issues(failing, pvcs=None, events=None) -> List[StorageIssue]
    correlate_events(failing, events=None) -> List[CorrelatedEvent]
    detect_patterns(failing, node_conds, storage, events, replicasets=None) -> List[Pattern]
    to_dict(incidents) -> List[Dict]      # JSON-safe
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Iterable

import cluster_state
import k8s_resources as _k8s_res

log = logging.getLogger("node_storage_rca")


# Constants

# Pod-level reasons we treat as "failing". Matches vocabulary already used
# across rca_core.py / correlation_engine.py so downstream classifiers agree.
_FAILING_WAITING_REASONS: Set[str] = {
    "CrashLoopBackOff",
    "ImagePullBackOff",
    "ErrImagePull",
    "ErrImageNeverPull",
    "InvalidImageName",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
    "ContainerCreating",  # ContainerCreating only failing if stuck
}
_FAILING_TERMINATED_REASONS: Set[str] = {
    "OOMKilled",
    "Error",
    "ContainerCannotRun",
    "DeadlineExceeded",
}
_FAILING_POD_PHASES: Set[str] = {"Failed", "Unknown"}
# Pods stuck in Pending longer than this are flagged.
_PENDING_STUCK_SECONDS: int = int(os.getenv("NS_RCA_PENDING_STUCK_S", "90"))
# ContainerCreating longer than this is treated as failing (usually a mount issue)
_CC_STUCK_SECONDS: int = int(os.getenv("NS_RCA_CC_STUCK_S", "120"))

_STORAGE_EVENT_REASONS: Set[str] = {
    "FailedMount",
    "FailedAttachVolume",
    "FailedUnmount",
    "FailedMapVolume",
    "VolumeBindingTimeout",
    "VolumeFailedDelete",
    "ProvisioningFailed",
    "FailedBinding",
}
_SCHEDULE_EVENT_REASONS: Set[str] = {
    "FailedScheduling",
    "Preempting",
    "NodeNotReady",
}
_EVICT_EVENT_REASONS: Set[str] = {
    "Evicted",
    "EvictionThresholdMet",
    "PreemptScheduled",
}
_IMAGE_EVENT_REASONS: Set[str] = {
    "Failed",
    "BackOff",
    "ErrImagePull",
    "InspectFailed",
    # note: "Failed" is ambiguous; we filter by message heuristics below
}

# Node conditions we correlate with (status "True" means pressure is active).
_PRESSURE_CONDITIONS: Set[str] = {"DiskPressure", "MemoryPressure", "PIDPressure"}

# How recent is "recent" for post-deploy regression detection.
_POST_DEPLOY_WINDOW_S: int = int(os.getenv("NS_RCA_POST_DEPLOY_WINDOW_S", "900"))  # 15 min

# Saturation thresholds — sum(requests) / allocatable
_CPU_SATURATION_WARN: float = float(os.getenv("NS_RCA_CPU_WARN", "0.90"))
_MEM_SATURATION_WARN: float = float(os.getenv("NS_RCA_MEM_WARN", "0.90"))


# Dataclasses


@dataclass(frozen=True)
class FailingPod:
    """One failing pod with the fields the downstream steps need."""

    namespace: str
    name: str
    phase: str
    reason: str  # normalised primary reason
    node: Optional[str]  # None if not yet scheduled
    restart_count: int
    container_reasons: Tuple[str, ...]  # per-container waiting/terminated reasons
    message: str
    age_s: int  # seconds since creation
    pvc_refs: Tuple[str, ...]  # "<ns>/<pvc-name>" that this pod references

    @property
    def entity(self) -> str:
        return f"{self.namespace}/Pod/{self.name}"


@dataclass(frozen=True)
class NodeCondition:
    """One node-level finding — pressure OR resource-saturation."""

    node: str
    type: str  # DiskPressure | MemoryPressure | PIDPressure | NotReady | CpuSaturation | MemSaturation
    status: str  # "True" / "False"  (for pressures) ; "Saturated" for the synthetic ones
    severity: str  # low | medium | high | critical
    message: str


@dataclass(frozen=True)
class StorageIssue:
    """One storage-layer finding tied (where possible) to a pod + node."""

    pvc_namespace: str
    pvc_name: str
    phase: str  # Pending | Lost | Bound | <Unknown>
    storage_class: Optional[str]
    node: Optional[str]  # node where the pod that uses it runs
    reason: str  # FailedMount | FailedAttachVolume | Pending | Lost | NodeAffinityConflict
    message: str
    pod_entity: Optional[str]  # ns/Pod/name if linked


@dataclass(frozen=True)
class CorrelatedEvent:
    """A cluster event correlated to one of our failing pods."""

    reason: str
    involved_kind: str
    involved_namespace: str
    involved_name: str
    message: str
    count: int
    first_ts: str
    last_ts: str
    source_component: str
    category: str  # scheduling | eviction | image | storage | other


@dataclass(frozen=True)
class Pattern:
    """One detected multi-signal pattern across the incident."""

    kind: str  # multi_pod_same_node | shared_storage_class | post_deploy_regression
    summary: str
    evidence: Dict[str, Any]


@dataclass
class Incident:
    """End-to-end incident bundling all 6 steps of evidence."""

    id: str
    title: str
    severity: str  # low | medium | high | critical
    summary: str
    # STEP 1 + 2
    failing_pods: List[FailingPod] = field(default_factory=list)
    pods_by_node: Dict[str, List[str]] = field(default_factory=dict)  # node -> [entity,...]
    # STEP 3
    node_conditions: List[NodeCondition] = field(default_factory=list)
    # STEP 4
    storage_issues: List[StorageIssue] = field(default_factory=list)
    # STEP 5
    events: List[CorrelatedEvent] = field(default_factory=list)
    # STEP 6
    patterns: List[Pattern] = field(default_factory=list)
    # Verdict
    root_cause: str = "IsolatedFailure"
    confidence: float = 0.0
    recommended_actions: List[str] = field(default_factory=list)
    generated_at: str = ""


# Helpers


def _iso_to_epoch(ts: str) -> float:
    """Parse a K8s ISO-8601 timestamp → epoch seconds."""
    return _k8s_res.iso_to_epoch(ts)


def _age_seconds(creation_ts: str) -> int:
    e = _iso_to_epoch(creation_ts)
    return int(max(0, time.time() - e)) if e else 0


def _parse_cpu(val: Any) -> float:
    """Parse a K8s CPU quantity → cores (float)."""
    return _k8s_res.parse_cpu_cores(val)


def _parse_memory(val: Any) -> float:
    """Parse a K8s memory quantity → bytes."""
    return _k8s_res.parse_mem_bytes(val)


def _stable_id(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update((p or "").encode("utf-8"))
        h.update(b"|")
    return "nsrca_" + h.hexdigest()[:16]


# STEP1 — detect symptoms


def _extract_pod_reason(pod: Dict[str, Any]) -> Tuple[str, Tuple[str, ...], str]:
    """Return (primary_reason, per_container_reasons, message) for a pod.

    Looks at pod.status.reason first, then falls back to containerStatuses
    waiting/terminated reasons.  Tracks init containers too since mount
    failures often surface on the init path.
    """
    status = pod.get("status") or {}
    phase = status.get("phase", "")
    reasons: List[str] = []
    message_parts: List[str] = []

    # Pod-level reason (Evicted, NodeLost, DeadlineExceeded, etc.)
    pod_reason = status.get("reason", "")
    if pod_reason:
        reasons.append(pod_reason)
    pod_msg = status.get("message", "")
    if pod_msg:
        message_parts.append(pod_msg)

    # Per-container reasons — both regular and init containers
    for cs in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
        waiting = ((cs.get("state") or {}).get("waiting") or {}).get("reason", "")
        terminated = ((cs.get("state") or {}).get("terminated") or {}).get("reason", "")
        last_terminated = ((cs.get("lastState") or {}).get("terminated") or {}).get("reason", "")
        for r in (waiting, terminated, last_terminated):
            if r:
                reasons.append(r)
        w_msg = ((cs.get("state") or {}).get("waiting") or {}).get("message", "")
        t_msg = ((cs.get("state") or {}).get("terminated") or {}).get("message", "")
        for m in (w_msg, t_msg):
            if m and m not in message_parts:
                message_parts.append(m)

    # Pick the most specific failing reason as the primary.
    priority = (
        "OOMKilled",
        "CrashLoopBackOff",
        "Evicted",
        "ImagePullBackOff",
        "ErrImagePull",
        "ErrImageNeverPull",
        "InvalidImageName",
        "CreateContainerConfigError",
        "CreateContainerError",
        "RunContainerError",
        "ContainerCannotRun",
        "DeadlineExceeded",
        "Error",
        "ContainerCreating",
    )
    primary = ""
    for p in priority:
        if p in reasons:
            primary = p
            break
    if not primary and reasons:
        primary = reasons[0]
    if not primary:
        # Fall back to phase for Pending/Failed/Unknown
        primary = phase or "Unknown"

    # De-duplicate container reasons while preserving order.
    uniq_reasons: List[str] = []
    for r in reasons:
        if r and r not in uniq_reasons:
            uniq_reasons.append(r)

    return primary, tuple(uniq_reasons), " | ".join(message_parts)[:400]


def _pod_is_failing(pod: Dict[str, Any]) -> bool:
    """Predicate — is this pod worth surfacing as a symptom?"""
    status = pod.get("status") or {}
    phase = status.get("phase", "")
    if phase in _FAILING_POD_PHASES:
        return True

    pod_reason = status.get("reason", "")
    if pod_reason in {"Evicted", "NodeLost", "DeadlineExceeded"}:
        return True

    # Check waiting / terminated reasons.
    for cs in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
        waiting_reason = ((cs.get("state") or {}).get("waiting") or {}).get("reason", "")
        terminated_reason = ((cs.get("state") or {}).get("terminated") or {}).get("reason", "")
        last_terminated_reason = ((cs.get("lastState") or {}).get("terminated") or {}).get("reason", "")

        if terminated_reason in _FAILING_TERMINATED_REASONS:
            return True
        if last_terminated_reason in _FAILING_TERMINATED_REASONS:
            return True
        if waiting_reason and waiting_reason != "ContainerCreating" and waiting_reason in _FAILING_WAITING_REASONS:
            return True

    # Stuck Pending / ContainerCreating — treat as symptom once past threshold.
    if phase == "Pending":
        age = _age_seconds((pod.get("metadata") or {}).get("creationTimestamp", ""))
        if age >= _PENDING_STUCK_SECONDS:
            return True
        # Even for fresh pods, flag if there's already a FailedScheduling condition.
        for cond in status.get("conditions") or []:
            if cond.get("type") == "PodScheduled" and cond.get("status") == "False":
                if cond.get("reason") in ("Unschedulable", "SchedulingDisabled"):
                    return True
        # Stuck ContainerCreating → usually a mount failure.
        for cs in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
            w = (cs.get("state") or {}).get("waiting") or {}
            if w.get("reason") == "ContainerCreating":
                if age >= _CC_STUCK_SECONDS:
                    return True

    return False


def _pod_pvc_refs(pod: Dict[str, Any]) -> Tuple[str, ...]:
    """Return ns/pvc-name strings for every persistentVolumeClaim volume on the pod."""
    refs: List[str] = []
    ns = (pod.get("metadata") or {}).get("namespace", "")
    for vol in (pod.get("spec") or {}).get("volumes", []) or []:
        pvc = (vol.get("persistentVolumeClaim") or {}).get("claimName")
        if pvc:
            refs.append(f"{ns}/{pvc}")
    return tuple(refs)


def detect_symptoms(pods: Optional[List[Dict[str, Any]]] = None) -> List[FailingPod]:
    """STEP 1 — enumerate failing pods from cluster_state.

    Accepts an explicit `pods` list for testability; when None we fetch via
    cluster_state (which uses its cache + stale-serve).
    """
    if pods is None:
        pods = cluster_state.get_pods()
    out: List[FailingPod] = []
    for p in pods or []:
        if not _pod_is_failing(p):
            continue
        meta = p.get("metadata") or {}
        status = p.get("status") or {}
        spec = p.get("spec") or {}
        primary, container_reasons, msg = _extract_pod_reason(p)
        restarts = sum(int(cs.get("restartCount", 0) or 0) for cs in (status.get("containerStatuses") or []))
        out.append(
            FailingPod(
                namespace=meta.get("namespace", ""),
                name=meta.get("name", ""),
                phase=status.get("phase", ""),
                reason=primary,
                node=spec.get("nodeName") or None,
                restart_count=restarts,
                container_reasons=container_reasons,
                message=msg,
                age_s=_age_seconds(meta.get("creationTimestamp", "")),
                pvc_refs=_pod_pvc_refs(p),
            )
        )
    # Deterministic output order: namespace, name.
    out.sort(key=lambda fp: (fp.namespace, fp.name))
    return out


# STEP2 — map to node


def map_to_nodes(failing: List[FailingPod]) -> Dict[str, List[FailingPod]]:
    """STEP 2 — group failing pods by the node they're running on.

    Unscheduled pods (node=None) are placed under the key "<unscheduled>".
    """
    groups: Dict[str, List[FailingPod]] = {}
    for fp in failing:
        key = fp.node or "<unscheduled>"
        groups.setdefault(key, []).append(fp)
    # Deterministic inner order.
    for k in groups:
        groups[k].sort(key=lambda fp: (fp.namespace, fp.name))
    return groups


# STEP3 — node-level correlation


def _node_pressure_severity(cond_type: str) -> str:
    # Ops-grade severity map, matches what the UI already renders.
    return {
        "DiskPressure": "high",
        "MemoryPressure": "high",
        "PIDPressure": "medium",
    }.get(cond_type, "medium")


def _node_allocatable_vs_requests(
    nodes: List[Dict[str, Any]], pods: List[Dict[str, Any]]
) -> Dict[str, Dict[str, float]]:
    """For each node, sum CPU/mem requests of scheduled pods and compute
    saturation = requests / allocatable.  Returns {node: {cpu, mem}}.

    We intentionally use REQUESTS (not limits) because the scheduler uses
    requests to pack pods — this is the saturation metric that actually
    predicts FailedScheduling.
    """
    # Build per-node allocatable.
    allocatable: Dict[str, Dict[str, float]] = {}
    for n in nodes:
        name = (n.get("metadata") or {}).get("name", "")
        if not name:
            continue
        alloc = (n.get("status") or {}).get("allocatable") or {}
        allocatable[name] = {
            "cpu_cores": _parse_cpu(alloc.get("cpu")),
            "mem_bytes": _parse_memory(alloc.get("memory")),
        }
    # Sum requests per node across running pods.
    requests: Dict[str, Dict[str, float]] = {}
    for p in pods or []:
        node = (p.get("spec") or {}).get("nodeName")
        if not node:
            continue
        phase = (p.get("status") or {}).get("phase", "")
        # Only count pods that are actually consuming the node's budget.
        if phase not in ("Running", "Pending", "ContainerCreating"):
            continue
        bucket = requests.setdefault(node, {"cpu_cores": 0.0, "mem_bytes": 0.0})
        for c in (p.get("spec") or {}).get("containers", []) or []:
            r = (c.get("resources") or {}).get("requests") or {}
            bucket["cpu_cores"] += _parse_cpu(r.get("cpu"))
            bucket["mem_bytes"] += _parse_memory(r.get("memory"))
    # Compute saturation per node (where we know allocatable).
    sat: Dict[str, Dict[str, float]] = {}
    for node, alloc in allocatable.items():
        req = requests.get(node, {"cpu_cores": 0.0, "mem_bytes": 0.0})
        sat[node] = {
            "cpu_sat": (req["cpu_cores"] / alloc["cpu_cores"]) if alloc["cpu_cores"] > 0 else 0.0,
            "mem_sat": (req["mem_bytes"] / alloc["mem_bytes"]) if alloc["mem_bytes"] > 0 else 0.0,
        }
    return sat


def node_conditions(
    nodes: Optional[List[Dict[str, Any]]] = None,
    only: Optional[Set[str]] = None,
    all_pods: Optional[List[Dict[str, Any]]] = None,
) -> List[NodeCondition]:
    """STEP 3 — node pressure + saturation findings.

    Returns one NodeCondition per pressure/saturation finding.  If `only`
    is given, only emit findings for nodes whose name is in that set.
    `all_pods` is used for CPU/memory saturation; if None we fetch.
    """
    if nodes is None:
        nodes = cluster_state.get_nodes()
    out: List[NodeCondition] = []

    # Pressures + Ready=False.
    for n in nodes or []:
        name = (n.get("metadata") or {}).get("name", "")
        if not name:
            continue
        if only and name not in only:
            continue
        for cond in (n.get("status") or {}).get("conditions") or []:
            ctype = cond.get("type", "")
            cstatus = cond.get("status", "")
            if ctype in _PRESSURE_CONDITIONS and cstatus == "True":
                out.append(
                    NodeCondition(
                        node=name,
                        type=ctype,
                        status="True",
                        severity=_node_pressure_severity(ctype),
                        message=(cond.get("message") or "")[:280],
                    )
                )
            elif ctype == "Ready" and cstatus != "True":
                out.append(
                    NodeCondition(
                        node=name,
                        type="NotReady",
                        status=cstatus,
                        severity="critical",
                        message=(cond.get("message") or "")[:280],
                    )
                )

    # CPU / memory saturation (synthetic findings from request/allocatable ratio).
    if all_pods is None:
        try:
            all_pods = cluster_state.get_pods()
        except Exception:
            all_pods = []
    sat = _node_allocatable_vs_requests(nodes or [], all_pods or [])
    for node_name, s in sat.items():
        if only and node_name not in only:
            continue
        if s["cpu_sat"] >= _CPU_SATURATION_WARN:
            sev = "critical" if s["cpu_sat"] >= 1.0 else "high"
            out.append(
                NodeCondition(
                    node=node_name,
                    type="CpuSaturation",
                    status="Saturated",
                    severity=sev,
                    message=f"CPU requests {s['cpu_sat'] * 100:.0f}% of allocatable — scheduler under pressure",
                )
            )
        if s["mem_sat"] >= _MEM_SATURATION_WARN:
            sev = "critical" if s["mem_sat"] >= 1.0 else "high"
            out.append(
                NodeCondition(
                    node=node_name,
                    type="MemSaturation",
                    status="Saturated",
                    severity=sev,
                    message=f"Memory requests {s['mem_sat'] * 100:.0f}% of allocatable — risk of OOM & scheduling failure",
                )
            )

    # Deterministic output.
    out.sort(key=lambda c: (c.node, c.type))
    return out


# STEP4 — storage correlation


def _classify_storage_event_reason(reason: str) -> str:
    if reason in {"FailedMount", "FailedMapVolume", "FailedUnmount"}:
        return "FailedMount"
    if reason in {"FailedAttachVolume"}:
        return "FailedAttachVolume"
    if reason in {"VolumeBindingTimeout", "FailedBinding"}:
        return "VolumeBindingTimeout"
    if reason in {"ProvisioningFailed", "VolumeFailedDelete"}:
        return "ProvisioningFailed"
    return reason


def storage_issues(
    failing: List[FailingPod],
    pvcs: Optional[List[Dict[str, Any]]] = None,
    events: Optional[List[Dict[str, Any]]] = None,
    pvs: Optional[List[Dict[str, Any]]] = None,
) -> List[StorageIssue]:
    """STEP 4 — storage findings correlated to failing pods.

    Combines three signals:
      1. PVC phase == Pending or Lost for any PVC referenced by a failing pod.
      2. Events with storage reasons (FailedMount / FailedAttach / ...) whose
         involvedObject is a failing pod OR a PVC owned by a failing pod.
      3. PV nodeAffinity that excludes the pod's scheduled node (rare, but
         causes a permanent FailedAttachVolume loop).
    """
    if pvcs is None:
        try:
            pvcs = cluster_state.get_pvcs()
        except Exception:
            pvcs = []
    if events is None:
        try:
            events = cluster_state.get_events()
        except Exception:
            events = []
    if pvs is None:
        try:
            pvs = cluster_state.get_pvs()
        except Exception:
            pvs = []

    pvc_index: Dict[str, Dict[str, Any]] = {}
    for pvc in pvcs or []:
        meta = pvc.get("metadata") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        pvc_index[key] = pvc
    pv_index: Dict[str, Dict[str, Any]] = {(pv.get("metadata") or {}).get("name", ""): pv for pv in (pvs or [])}

    out: List[StorageIssue] = []
    seen: Set[Tuple[str, str, str, str]] = set()  # (ns, pvc, reason, pod)

    # (a)PVC phase issues for PVCs referenced by failing pods.
    pod_by_pvc: Dict[str, FailingPod] = {}
    for fp in failing:
        for ref in fp.pvc_refs:
            pod_by_pvc.setdefault(ref, fp)
    for ref, fp in pod_by_pvc.items():
        pvc = pvc_index.get(ref)
        if not pvc:
            # PVC missing altogether → treat as Lost.
            ns, name = ref.split("/", 1) if "/" in ref else ("", ref)
            key = (ns, name, "Lost", fp.entity)
            if key not in seen:
                seen.add(key)
                out.append(
                    StorageIssue(
                        pvc_namespace=ns,
                        pvc_name=name,
                        phase="Lost",
                        storage_class=None,
                        node=fp.node,
                        reason="Lost",
                        message="PVC referenced by pod does not exist in cluster_state",
                        pod_entity=fp.entity,
                    )
                )
            continue
        phase = (pvc.get("status") or {}).get("phase", "")
        sc = (pvc.get("spec") or {}).get("storageClassName")
        if phase in ("Pending", "Lost"):
            reason = phase
            key = (
                (pvc.get("metadata") or {}).get("namespace", ""),
                (pvc.get("metadata") or {}).get("name", ""),
                reason,
                fp.entity,
            )
            if key not in seen:
                seen.add(key)
                out.append(
                    StorageIssue(
                        pvc_namespace=(pvc.get("metadata") or {}).get("namespace", ""),
                        pvc_name=(pvc.get("metadata") or {}).get("name", ""),
                        phase=phase,
                        storage_class=sc,
                        node=fp.node,
                        reason=reason,
                        message=((pvc.get("status") or {}).get("message") or "")[:280],
                        pod_entity=fp.entity,
                    )
                )

    # (b)Storage events scoped to failing pods or their PVCs.
    pod_entities = {fp.entity for fp in failing}
    pvc_refs_any = {ref for fp in failing for ref in fp.pvc_refs}
    entity_to_pod: Dict[str, FailingPod] = {fp.entity: fp for fp in failing}

    for ev in events or []:
        reason = ev.get("reason", "")
        if reason not in _STORAGE_EVENT_REASONS:
            continue
        io = ev.get("involvedObject") or {}
        io_ns, io_name, io_kind = io.get("namespace", ""), io.get("name", ""), io.get("kind", "")
        pod_entity: Optional[str] = None
        linked_fp: Optional[FailingPod] = None
        storage_class: Optional[str] = None
        pvc_namespace, pvc_name = io_ns, io_name

        if io_kind == "Pod":
            entity = f"{io_ns}/Pod/{io_name}"
            if entity in pod_entities:
                pod_entity = entity
                linked_fp = entity_to_pod.get(entity)
                # Prefer any PVC this pod references so the storage card has useful context.
                if linked_fp and linked_fp.pvc_refs:
                    first_pvc = linked_fp.pvc_refs[0]
                    pvc_namespace, pvc_name = first_pvc.split("/", 1) if "/" in first_pvc else ("", first_pvc)
                    pvc = pvc_index.get(first_pvc)
                    if pvc:
                        storage_class = (pvc.get("spec") or {}).get("storageClassName")
        elif io_kind == "PersistentVolumeClaim":
            ref = f"{io_ns}/{io_name}"
            if ref in pvc_refs_any:
                # Link back to a failing pod using this PVC.
                linked_fp = pod_by_pvc.get(ref)
                pod_entity = linked_fp.entity if linked_fp else None
                pvc = pvc_index.get(ref)
                if pvc:
                    storage_class = (pvc.get("spec") or {}).get("storageClassName")
        else:
            continue

        if pod_entity is None and linked_fp is None:
            continue
        reason_norm = _classify_storage_event_reason(reason)
        key = (pvc_namespace, pvc_name, reason_norm, pod_entity or "")
        if key in seen:
            continue
        seen.add(key)
        out.append(
            StorageIssue(
                pvc_namespace=pvc_namespace,
                pvc_name=pvc_name,
                phase=((pvc_index.get(f"{pvc_namespace}/{pvc_name}") or {}).get("status") or {}).get(
                    "phase", "Unknown"
                ),
                storage_class=storage_class,
                node=(linked_fp.node if linked_fp else None),
                reason=reason_norm,
                message=(ev.get("message") or "")[:280],
                pod_entity=pod_entity,
            )
        )

    # (c)PV nodeAffinity conflicts — pod scheduled on a node the PV excludes.
    for fp in failing:
        if not fp.node:
            continue
        for ref in fp.pvc_refs:
            pvc = pvc_index.get(ref)
            if not pvc:
                continue
            pv_name = (pvc.get("spec") or {}).get("volumeName")
            if not pv_name:
                continue
            pv = pv_index.get(pv_name)
            if not pv:
                continue
            terms = (((pv.get("spec") or {}).get("nodeAffinity") or {}).get("required") or {}).get(
                "nodeSelectorTerms"
            ) or []
            if not terms:
                continue
            # Check whether fp.node matches any term (kubernetes.io/hostname == fp.node).
            node_matches = False
            for term in terms:
                for expr in term.get("matchExpressions") or []:
                    if expr.get("key") == "kubernetes.io/hostname" and expr.get("operator") == "In":
                        if fp.node in (expr.get("values") or []):
                            node_matches = True
                            break
                if node_matches:
                    break
            if not node_matches:
                ns, nm = ref.split("/", 1) if "/" in ref else ("", ref)
                key = (ns, nm, "NodeAffinityConflict", fp.entity)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    StorageIssue(
                        pvc_namespace=ns,
                        pvc_name=nm,
                        phase=(pvc.get("status") or {}).get("phase", "Bound"),
                        storage_class=(pvc.get("spec") or {}).get("storageClassName"),
                        node=fp.node,
                        reason="NodeAffinityConflict",
                        message=f"PV {pv_name} node-affinity excludes node {fp.node}",
                        pod_entity=fp.entity,
                    )
                )

    out.sort(key=lambda s: (s.pvc_namespace, s.pvc_name, s.reason))
    return out


# STEP5 — event correlation


def _categorize_event(reason: str, message: str) -> Optional[str]:
    if reason in _STORAGE_EVENT_REASONS:
        return "storage"
    if reason in _SCHEDULE_EVENT_REASONS:
        return "scheduling"
    if reason in _EVICT_EVENT_REASONS:
        return "eviction"
    # Image pull: "Failed" + image-pull message wording.
    if reason in {"Failed", "BackOff", "ErrImagePull", "InspectFailed"}:
        if re.search(r"(image|pull|registry|manifest|unauthorized)", (message or "").lower()):
            return "image"
    if reason in {"ErrImagePull"}:
        return "image"
    return None


def correlate_events(
    failing: List[FailingPod],
    events: Optional[List[Dict[str, Any]]] = None,
) -> List[CorrelatedEvent]:
    """STEP 5 — project cluster events onto our failing pods.

    Only events whose involvedObject is one of our failing pods (or the
    pod's Node) are emitted.  Ordering is deterministic.
    """
    if events is None:
        try:
            events = cluster_state.get_events()
        except Exception:
            events = []

    pod_entities = {fp.entity for fp in failing}
    pod_nodes = {fp.node for fp in failing if fp.node}

    out: List[CorrelatedEvent] = []
    for ev in events or []:
        reason = ev.get("reason", "")
        message = ev.get("message", "")
        cat = _categorize_event(reason, message)
        if not cat:
            continue
        io = ev.get("involvedObject") or {}
        io_ns, io_name, io_kind = io.get("namespace", ""), io.get("name", ""), io.get("kind", "")
        if io_kind == "Pod":
            if f"{io_ns}/Pod/{io_name}" not in pod_entities:
                continue
        elif io_kind == "Node":
            if io_name not in pod_nodes:
                continue
        elif io_kind == "PersistentVolumeClaim":
            # Already surfaced via storage_issues; accept here for timeline.
            pass
        else:
            continue
        out.append(
            CorrelatedEvent(
                reason=reason,
                involved_kind=io_kind,
                involved_namespace=io_ns,
                involved_name=io_name,
                message=message[:280],
                count=int(ev.get("count", 1) or 1),
                first_ts=ev.get("firstTimestamp") or (ev.get("metadata") or {}).get("creationTimestamp", "") or "",
                last_ts=ev.get("lastTimestamp") or (ev.get("metadata") or {}).get("creationTimestamp", "") or "",
                source_component=(ev.get("source") or {}).get("component", ""),
                category=cat,
            )
        )
    out.sort(key=lambda e: (e.category, e.involved_namespace, e.involved_name, e.reason, e.last_ts))
    return out


# STEP6 — pattern detection


def _pods_by_storage_class(failing: List[FailingPod], pvcs: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    pvc_sc: Dict[str, Optional[str]] = {}
    for pvc in pvcs or []:
        meta = pvc.get("metadata") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        pvc_sc[key] = (pvc.get("spec") or {}).get("storageClassName")
    by_sc: Dict[str, List[str]] = {}
    for fp in failing:
        for ref in fp.pvc_refs:
            sc = pvc_sc.get(ref)
            if not sc:
                continue
            by_sc.setdefault(sc, []).append(fp.entity)
    return by_sc


def _recent_rollouts(replicasets: List[Dict[str, Any]], window_s: int) -> List[Tuple[str, str, int]]:
    """Return (namespace, owner_kind/owner_name, age_s) for RSes created recently.

    Using ReplicaSets (not Deployments) captures Helm/Kustomize rollouts
    where the Deployment object itself was created a long time ago but
    its latest revision is fresh.
    """
    cutoff = time.time() - window_s
    out: List[Tuple[str, str, int]] = []
    for rs in replicasets or []:
        meta = rs.get("metadata") or {}
        ts = meta.get("creationTimestamp", "")
        epoch = _iso_to_epoch(ts)
        if not epoch or epoch < cutoff:
            continue
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        owner = next(iter(meta.get("ownerReferences") or []), {}) or {}
        owner_kind = owner.get("kind", "ReplicaSet")
        owner_name = owner.get("name", name)
        out.append((ns, f"{owner_kind}/{owner_name}", int(time.time() - epoch)))
    return out


def detect_patterns(
    failing: List[FailingPod],
    node_conds: List[NodeCondition],
    storage: List[StorageIssue],
    events: List[CorrelatedEvent],
    replicasets: Optional[List[Dict[str, Any]]] = None,
    pvcs: Optional[List[Dict[str, Any]]] = None,
) -> List[Pattern]:
    """STEP 6 — high-level patterns across the incident."""
    if replicasets is None:
        try:
            replicasets = cluster_state.get_replicasets()
        except Exception:
            replicasets = []
    if pvcs is None:
        try:
            pvcs = cluster_state.get_pvcs()
        except Exception:
            pvcs = []

    patterns: List[Pattern] = []

    # (1) Multi-pod same node — ≥ 2 failing pods share a node.
    by_node = map_to_nodes(failing)
    for node, pods in by_node.items():
        if node == "<unscheduled>" or len(pods) < 2:
            continue
        patterns.append(
            Pattern(
                kind="multi_pod_same_node",
                summary=f"{len(pods)} pods failing on node {node}",
                evidence={
                    "node": node,
                    "pod_count": len(pods),
                    "pods": [fp.entity for fp in pods],
                    "has_node_pressure": any(nc.node == node and nc.type in _PRESSURE_CONDITIONS for nc in node_conds),
                    "has_node_saturation": any(
                        nc.node == node and nc.type in ("CpuSaturation", "MemSaturation") for nc in node_conds
                    ),
                },
            )
        )

    # (2) Shared storage class — ≥ 2 failing pods using PVCs on same SC.
    by_sc = _pods_by_storage_class(failing, pvcs or [])
    for sc, pods in by_sc.items():
        if len(set(pods)) < 2:
            continue
        patterns.append(
            Pattern(
                kind="shared_storage_class",
                summary=f"{len(set(pods))} failing pods all use storage class '{sc}'",
                evidence={
                    "storage_class": sc,
                    "pod_count": len(set(pods)),
                    "pods": sorted(set(pods)),
                    "has_storage_events": any(s.storage_class == sc for s in storage),
                },
            )
        )

    # (3) Post-deployment regression — failures after a recent RS creation.
    rollouts = _recent_rollouts(replicasets or [], _POST_DEPLOY_WINDOW_S)
    if rollouts and failing:
        # Only flag if any failing pod's creationTimestamp is within the window
        # (i.e. it was created by a rollout that could be regressing).
        recent_pods = [fp for fp in failing if fp.age_s <= _POST_DEPLOY_WINDOW_S]
        if recent_pods:
            patterns.append(
                Pattern(
                    kind="post_deploy_regression",
                    summary=(
                        f"{len(recent_pods)} failing pods created within last "
                        f"{_POST_DEPLOY_WINDOW_S // 60}m, {len(rollouts)} recent rollouts"
                    ),
                    evidence={
                        "window_s": _POST_DEPLOY_WINDOW_S,
                        "recent_pods": [fp.entity for fp in recent_pods],
                        "rollouts": [{"namespace": r[0], "owner": r[1], "age_s": r[2]} for r in rollouts],
                    },
                )
            )

    patterns.sort(key=lambda p: p.kind)
    return patterns


# Verdict:root cause + confidence + actions


def _classify_root_cause(
    failing: List[FailingPod],
    node_conds: List[NodeCondition],
    storage: List[StorageIssue],
    events: List[CorrelatedEvent],
    patterns: List[Pattern],
) -> Tuple[str, float, List[str]]:
    """Decide root cause from accumulated evidence. Returns (cause, confidence, actions)."""
    actions: List[str] = []
    # A pod is affected by NodePressure if its node has pressure OR saturation.
    pressure_nodes = {nc.node for nc in node_conds if nc.type in _PRESSURE_CONDITIONS}
    saturated_nodes = {nc.node for nc in node_conds if nc.type in ("CpuSaturation", "MemSaturation")}
    affected_by_node = {fp.entity for fp in failing if fp.node in (pressure_nodes | saturated_nodes)}
    storage_pods = {s.pod_entity for s in storage if s.pod_entity}
    scheduling_evts = [e for e in events if e.category == "scheduling"]
    eviction_evts = [e for e in events if e.category == "eviction"]
    image_evts = [e for e in events if e.category == "image"]
    image_pods = {
        fp.entity
        for fp in failing
        if fp.reason in ("ImagePullBackOff", "ErrImagePull", "ErrImageNeverPull", "InvalidImageName")
    }

    has_post_deploy = any(p.kind == "post_deploy_regression" for p in patterns)
    has_shared_sc = any(p.kind == "shared_storage_class" for p in patterns)
    has_multi_pod_node = any(p.kind == "multi_pod_same_node" for p in patterns)

    # Priority-ordered classification.
    # 1. Node pressure is nearly always the primary cause when present.
    if pressure_nodes and len(affected_by_node) >= 1:
        actions.append(f"Investigate node pressure on: {', '.join(sorted(pressure_nodes))}")
        actions.append("Check eviction manager logs and kubelet metrics on those nodes")
        actions.append("Consider draining and adding capacity before pods continue to flap")
        conf = 0.9 if has_multi_pod_node else 0.8
        return "NodePressure", conf, actions

    # 2. Storage failure — very high confidence if multiple pods share a class.
    if storage_pods or has_shared_sc:
        if has_shared_sc:
            actions.append("Check the shared StorageClass provisioner health and capacity")
        actions.append("Inspect PVCs referenced by failing pods: kubectl describe pvc ...")
        actions.append("Check CSI driver pods (kube-system) and volume-plugin events on each node")
        conf = 0.85 if has_shared_sc else 0.75
        return "StorageFailure", conf, actions

    # 3. Image registry issues (cluster-wide or at least the failing set).
    if image_pods or image_evts:
        actions.append("Verify image tags & registry reachability; check ImagePullSecrets")
        actions.append("If private registry, ensure nodes have pull credentials mounted")
        conf = 0.8
        return "ImageRegistry", conf, actions

    # 4. Saturation without explicit pressure — scheduler pressure.
    if saturated_nodes and (scheduling_evts or eviction_evts):
        actions.append(f"Node saturation on: {', '.join(sorted(saturated_nodes))}")
        actions.append("Add capacity or reduce pod requests; review HPA thresholds")
        return "NodeSaturation", 0.75, actions

    # 5. Scheduling starvation — Pending pods with FailedScheduling, no node issues.
    if scheduling_evts and any(fp.phase == "Pending" for fp in failing):
        actions.append("FailedScheduling events present — inspect taints/tolerations & node selectors")
        actions.append("Verify at least one node matches nodeSelector + required resources")
        return "SchedulingStarvation", 0.75, actions

    # 6. Post-deployment regression — failures started after a recent rollout.
    if has_post_deploy:
        actions.append("Failures cluster after recent rollout — consider rollback: kubectl rollout undo ...")
        actions.append("Compare image digests and configmap versions between old and new ReplicaSets")
        return "DeploymentRegression", 0.7, actions

    # 7. Fallback — single-pod isolated issue.
    if failing:
        actions.append(f"Isolated failure — inspect {failing[0].entity} logs and events")
        actions.append(f"kubectl -n {failing[0].namespace} describe pod {failing[0].name}")
    return "IsolatedFailure", 0.55 if failing else 0.0, actions


def _pick_severity(failing: List[FailingPod], node_conds: List[NodeCondition]) -> str:
    if any(nc.severity == "critical" for nc in node_conds):
        return "critical"
    if any(fp.reason == "OOMKilled" for fp in failing):
        return "high"
    if any(nc.severity == "high" for nc in node_conds):
        return "high"
    if len(failing) >= 3:
        return "high"
    if failing:
        return "medium"
    return "low"


# Orchestrator— run_scan()


def run_scan(max_age_s: int = 60) -> List[Incident]:
    """Execute the full 6-step pipeline and return one Incident per cluster.

    We emit a single Incident per scan (multi-incident decomposition is
    available as a future refinement — callers that want per-node or
    per-rollout incidents can split the result themselves).  An empty
    list is returned when no failing pods are detected.
    """
    # Fetch once, reuse everywhere.
    pods: List[Dict[str, Any]] = []
    try:
        pods = cluster_state.get_pods(max_age_s=max_age_s)
    except Exception as exc:
        log.warning("node_storage_rca: get_pods failed: %s", exc)

    failing = detect_symptoms(pods)
    if not failing:
        return []

    by_node = map_to_nodes(failing)
    # Only enrich nodes that actually host failing pods — keeps the card focused.
    target_nodes = {k for k in by_node if k != "<unscheduled>"}

    nodes: List[Dict[str, Any]] = []
    try:
        nodes = cluster_state.get_nodes(max_age_s=max_age_s)
    except Exception as exc:
        log.warning("node_storage_rca: get_nodes failed: %s", exc)

    conds = node_conditions(nodes=nodes, only=target_nodes or None, all_pods=pods)

    events: List[Dict[str, Any]] = []
    try:
        events = cluster_state.get_events(max_age_s=max_age_s)
    except Exception as exc:
        log.warning("node_storage_rca: get_events failed: %s", exc)

    pvcs: List[Dict[str, Any]] = []
    try:
        pvcs = cluster_state.get_pvcs(max_age_s=max_age_s)
    except Exception as exc:
        log.warning("node_storage_rca: get_pvcs failed: %s", exc)

    pvs: List[Dict[str, Any]] = []
    try:
        pvs = cluster_state.get_pvs(max_age_s=max_age_s)
    except Exception as exc:
        log.warning("node_storage_rca: get_pvs failed: %s", exc)

    storage = storage_issues(failing, pvcs=pvcs, events=events, pvs=pvs)
    corr_events = correlate_events(failing, events=events)

    replicasets: List[Dict[str, Any]] = []
    try:
        replicasets = cluster_state.get_replicasets(max_age_s=max_age_s)
    except Exception as exc:
        log.warning("node_storage_rca: get_replicasets failed: %s", exc)

    patterns = detect_patterns(failing, conds, storage, corr_events, replicasets=replicasets, pvcs=pvcs)

    root_cause, confidence, actions = _classify_root_cause(failing, conds, storage, corr_events, patterns)
    severity = _pick_severity(failing, conds)

    # Stable id from the sorted set of failing pod entities — keeps the
    # same incident across scans while the symptoms hold.
    id_parts = sorted(fp.entity for fp in failing) + [root_cause]
    incident_id = _stable_id(*id_parts)

    title = {
        "NodePressure": "Node pressure affecting pods",
        "StorageFailure": "Storage failure affecting pods",
        "ImageRegistry": "Image pull failures",
        "NodeSaturation": "Node resource saturation",
        "SchedulingStarvation": "Scheduler cannot place pods",
        "DeploymentRegression": "Failures after recent deployment",
        "IsolatedFailure": "Pod failure (isolated)",
    }.get(root_cause, f"RCA: {root_cause}")

    summary_lines = [
        f"{len(failing)} failing pod(s) across {len({fp.node for fp in failing if fp.node})} node(s)",
    ]
    if conds:
        pressure_types = sorted({c.type for c in conds})
        summary_lines.append(f"Node findings: {', '.join(pressure_types)}")
    if storage:
        summary_lines.append(f"Storage issues: {len(storage)}")
    if corr_events:
        cat_counts: Dict[str, int] = {}
        for e in corr_events:
            cat_counts[e.category] = cat_counts.get(e.category, 0) + 1
        summary_lines.append("Events: " + ", ".join(f"{k}×{v}" for k, v in sorted(cat_counts.items())))
    if patterns:
        summary_lines.append("Patterns: " + ", ".join(p.kind for p in patterns))

    incident = Incident(
        id=incident_id,
        title=title,
        severity=severity,
        summary=" | ".join(summary_lines),
        failing_pods=failing,
        pods_by_node={k: [fp.entity for fp in v] for k, v in by_node.items()},
        node_conditions=conds,
        storage_issues=storage,
        events=corr_events,
        patterns=patterns,
        root_cause=root_cause,
        confidence=round(confidence, 3),
        recommended_actions=actions,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )
    return [incident]


# Serializationhelper


def to_dict(incidents: Iterable[Incident]) -> List[Dict[str, Any]]:
    """JSON-safe dict form — stable field order for UI consumption."""
    out: List[Dict[str, Any]] = []
    for inc in incidents:
        d = asdict(inc)
        # asdict turns tuples into lists already; make sure nested dataclasses
        # serialize cleanly (they do because asdict recurses).
        out.append(d)
    return out
