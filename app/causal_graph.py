"""
causal_graph.py — Weighted causal intelligence engine.

Replaces rule-based "if X → issue Y" with:
  score(issue) = Σ(signal_weight × impact × confidence × time_proximity)

Core concept: build a directed graph where:
  - Nodes = resources (pods, nodes, deployments, services, PVCs)
  - Edges = causal relationships (e.g. deployment → pod restart → OOM)
  - Edge weights = strength of causal evidence

Then: root cause = highest-scoring upstream node with no incoming causal edges.

This enables detection of:
  - Cascading failures (deployment → latency → retries → CPU → OOM)
  - Multi-signal causality (metric spike + log error + trace latency)
  - Timing-based correlation (deploy at T, errors at T+30s)
  - Dependency-based failures (service A down → service B timeout)

Zero external dependencies. Pure Python. Deterministic.
"""

import time
from typing import Dict, List, Optional, Set, Tuple
from enum import Enum


# NodeTypes


class NodeType(str, Enum):
    POD = "pod"
    NODE = "node"
    DEPLOYMENT = "deployment"
    SERVICE = "service"
    PVC = "pvc"
    NAMESPACE = "namespace"
    IMAGE = "image"
    EVENT = "event"  # a k8s event as a causal node
    METRIC_ANOMALY = "metric_anomaly"
    LOG_PATTERN = "log_pattern"
    TRACE_SPAN = "trace_span"
    SYNTHETIC_PROBE = "synthetic_probe"


class EdgeType(str, Enum):
    CAUSES = "causes"  # A causes B (direct)
    CORRELATES = "correlates"  # A correlates with B (indirect)
    DEPENDS_ON = "depends_on"  # A depends on B (dependency)
    TRIGGERS = "triggers"  # A triggers B (temporal)
    AMPLIFIES = "amplifies"  # A amplifies B (feedback loop)


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# Severity/ Impact Weights

_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.75,
    Severity.MEDIUM: 0.5,
    Severity.LOW: 0.25,
    Severity.INFO: 0.1,
}

_NODE_TYPE_IMPACT = {
    NodeType.NODE: 1.0,  # node down = highest blast radius
    NodeType.PVC: 0.9,  # storage = persistent impact
    NodeType.DEPLOYMENT: 0.85,  # deployment = service-level
    NodeType.SERVICE: 0.8,
    NodeType.NAMESPACE: 0.7,
    NodeType.POD: 0.6,
    NodeType.IMAGE: 0.5,
    NodeType.EVENT: 0.4,
    NodeType.METRIC_ANOMALY: 0.5,
    NodeType.LOG_PATTERN: 0.4,
    NodeType.TRACE_SPAN: 0.5,
    NodeType.SYNTHETIC_PROBE: 0.6,
}


# GraphStructures


class CausalNode:
    """A resource or signal in the causal graph."""

    __slots__ = ("id", "node_type", "label", "severity", "confidence", "evidence", "ts", "metadata", "_score")

    def __init__(
        self,
        node_id: str,
        node_type: NodeType,
        label: str,
        severity: Severity = Severity.INFO,
        confidence: float = 0.5,
        evidence: str = "",
        ts: Optional[float] = None,
        metadata: Optional[Dict] = None,
    ):
        self.id = node_id
        self.node_type = node_type
        self.label = label
        self.severity = severity
        self.confidence = confidence
        self.evidence = evidence
        self.ts = ts or time.time()
        self.metadata = metadata or {}
        self._score: float = 0.0

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "type": self.node_type.value,
            "label": self.label,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "ts": self.ts,
            "score": self._score,
            "metadata": self.metadata,
        }


class CausalEdge:
    """A causal relationship between two nodes."""

    __slots__ = ("source", "target", "edge_type", "weight", "evidence", "ts_delta")

    def __init__(
        self,
        source: str,
        target: str,
        edge_type: EdgeType,
        weight: float = 1.0,
        evidence: str = "",
        ts_delta: Optional[float] = None,
    ):
        self.source = source
        self.target = target
        self.edge_type = edge_type
        self.weight = weight
        self.evidence = evidence
        self.ts_delta = ts_delta  # seconds between cause and effect

    def to_dict(self) -> Dict:
        return {
            "from": self.source,
            "to": self.target,
            "type": self.edge_type.value,
            "weight": self.weight,
            "evidence": self.evidence,
            "ts_delta": self.ts_delta,
        }


class CausalGraph:
    """
    Weighted directed graph for causal root cause analysis.

    Build → Score → Select root cause.
    Deterministic: same nodes + edges → same root cause.
    """

    def __init__(self):
        self._nodes: Dict[str, CausalNode] = {}
        self._edges: List[CausalEdge] = []
        self._adjacency: Dict[str, List[str]] = {}  # node → [targets]
        self._reverse_adj: Dict[str, List[str]] = {}  # node → [sources]

    # Build

    def add_node(self, node: CausalNode) -> None:
        self._nodes[node.id] = node
        if node.id not in self._adjacency:
            self._adjacency[node.id] = []
        if node.id not in self._reverse_adj:
            self._reverse_adj[node.id] = []

    def add_edge(self, edge: CausalEdge) -> None:
        if edge.source not in self._nodes or edge.target not in self._nodes:
            return  # skip edges to/from unknown nodes
        self._edges.append(edge)
        self._adjacency[edge.source].append(edge.target)
        self._reverse_adj[edge.target].append(edge.source)

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def get_node(self, node_id: str) -> Optional[CausalNode]:
        return self._nodes.get(node_id)

    # TimeProximity

    @staticmethod
    def time_proximity(ts_a: float, ts_b: float, window: float = 300.0) -> float:
        """
        Compute time proximity score between two events.
        1.0 = simultaneous, decays to 0 over `window` seconds.
        Events > window apart score 0.
        """
        delta = abs(ts_a - ts_b)
        if delta > window:
            return 0.0
        return 1.0 - (delta / window)

    # Score

    def compute_scores(self) -> None:
        """
        Score every node:
          score = base_score + Σ(downstream_impact)

        Where:
          base_score = severity_weight × type_impact × confidence
          downstream_impact = edge_weight × target.base_score × time_proximity

        Root causes = high-scoring nodes with no incoming causal edges.
        """
        # Phase 1: base scores
        for node in self._nodes.values():
            sev_w = _SEVERITY_WEIGHT.get(node.severity, 0.1)
            type_w = _NODE_TYPE_IMPACT.get(node.node_type, 0.3)
            node._score = sev_w * type_w * node.confidence

        # Phase 2: propagate downstream impact (BFS from leaves to roots)
        # Topological-ish: iterate edges and accumulate
        # Multiple passes to handle chains (max depth 10 = practical k8s limit)
        for _pass in range(10):
            changed = False
            for edge in self._edges:
                source = self._nodes[edge.source]
                target = self._nodes[edge.target]

                # Time proximity boost
                tp = 1.0
                if edge.ts_delta is not None:
                    tp = self.time_proximity(0, abs(edge.ts_delta))
                elif source.ts and target.ts:
                    tp = self.time_proximity(source.ts, target.ts)

                # Propagate: upstream gains score from downstream impact
                downstream_contribution = (
                    edge.weight * target._score * tp * 0.5  # damping factor
                )
                if downstream_contribution > 0.01:
                    source._score += downstream_contribution
                    changed = True

            if not changed:
                break

    # SelectRoot Causes

    def find_root_causes(self, top_n: int = 5) -> List[Dict]:
        """
        Find root causes: highest-scoring nodes that are upstream
        (have outgoing causal edges but fewer/no incoming causal edges).

        Returns sorted list of scored root causes.
        """
        self.compute_scores()

        scored = []
        for node in self._nodes.values():
            # Count incoming vs outgoing CAUSAL edges (not correlates)
            incoming_causal = sum(
                1 for e in self._edges if e.target == node.id and e.edge_type in (EdgeType.CAUSES, EdgeType.TRIGGERS)
            )
            outgoing_causal = sum(
                1 for e in self._edges if e.source == node.id and e.edge_type in (EdgeType.CAUSES, EdgeType.TRIGGERS)
            )

            # Root cause bias: nodes that cause others but aren't caused by others
            # upstream_ratio: 1.0 = pure root cause, 0.0 = pure effect
            total_causal = incoming_causal + outgoing_causal
            if total_causal > 0:
                upstream_ratio = outgoing_causal / total_causal
            else:
                upstream_ratio = 0.5  # isolated node

            final_score = node._score * (0.5 + 0.5 * upstream_ratio)

            scored.append(
                {
                    "node_id": node.id,
                    "type": node.node_type.value,
                    "label": node.label,
                    "severity": node.severity.value,
                    "confidence": node.confidence,
                    "evidence": node.evidence,
                    "base_score": round(node._score, 4),
                    "upstream_ratio": round(upstream_ratio, 3),
                    "final_score": round(final_score, 4),
                    "incoming_causal": incoming_causal,
                    "outgoing_causal": outgoing_causal,
                    "metadata": node.metadata,
                }
            )

        # Deterministic sort: score desc, then severity desc, then node_id asc
        scored.sort(
            key=lambda x: (
                -x["final_score"],
                -_SEVERITY_WEIGHT.get(Severity(x["severity"]), 0),
                x["node_id"],
            )
        )

        return scored[:top_n]

    # CausalityChains

    def trace_causality_chain(self, root_node_id: str, max_depth: int = 8) -> List[List[str]]:
        """
        Trace all causal chains from a root cause node downstream.
        Returns list of chains, each chain is [node_id, node_id, ...].
        """
        if root_node_id not in self._nodes:
            return []

        chains: List[List[str]] = []
        stack: List[Tuple[str, List[str]]] = [(root_node_id, [root_node_id])]
        visited_paths: Set[tuple] = set()

        while stack:
            current, path = stack.pop()
            if len(path) > max_depth:
                chains.append(path)
                continue

            targets = [
                e.target
                for e in self._edges
                if e.source == current
                and e.edge_type in (EdgeType.CAUSES, EdgeType.TRIGGERS, EdgeType.AMPLIFIES)
                and e.target not in path  # prevent cycles
            ]

            if not targets:
                chains.append(path)
            else:
                for t in targets:
                    new_path = path + [t]
                    path_key = tuple(new_path)
                    if path_key not in visited_paths:
                        visited_paths.add(path_key)
                        stack.append((t, new_path))

        return chains

    def build_readable_chains(self, root_node_id: str) -> List[str]:
        """Build human-readable causality chains like 'Deployment → Latency → OOM'."""
        chains = self.trace_causality_chain(root_node_id)
        readable = []
        for chain in chains:
            labels = []
            for nid in chain:
                node = self._nodes.get(nid)
                if node:
                    labels.append(node.label)
                else:
                    labels.append(nid)
            readable.append(" → ".join(labels))
        return readable

    # BlastRadius

    def compute_blast_radius(self, root_node_id: str) -> Dict:
        """Compute blast radius: all nodes reachable from root via causal edges."""
        if root_node_id not in self._nodes:
            return {"affected": [], "count": 0, "by_type": {}}

        visited: Set[str] = set()
        queue = [root_node_id]

        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            for e in self._edges:
                if e.source == current and e.target not in visited:
                    queue.append(e.target)

        visited.discard(root_node_id)  # don't count self

        by_type: Dict[str, int] = {}
        affected = []
        for nid in sorted(visited):
            node = self._nodes.get(nid)
            if node:
                nt = node.node_type.value
                by_type[nt] = by_type.get(nt, 0) + 1
                affected.append({"id": nid, "type": nt, "label": node.label})

        return {"affected": affected, "count": len(affected), "by_type": by_type}

    # Export

    def to_dict(self) -> Dict:
        return {
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": [e.to_dict() for e in self._edges],
            "node_count": len(self._nodes),
            "edge_count": len(self._edges),
        }


# ═══════════════════════════════════════════════════════════════════════════════
# Graph Builder — constructs causal graph from structured diagnostics
# ═══════════════════════════════════════════════════════════════════════════════


def build_from_diagnostics(facts: Dict) -> CausalGraph:
    """
    Build a causal graph from structured diagnostics facts.

    This is the bridge between raw diagnostics and causal intelligence.
    Each pattern adds nodes + causal edges, not just a classification.
    """
    g = CausalGraph()
    now = time.time()

    # Node-levelissues
    node_data = facts.get("nodes", {})
    not_ready = node_data.get("not_ready_nodes", [])
    for n in not_ready:
        nid = f"node:{n}"
        g.add_node(
            CausalNode(
                nid,
                NodeType.NODE,
                f"Node {n} NotReady",
                Severity.CRITICAL,
                0.98,
                "Node in NotReady state",
                now,
                {"node_name": n},
            )
        )

    # Storageissues
    storage = facts.get("storage", {})
    for dp_node in storage.get("disk_pressure_nodes", []):
        dp_id = f"diskpressure:{dp_node}"
        g.add_node(
            CausalNode(
                dp_id,
                NodeType.NODE,
                f"DiskPressure on {dp_node}",
                Severity.CRITICAL,
                0.95,
                "DiskPressure condition detected",
                now,
                {"node_name": dp_node},
            )
        )
        # DiskPressure → node issues
        nid = f"node:{dp_node}"
        if g.has_node(nid):
            g.add_edge(CausalEdge(dp_id, nid, EdgeType.CAUSES, 0.9, "DiskPressure degrades node"))

    for pvc in storage.get("pvc_pending", []):
        pvc_name = pvc if isinstance(pvc, str) else str(pvc)
        pvc_id = f"pvc:{pvc_name}"
        g.add_node(
            CausalNode(
                pvc_id,
                NodeType.PVC,
                f"PVC Pending: {pvc_name}",
                Severity.HIGH,
                0.90,
                "PVC stuck in Pending",
                now,
            )
        )

    # Podissues
    pod_data = facts.get("pods", {})
    failing_pods = pod_data.get("failing_pods", [])

    for p in failing_pods:
        pod_name = p.get("pod", "unknown")
        ns = p.get("namespace", "default")
        status = p.get("status", "Unknown")
        reason = p.get("reason", "")
        restarts = p.get("restarts", 0)
        node_name = p.get("node", "")

        pod_id = f"pod:{ns}/{pod_name}"

        # Determine severity + label based on status/reason
        if "OOMKilled" in reason:
            sev = Severity.HIGH
            label = f"OOMKilled: {pod_name}"
            conf = 0.92
            evidence = f"OOMKilled reason, restarts={restarts}"
            category = "memory"
        elif "CrashLoopBackOff" in status:
            sev = Severity.MEDIUM
            label = f"CrashLoop: {pod_name}"
            conf = 0.85
            evidence = f"CrashLoopBackOff, restarts={restarts}"
            category = "application"
        elif "ImagePullBackOff" in status or "ErrImagePull" in reason:
            sev = Severity.HIGH
            label = f"ImagePull failure: {pod_name}"
            conf = 0.88
            evidence = "ImagePullBackOff/ErrImagePull"
            category = "image"
        elif "Pending" in status:
            sev = Severity.MEDIUM
            label = f"Pending: {pod_name}"
            conf = 0.80
            evidence = "Pod stuck in Pending"
            category = "scheduling"
        elif "Evicted" in reason:
            sev = Severity.HIGH
            label = f"Evicted: {pod_name}"
            conf = 0.90
            evidence = "Pod evicted"
            category = "eviction"
        else:
            sev = Severity.LOW
            label = f"Failing: {pod_name} ({status})"
            conf = 0.50
            evidence = f"Status: {status}, reason: {reason}"
            category = "unknown"

        g.add_node(
            CausalNode(
                pod_id,
                NodeType.POD,
                label,
                sev,
                conf,
                evidence,
                now,
                {
                    "namespace": ns,
                    "pod": pod_name,
                    "status": status,
                    "reason": reason,
                    "restarts": restarts,
                    "category": category,
                },
            )
        )

        # Causaledges from pods

        # OOMKilled pod on DiskPressure node → DiskPressure amplifies OOM
        if node_name:
            dp_id = f"diskpressure:{node_name}"
            if g.has_node(dp_id):
                g.add_edge(CausalEdge(dp_id, pod_id, EdgeType.AMPLIFIES, 0.8, "DiskPressure amplifies memory pressure"))

        # Pod on NotReady node → node causes pod failure
        if node_name:
            nid = f"node:{node_name}"
            if g.has_node(nid):
                g.add_edge(CausalEdge(nid, pod_id, EdgeType.CAUSES, 0.95, "NotReady node causes pod rescheduling"))

        # Pending pod + PVC pending → PVC causes scheduling failure
        if "Pending" in status:
            for pvc in storage.get("pvc_pending", []):
                pvc_name = pvc if isinstance(pvc, str) else str(pvc)
                pvc_id = f"pvc:{pvc_name}"
                if g.has_node(pvc_id) and ns in pvc_name:
                    g.add_edge(CausalEdge(pvc_id, pod_id, EdgeType.CAUSES, 0.85, "Pending PVC blocks pod scheduling"))

        # CrashLoop + high restarts → amplification loop
        if "CrashLoopBackOff" in status and restarts > 5:
            # Look for OOM on same deployment
            deploy_prefix = _guess_deploy_prefix(pod_name)
            for other_p in failing_pods:
                if (
                    other_p.get("pod", "") != pod_name
                    and _guess_deploy_prefix(other_p.get("pod", "")) == deploy_prefix
                    and "OOMKilled" in other_p.get("reason", "")
                ):
                    other_id = f"pod:{other_p.get('namespace', ns)}/{other_p['pod']}"
                    if g.has_node(other_id):
                        g.add_edge(
                            CausalEdge(
                                other_id, pod_id, EdgeType.TRIGGERS, 0.7, "OOM in same deployment triggers CrashLoop"
                            )
                        )

    # Deploymentcorrelation
    deploy_data = facts.get("deployment_correlation", {})
    recent_deploy = deploy_data.get("recent_deployment")
    if recent_deploy and isinstance(recent_deploy, dict):
        dep_name = recent_deploy.get("deployment", "unknown")
        dep_ns = recent_deploy.get("namespace", "default")
        dep_id = f"deploy:{dep_ns}/{dep_name}"

        ready = recent_deploy.get("ready", "0/0")
        is_failing = ready != recent_deploy.get("up_to_date", "0")

        g.add_node(
            CausalNode(
                dep_id,
                NodeType.DEPLOYMENT,
                f"Deployment: {dep_name} ({ready})",
                Severity.HIGH if is_failing else Severity.INFO,
                0.93 if is_failing else 0.3,
                f"Ready: {ready}",
                now,
                {"deployment": dep_name, "namespace": dep_ns, "ready": ready},
            )
        )

        # Link deployment to its failing pods
        deploy_prefix = dep_name
        for p in failing_pods:
            pod_name = p.get("pod", "")
            if _guess_deploy_prefix(pod_name) == deploy_prefix:
                pod_id = f"pod:{p.get('namespace', dep_ns)}/{pod_name}"
                if g.has_node(pod_id):
                    g.add_edge(
                        CausalEdge(
                            dep_id, pod_id, EdgeType.TRIGGERS, 0.85, f"Deployment {dep_name} triggered pod failure"
                        )
                    )

    # Evictioncascades
    evicted = [p for p in failing_pods if "Evicted" in p.get("reason", "")]
    for ev_pod in evicted:
        pod_id = f"pod:{ev_pod.get('namespace', 'default')}/{ev_pod['pod']}"
        node_name = ev_pod.get("node", "")
        # Link eviction to DiskPressure if on same node
        if node_name:
            dp_id = f"diskpressure:{node_name}"
            if g.has_node(dp_id) and g.has_node(pod_id):
                g.add_edge(CausalEdge(dp_id, pod_id, EdgeType.CAUSES, 0.95, "DiskPressure caused eviction"))

    # Signalenrichment (if present)
    correlated_signals = facts.get("correlated_signals", {})

    # Metrics signals
    for metric_sig in correlated_signals.get("metrics", []):
        if isinstance(metric_sig, dict):
            for metric_name, value in metric_sig.items():
                if isinstance(value, (int, float)) and value > 90:
                    m_id = f"metric:{metric_name}"
                    if not g.has_node(m_id):
                        g.add_node(
                            CausalNode(
                                m_id,
                                NodeType.METRIC_ANOMALY,
                                f"Metric spike: {metric_name}={value}",
                                Severity.HIGH,
                                0.75,
                                f"Metric {metric_name} at {value}",
                                now,
                            )
                        )

    # Log signals
    for log_sig in correlated_signals.get("logs", []):
        if isinstance(log_sig, dict):
            pattern = log_sig.get("pattern", "")
            if pattern:
                l_id = f"log:{pattern[:30]}"
                if not g.has_node(l_id):
                    g.add_node(
                        CausalNode(
                            l_id,
                            NodeType.LOG_PATTERN,
                            f"Log pattern: {pattern}",
                            Severity.MEDIUM,
                            0.60,
                            "Recurring log pattern detected",
                            now,
                        )
                    )

    # Trace signals
    for trace_sig in correlated_signals.get("traces", []):
        if isinstance(trace_sig, dict):
            service = trace_sig.get("service", "")
            latency = trace_sig.get("latency_ms", 0)
            if service and latency > 1000:
                t_id = f"trace:{service}"
                if not g.has_node(t_id):
                    g.add_node(
                        CausalNode(
                            t_id,
                            NodeType.TRACE_SPAN,
                            f"High latency: {service} ({latency}ms)",
                            Severity.HIGH if latency > 5000 else Severity.MEDIUM,
                            0.70,
                            f"P99 latency {latency}ms",
                            now,
                        )
                    )
                    # Link to pods in same namespace/service
                    for p in failing_pods:
                        if service in p.get("pod", ""):
                            pod_id = f"pod:{p.get('namespace', 'default')}/{p['pod']}"
                            if g.has_node(pod_id):
                                g.add_edge(
                                    CausalEdge(
                                        t_id,
                                        pod_id,
                                        EdgeType.CORRELATES,
                                        0.6,
                                        f"High latency in {service} correlates with pod failure",
                                    )
                                )

    return g


def _guess_deploy_prefix(pod_name: str) -> str:
    """Best-effort deployment name from pod name."""
    if not pod_name:
        return ""
    parts = pod_name.rsplit("-", 2)
    if len(parts) >= 3 and len(parts[-1]) >= 4 and len(parts[-2]) >= 4:
        return parts[0]
    parts2 = pod_name.rsplit("-", 1)
    if len(parts2) == 2 and parts2[-1].isdigit():
        return parts2[0]
    return pod_name


# ═══════════════════════════════════════════════════════════════════════════════
# Public API — used by rca_core.py
# ═══════════════════════════════════════════════════════════════════════════════


def analyze(facts: Dict, top_n: int = 5) -> Dict:
    """
    Full causal analysis pipeline:
      1. Build graph from diagnostics
      2. Score all nodes
      3. Find root causes
      4. Trace causality chains
      5. Compute blast radius

    Returns structured result compatible with rca_core output format.
    """
    graph = build_from_diagnostics(facts)
    root_causes = graph.find_root_causes(top_n=top_n)

    # Build causality chains from top root cause
    chains = []
    blast_radius = {}
    if root_causes:
        primary = root_causes[0]
        chains = graph.build_readable_chains(primary["node_id"])
        blast_radius = graph.compute_blast_radius(primary["node_id"])

    return {
        "graph": graph.to_dict(),
        "root_causes": root_causes,
        "primary_root_cause": root_causes[0] if root_causes else None,
        "causality_chains": chains,
        "blast_radius": blast_radius,
        "scoring_method": "weighted_causal_graph",
    }
