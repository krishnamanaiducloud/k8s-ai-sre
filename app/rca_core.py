"""
rca_core.py — Deterministic RCA engine with causal intelligence.

Two-phase analysis:
  Phase 1: Pattern detection (fast, rule-based — identifies issues)
  Phase 2: Causal scoring (graph-based — ranks root causes by impact)

Phase 1 feeds Phase 2. The causal graph scores and selects the real
root cause, handling cascading failures that pattern matching alone misses.

Zero LLM. Same input → same output. Always.
"""

from typing import Dict, List
import causal_graph as _cg


# Severity/ Category Constants

_SEVERITY_ORDER = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}

_CATEGORY_ORDER = {
    "node": 6,
    "storage": 5,
    "eviction": 4,
    "memory": 3,
    "image": 2,
    "scheduling": 2,
    "application": 1,
    "rollout": 1,
}


# CoreRCA


def compute_deterministic_rca(facts: Dict) -> Dict:
    """
    100% deterministic RCA engine — no LLM involvement.

    Input: structured facts dict with keys:
        pods.failing_pods, nodes.not_ready_nodes, storage.*,
        deployment_correlation.recent_deployment

    Output: dict with keys:
        primary_root_cause, causality_chain, all_issues,
        confidence, evidence_summary
    """
    results = {
        "primary_root_cause": None,
        "causality_chain": [],
        "all_issues": [],
        "confidence": 0.0,
        "evidence_summary": {},
    }

    issues: List[Dict] = []

    # 1. Infrastructure issues (highest priority — CRITICAL)
    storage_issues = facts.get("storage", {})
    if storage_issues.get("disk_pressure_nodes"):
        issues.append(
            {
                "type": "infra",
                "severity": "CRITICAL",
                "category": "storage",
                "root_cause": "Node DiskPressure causing pod eviction",
                "affected_nodes": storage_issues["disk_pressure_nodes"],
                "affected_pods": [],
                "affected_pods_count": len(storage_issues.get("evicted_pods", [])),
                "pod_count": 0,
                "evidence": "DiskPressure detected on nodes",
                "confidence": 0.95,
                "causality": "disk_pressure → pod_eviction → service_degradation",
            }
        )
        results["causality_chain"].append("DiskPressure → PodEviction")

    if storage_issues.get("pvc_pending"):
        issues.append(
            {
                "type": "infra",
                "severity": "HIGH",
                "category": "storage",
                "root_cause": "PVC pending — storage class unavailable",
                "affected_nodes": [],
                "affected_pods": [],
                "affected_pvcs": storage_issues["pvc_pending"],
                "pod_count": 0,
                "evidence": "PVCs stuck in Pending state",
                "confidence": 0.90,
                "causality": "storage_class_issue → pvc_pending → pod_unschedulable",
            }
        )
        results["causality_chain"].append("StorageClass → PVCPending")

    # 2. Node issues (CRITICAL)
    node_data = facts.get("nodes", {})
    if node_data.get("not_ready_nodes"):
        issues.append(
            {
                "type": "infra",
                "severity": "CRITICAL",
                "category": "node",
                "root_cause": "Node not ready — infrastructure failure",
                "affected_nodes": node_data["not_ready_nodes"],
                "affected_pods": [],
                "pod_count": 0,
                "evidence": "Nodes in NotReady state",
                "confidence": 0.98,
                "causality": "node_failure → pod_rescheduling → service_interruption",
            }
        )
        results["causality_chain"].append("NodeNotReady → PodRescheduling")

    # 3. Pod issues — deterministic pattern matching
    pod_data = facts.get("pods", {})
    failing_pods = pod_data.get("failing_pods", [])

    oom_pods = [p for p in failing_pods if "OOMKilled" in p.get("reason", "")]
    crashloop_pods = [p for p in failing_pods if "CrashLoopBackOff" in p.get("status", "")]
    imagepull_pods = [
        p for p in failing_pods if "ImagePullBackOff" in p.get("status", "") or "ErrImagePull" in p.get("reason", "")
    ]
    pending_pods = [p for p in failing_pods if "Pending" in p.get("status", "")]
    evicted_pods = [p for p in failing_pods if "Evicted" in p.get("reason", "")]

    if oom_pods:
        issues.append(
            {
                "type": "app",
                "severity": "HIGH",
                "category": "memory",
                "root_cause": f"Memory limit exceeded — {len(oom_pods)} pods OOMKilled",
                "affected_nodes": [],
                "affected_pods": oom_pods,
                "pod_count": len(oom_pods),
                "evidence": "OOMKilled events detected",
                "confidence": 0.92,
                "causality": "memory_limit_exceeded → oom_kill → pod_restart",
            }
        )
        results["causality_chain"].append("MemoryLimit → OOMKill")

    if imagepull_pods:
        issues.append(
            {
                "type": "app",
                "severity": "HIGH",
                "category": "image",
                "root_cause": f"Image pull failure — {len(imagepull_pods)} pods affected",
                "affected_nodes": [],
                "affected_pods": imagepull_pods,
                "pod_count": len(imagepull_pods),
                "evidence": "ImagePullBackOff/ErrImagePull status detected",
                "confidence": 0.88,
                "causality": "image_registry_issue → pull_failure → pod_unavailable",
            }
        )
        results["causality_chain"].append("ImageRegistry → PullFailure")

    if crashloop_pods:
        issues.append(
            {
                "type": "app",
                "severity": "MEDIUM",
                "category": "application",
                "root_cause": f"Application crash loop — {len(crashloop_pods)} pods affected",
                "affected_nodes": [],
                "affected_pods": crashloop_pods,
                "pod_count": len(crashloop_pods),
                "evidence": "CrashLoopBackOff status detected",
                "confidence": 0.85,
                "causality": "application_error → container_crash → restart_loop",
            }
        )
        results["causality_chain"].append("ApplicationError → CrashLoop")

    if pending_pods:
        issues.append(
            {
                "type": "infra",
                "severity": "MEDIUM",
                "category": "scheduling",
                "root_cause": f"Pod scheduling failure — {len(pending_pods)} pods pending",
                "affected_nodes": [],
                "affected_pods": pending_pods,
                "pod_count": len(pending_pods),
                "evidence": "Pods stuck in Pending state",
                "confidence": 0.80,
                "causality": "resource_constraint → unschedulable → pod_pending",
            }
        )
        results["causality_chain"].append("ResourceConstraint → Unschedulable")

    if evicted_pods:
        issues.append(
            {
                "type": "infra",
                "severity": "HIGH",
                "category": "eviction",
                "root_cause": f"Pod eviction — {len(evicted_pods)} pods evicted",
                "affected_nodes": [],
                "affected_pods": evicted_pods,
                "pod_count": len(evicted_pods),
                "evidence": "Pods in Evicted state",
                "confidence": 0.90,
                "causality": "resource_pressure → pod_eviction → service_degradation",
            }
        )
        results["causality_chain"].append("ResourcePressure → PodEviction")

    # 4. Deployment correlation (HIGH priority)
    deployment_data = facts.get("deployment_correlation", {})
    if deployment_data.get("recent_deployment"):
        rd = deployment_data["recent_deployment"]
        if rd.get("ready", "0/0") != rd.get("up_to_date", "0"):
            issues.append(
                {
                    "type": "deployment",
                    "severity": "HIGH",
                    "category": "rollout",
                    "root_cause": f"Deployment rollout failure — {rd.get('deployment', 'unknown')}",
                    "affected_nodes": [],
                    "affected_pods": [],
                    "deployment": rd.get("deployment"),
                    "namespace": rd.get("namespace"),
                    "ready_status": rd.get("ready"),
                    "pod_count": 0,
                    "evidence": f"Deployment not ready: {rd.get('ready')}",
                    "confidence": 0.93,
                    "causality": "deployment_change → pod_restart → service_interruption",
                }
            )
            results["causality_chain"].append("DeploymentChange → PodRestart")

    # 5. Select PRIMARY root cause — fully deterministic three-key sort
    if issues:
        issues.sort(
            key=lambda x: (
                _SEVERITY_ORDER.get(x["severity"], 0),
                x.get("confidence", 0.0),
                _CATEGORY_ORDER.get(x.get("category", ""), 0),
            ),
            reverse=True,
        )

        primary_issue = issues[0]
        results["primary_root_cause"] = primary_issue
        results["confidence"] = primary_issue.get("confidence", 0.0)

        results["evidence_summary"] = {
            "total_issues": len(issues),
            "critical_issues": len([i for i in issues if i["severity"] == "CRITICAL"]),
            "high_issues": len([i for i in issues if i["severity"] == "HIGH"]),
            "medium_issues": len([i for i in issues if i["severity"] == "MEDIUM"]),
            "affected_pods_total": sum(i.get("pod_count", len(i.get("affected_pods", []))) for i in issues),
            "affected_nodes_total": (len(set().union(*[i.get("affected_nodes", []) for i in issues])) if issues else 0),
            "causality_chain": results["causality_chain"],
        }

    results["all_issues"] = issues

    # Phase2: Causal Intelligence
    # Build weighted causal graph from facts, score nodes, find true root cause.
    # This handles cascading failures that Phase 1 pattern matching misses.
    # e.g. Deployment → latency → retries → CPU spike → OOM
    #      Phase 1 reports: "OOMKilled"
    #      Phase 2 reports: "Deployment regression caused resource amplification"
    try:
        causal_result = _cg.analyze(facts, top_n=5)
        results["causal_analysis"] = causal_result

        # If causal graph found a root cause, use it as primary
        # (it's score-based, not just severity-based, so it catches cascades)
        causal_primary = causal_result.get("primary_root_cause")
        if causal_primary and causal_primary.get("final_score", 0) > 0:
            # Map causal root cause back to Phase 1 issue format
            results["primary_root_cause"] = {
                "type": causal_primary.get("type", "causal"),
                "severity": causal_primary.get("severity", "HIGH"),
                "category": causal_primary.get("metadata", {}).get("category", causal_primary.get("type", "")),
                "root_cause": causal_primary.get("label", ""),
                "evidence": causal_primary.get("evidence", ""),
                "confidence": causal_primary.get("confidence", 0.0),
                "causal_score": causal_primary.get("final_score", 0.0),
                "upstream_ratio": causal_primary.get("upstream_ratio", 0.0),
                "causality": " → ".join(causal_result.get("causality_chains", [""])[0].split(" → ")[:3])
                if causal_result.get("causality_chains")
                else "",
                "scoring_method": "causal_graph",
                "affected_pods": [],
                "affected_nodes": [],
                "pod_count": causal_result.get("blast_radius", {}).get("count", 0),
            }
            results["confidence"] = causal_primary.get("confidence", 0.0)
            results["causality_chain"] = causal_result.get("causality_chains", results["causality_chain"])
            results["blast_radius"] = causal_result.get("blast_radius", {})

    except Exception:
        # Causal analysis failed — Phase 1 result stands
        results["causal_analysis"] = {"error": "causal analysis unavailable"}

    return results


def select_primary_root_cause(deterministic_rca: Dict) -> Dict:
    """Select single primary root cause — uses causal graph result if available,
    falls back to pattern-sorted result."""
    primary = deterministic_rca.get("primary_root_cause")
    if primary:
        return primary
    return {
        "root_cause": "No issues detected",
        "severity": "INFO",
        "confidence": 1.0,
        "evidence": "System appears healthy",
        "scoring_method": "none",
    }


def build_causality_graph(facts: Dict, deterministic_rca: Dict) -> Dict:
    """Build causality graph for root cause tracing.
    Uses causal_graph result if available, falls back to simple graph."""

    # Prefer causal graph from Phase 2
    causal = deterministic_rca.get("causal_analysis", {})
    if causal.get("graph"):
        return causal["graph"]

    # Fallback: simple graph from Phase 1
    graph = {
        "nodes": [],
        "edges": [],
        "root_cause": (deterministic_rca.get("primary_root_cause") or {}).get("root_cause", "Unknown"),
    }

    primary_issue = deterministic_rca.get("primary_root_cause")
    if not primary_issue:
        return graph

    # Root cause node
    graph["nodes"].append(
        {
            "id": "root_cause",
            "type": primary_issue.get("category", "unknown"),
            "label": primary_issue.get("root_cause", "Unknown"),
            "severity": primary_issue.get("severity", "UNKNOWN"),
            "confidence": primary_issue.get("confidence", 0.0),
        }
    )

    # Affected nodes
    for node in primary_issue.get("affected_nodes", []):
        nid = f"node_{node}"
        graph["nodes"].append({"id": nid, "type": "node", "label": node, "affected": True})
        graph["edges"].append({"from": "root_cause", "to": nid, "relationship": "affects"})

    # Affected pods
    for pod in primary_issue.get("affected_pods", []):
        pod_name = pod.get("pod", "unknown")
        pid = f"pod_{pod_name.replace('/', '_')}"
        graph["nodes"].append(
            {
                "id": pid,
                "type": "pod",
                "label": f"{pod_name} ({pod.get('namespace', 'unknown')})",
                "status": pod.get("status", "Unknown"),
                "restarts": pod.get("restarts", 0),
            }
        )
        graph["edges"].append({"from": "root_cause", "to": pid, "relationship": "causes"})

    return graph


# Severity/ Category Inference (for incident store)


def infer_severity(facts: Dict) -> str:
    """Deterministic severity from facts."""
    if facts.get("disk_pressure_nodes") or facts.get("evictions_detected"):
        return "Critical"
    pods = facts.get("failing_resources") or facts.get("failing_pods") or []
    if any(p.get("status") in ("OOMKilled", "CrashLoopBackOff") for p in pods):
        return "High"
    if facts.get("mount_failures_detected") or facts.get("pvc_node_affinity_conflict"):
        return "High"
    if pods or facts.get("pvc_pending"):
        return "Medium"
    return "Low"


def infer_category(facts: Dict) -> str:
    """Deterministic category from facts."""
    if facts.get("disk_pressure_nodes") or facts.get("evictions_detected") or facts.get("pvc_pending"):
        return "Storage"
    if facts.get("mount_failures_detected") or facts.get("pvc_node_affinity_conflict"):
        return "Storage"
    pods = facts.get("failing_resources") or facts.get("failing_pods") or []
    statuses = {p.get("status", "") for p in pods}
    if statuses & {"OOMKilled"}:
        return "Resource"
    if statuses & {"CrashLoopBackOff", "Error"}:
        return "CrashLoop"
    if statuses & {"ImagePullBackOff", "ErrImagePull"}:
        return "ImagePull"
    if statuses & {"Pending", "ContainerCreating"}:
        return "Scheduling"
    return "General"
