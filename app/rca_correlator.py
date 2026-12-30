"""
rca_correlator.py — Signal correlation helpers.

Correlates metrics, traces, synthetic probes, and cross-signal data
with RCA results. No LLM. No network calls. Pure functions.

Extracted from agent.py to isolate correlation logic from
intent routing and LLM orchestration.
"""

from typing import Dict, List


def correlate_trace_to_pod(trace: Dict, pod_name: str) -> bool:
    """Check if trace is relevant to specific pod."""
    if not trace or not pod_name:
        return False
    root_service = trace.get("root_service", "")
    if pod_name in root_service:
        return True
    for span in trace.get("spans", []):
        if pod_name in span.get("service", "") or pod_name in span.get("operation", ""):
            return True
    return False


def detect_node_hotspots(metrics: Dict) -> List[str]:
    """Detect nodes with resource hotspots."""
    hotspots = []
    for node, cpu in metrics.get("node_cpu_percent", {}).items():
        if isinstance(cpu, (int, float)) and cpu > 85:
            hotspots.append(f"{node}:CPU-{cpu}%")
    for node, memory in metrics.get("node_memory_percent", {}).items():
        if isinstance(memory, (int, float)) and memory > 85:
            hotspots.append(f"{node}:Memory-{memory}%")
    return hotspots


def correlate_metrics_to_rcas(facts: Dict, metrics: Dict) -> Dict:
    """Correlate Prometheus metrics with RCA patterns."""
    if not facts or not metrics:
        return facts
    hotspots = detect_node_hotspots(metrics)
    if hotspots:
        facts["hotspot_nodes"] = hotspots
    failing_pods = facts.get("failing_pods", [])
    if failing_pods:
        for pod in failing_pods:
            pod_node = pod.get("node", "")
            for hotspot in hotspots:
                if pod_node in hotspot and "CPU" in hotspot:
                    pod["cpu_pressure"] = True
                if pod_node in hotspot and "Memory" in hotspot:
                    pod["memory_pressure"] = True
    return facts


def correlate_synthetic_to_services(facts: Dict, synthetic_data: Dict) -> Dict:
    """Correlate synthetic monitoring failures with services."""
    if not facts or not synthetic_data:
        return facts
    failing_probes = synthetic_data.get("failing_probes", [])
    if not failing_probes:
        return facts
    failed_services = []
    for probe in failing_probes:
        url = probe.get("url", "")
        if "://" in url:
            service = url.split("://")[1].split("/")[0]
            failed_services.append(service)
    if failed_services:
        facts["synthetic_failures"] = {
            "failed_services": failed_services,
            "probe_count": len(failing_probes),
        }
    return facts


def enrich_facts_with_rca(facts: Dict) -> Dict:
    """
    Enrich facts with deterministic RCA analysis.
    Uses rca_core for computation, rca_engine for remediation.
    """
    from rca_core import compute_deterministic_rca, select_primary_root_cause, build_causality_graph
    from rca_engine import derive_remediation_action
    from dependency_graph import compute_blast_radius

    deterministic_rca = compute_deterministic_rca(facts)
    primary_root_cause = select_primary_root_cause(deterministic_rca)
    causality_graph = build_causality_graph(facts, deterministic_rca)

    facts["deterministic_rca"] = deterministic_rca
    facts["primary_root_cause"] = primary_root_cause
    facts["causality_graph"] = causality_graph

    # Blast radius
    failing_pods = facts.get("pods", {}).get("failing_pods", [])
    if failing_pods:
        try:
            blast = compute_blast_radius(failing_pods)
            facts["blast_radius"] = blast
        except Exception:
            facts["blast_radius"] = {"affected_nodes": [], "affected_services": [], "risk_level": "unknown"}

    # Deployment correlation
    deployment_correlation = facts.get("deployment_correlation", {})
    if deployment_correlation:
        facts["deployment_correlation"] = deployment_correlation

    # Remediation actions
    remediation_actions = []
    for issue in deterministic_rca.get("all_issues", []):
        affected = issue.get("affected_pods", [])
        action = derive_remediation_action(
            {
                "deterministic_rca": issue.get("root_cause", ""),
                "rca_confidence": issue.get("confidence", 0.0),
                "pod": affected[0].get("pod", "unknown") if affected else "unknown",
                "namespace": affected[0].get("namespace", "unknown") if affected else "unknown",
                "memory_usage": None,
            }
        )
        remediation_actions.append(
            {
                "issue_type": issue.get("type"),
                "severity": issue.get("severity"),
                "root_cause": issue.get("root_cause"),
                "confidence": issue.get("confidence"),
                "action": action["action"],
                "reason": action["reason"],
                "automation_safe": action["automation_safe"],
                "affected_components": (
                    issue.get("affected_nodes", []) + [p.get("pod", "") for p in issue.get("affected_pods", [])]
                ),
            }
        )
    facts["remediation_actions"] = remediation_actions

    return facts
