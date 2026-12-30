"""Architecture validation engine."""

from __future__ import annotations

from typing import Any, Dict, List


def _finding(
    severity: str, category: str, title: str, detail: str, recommendation: str, node_id: str = ""
) -> Dict[str, str]:
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
        "node_id": node_id,
    }


def validate(graph: Dict[str, Any]) -> Dict[str, Any]:
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    metadata = graph.get("metadata") or {}
    platform = str(metadata.get("platform") or "").lower()
    findings: List[Dict[str, str]] = []

    app_nodes = [n for n in nodes if n.get("category") == "app" or n.get("type") in ("deployment", "statefulset")]
    data_nodes = [
        n for n in nodes if n.get("category") in ("data", "messaging") or n.get("type") in ("statefulset", "database")
    ]
    obs_nodes = [n for n in nodes if n.get("category") == "observability"]
    security_nodes = [n for n in nodes if n.get("category") == "security"]
    network_policy = any(n.get("type") == "network-policy" for n in nodes)
    hpa = any(n.get("type") in ("horizontalpodautoscaler", "hpa") for n in nodes)
    pdb = any(n.get("type") in ("poddisruptionbudget", "pdb") for n in nodes)
    backup = any("backup" in (n.get("label", "") + " " + str(n.get("metadata", {}))).lower() for n in nodes)
    dr = any("dr" in str(n.get("metadata", {})).lower() or "disaster" in n.get("label", "").lower() for n in nodes)

    if not app_nodes:
        findings.append(
            _finding(
                "high",
                "architecture",
                "No application workload modeled",
                "The graph has no app workload nodes.",
                "Add Deployments, StatefulSets, Jobs, or platform services.",
            )
        )
    for n in app_nodes:
        replicas = n.get("metadata", {}).get("replicas")
        if replicas in (None, "", 1) and n.get("type") in ("deployment", "platform"):
            findings.append(
                _finding(
                    "medium",
                    "availability",
                    "Potential SPOF workload",
                    f"{n.get('label')} does not declare multiple replicas.",
                    "Use at least two replicas and topology spread constraints for production.",
                    n.get("id", ""),
                )
            )
    if data_nodes and not backup:
        findings.append(
            _finding(
                "high",
                "resilience",
                "Missing backup architecture",
                "Stateful data services are present but no backup component is modeled.",
                "Add scheduled backups, retention policy, restore testing, and off-cluster storage.",
            )
        )
    if data_nodes and not dr:
        findings.append(
            _finding(
                "medium",
                "resilience",
                "Missing disaster recovery posture",
                "Stateful services do not show DR replication or restore flow.",
                "Document RPO/RTO, cross-zone replication, and disaster recovery runbooks.",
            )
        )
    if app_nodes and not hpa:
        findings.append(
            _finding(
                "medium",
                "scaling",
                "Missing HPA/KEDA",
                "No autoscaling control is modeled.",
                "Add HPA/KEDA with resource or event-driven scaling signals.",
            )
        )
    if app_nodes and not pdb:
        findings.append(
            _finding(
                "medium",
                "availability",
                "Missing PodDisruptionBudget",
                "No PDB is modeled for app workloads.",
                "Add PDBs for voluntary disruption protection.",
            )
        )
    if not obs_nodes:
        findings.append(
            _finding(
                "high",
                "observability",
                "Missing monitoring and telemetry",
                "No observability component is modeled.",
                "Add OpenTelemetry, metrics, logging, tracing, dashboards, and alerts.",
            )
        )
    if not security_nodes:
        findings.append(
            _finding(
                "high",
                "security",
                "Missing security controls",
                "No IAM/RBAC/secrets/network policy controls are modeled.",
                "Add IAM/RBAC, network policies, secret management, certs, and image scanning.",
            )
        )
    if app_nodes and not network_policy:
        findings.append(
            _finding(
                "medium",
                "security",
                "Missing NetworkPolicy",
                "Application workloads have no network segmentation node.",
                "Add default-deny ingress/egress and explicit app-to-data policies.",
            )
        )
    if platform == "openshift":
        has_route = any(n.get("type") == "route" for n in nodes)
        has_scc = any("scc" in n.get("label", "").lower() or n.get("type") == "security-context" for n in nodes)
        has_operator = any("operator" in n.get("type", "") or "operator" in n.get("label", "").lower() for n in nodes)
        if not has_route:
            findings.append(
                _finding(
                    "medium",
                    "openshift",
                    "Missing OpenShift Route",
                    "OpenShift architecture has no Route edge for north-south traffic.",
                    "Model Route TLS termination and service target.",
                )
            )
        if not has_scc:
            findings.append(
                _finding(
                    "high",
                    "openshift",
                    "Missing restricted SCC consideration",
                    "OpenShift compatibility requires random UID and restricted SCC design.",
                    "Add restricted SCC compatibility, root-group writable paths, and non-root containers.",
                )
            )
        if not has_operator:
            findings.append(
                _finding(
                    "medium",
                    "openshift",
                    "Operator lifecycle not modeled",
                    "OpenShift workloads commonly depend on Operators for databases and platform services.",
                    "Add relevant Operators and ownership boundaries.",
                )
            )
    if (
        any(n.get("type") in ("alb", "cloud-load-balancer", "application-gateway", "ingress") for n in nodes)
        and len([n for n in nodes if n.get("category") == "network"]) < 2
    ):
        findings.append(
            _finding(
                "low",
                "cost",
                "Potential load balancer overuse",
                "Only a small number of network services are modeled around a load balancer.",
                "Consolidate ingress where possible and review cloud load balancer charges.",
            )
        )

    severity_points = {"critical": 24, "high": 16, "medium": 8, "low": 3, "info": 1}
    score = 100 - sum(severity_points.get(f["severity"], 1) for f in findings)
    score = max(0, min(100, score))
    recommendations = [f["recommendation"] for f in findings[:8]]
    return {
        "score": score,
        "findings": findings,
        "recommendations": recommendations,
        "summary": f"{len(findings)} finding(s), architecture readiness score {score}/100.",
        "openShiftCompatible": platform != "openshift"
        or not any(f["category"] == "openshift" and f["severity"] in ("critical", "high") for f in findings),
    }
