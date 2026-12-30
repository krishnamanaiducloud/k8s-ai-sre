"""
Cross-feature production maturity assessment.

This module does not execute heavy scans. It inspects the API surface, source
modules, UI coverage, auth gates, and known production controls so operators
can see which feature areas are truly production ready and which still need
hardening.
"""

from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set


MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ROOT = Path(__file__).resolve().parent
STATIC_INDEX = ROOT / "static" / "index.html"


@dataclass(frozen=True)
class FeatureSpec:
    id: str
    name: str
    category: str
    tier: str
    prefixes: tuple[str, ...]
    modules: tuple[str, ...] = ()
    ui_terms: tuple[str, ...] = ()
    expected_controls: tuple[str, ...] = ()
    critical: bool = False
    target: str = "mature"


FEATURES: tuple[FeatureSpec, ...] = (
    FeatureSpec(
        "rca_chat",
        "AI RCA Engine",
        "AI / RCA",
        "core",
        ("/api/chat", "/api/generate", "/api/rca/v2", "/analyze"),
        ("agent", "rca_engine", "rca_bridge"),
        ("ChatPage", "RCA Engine"),
        ("llm", "rag", "cache", "auth", "audit", "tests"),
        True,
        "autonomous RCA cockpit",
    ),
    FeatureSpec(
        "correlation",
        "Correlation & Decision Engine",
        "AI / RCA",
        "core",
        ("/api/correlation", "/api/decisions", "/api/signals"),
        ("correlation_engine", "correlation_v2", "decision_engine", "signal_bus"),
        ("CorrelationEnginePage",),
        ("persistence", "audit", "auth", "timeline", "explainability", "tests"),
        True,
        "deterministic multi-signal RCA",
    ),
    FeatureSpec(
        "cluster_health",
        "Cluster Health & Nodes",
        "Observability",
        "core",
        ("/api/cluster", "/api/nodes", "/api/k8s"),
        ("cluster_state", "k8s_resources", "kubectl_tool"),
        ("ClusterDashboardPage", "NodesPage"),
        ("cache", "kubernetes", "metrics", "events", "tests"),
        True,
        "fleet-scale cluster health",
    ),
    FeatureSpec(
        "topology",
        "Service Mesh Topology",
        "Observability",
        "core",
        ("/api/topology",),
        ("topology_engine", "trace_client", "service_mesh"),
        ("TopologyPage",),
        ("kubernetes", "prometheus", "timeseries", "rca", "ui", "tests"),
        True,
        "live service graph",
    ),
    FeatureSpec(
        "synthetic",
        "Postman-Grade Synthetic Monitoring",
        "Observability",
        "core",
        ("/api/synthetic", "/api/slo"),
        ("synthetic_monitor", "slo_engine"),
        ("SyntheticPage",),
        ("persistence", "scheduler", "assertions", "auth", "import_export", "slo", "tests"),
        True,
        "Postman plus SLO synthetic monitoring",
    ),
    FeatureSpec(
        "logs",
        "Log Analytics",
        "Observability",
        "standard",
        ("/api/loki", "/api/elastic", "/api/splunk"),
        ("loki_client", "elastic_client", "splunk_client"),
        ("LogsPage",),
        ("integrations", "search", "errors", "auth"),
        False,
        "multi-backend log investigation",
    ),
    FeatureSpec(
        "traces",
        "Distributed Tracing",
        "Observability",
        "standard",
        ("/api/traces",),
        ("trace_client",),
        ("TracesPage",),
        ("integrations", "latency", "errors", "topology"),
        False,
        "service trace bottleneck analysis",
    ),
    FeatureSpec(
        "anomalies",
        "Anomaly Detection",
        "Observability",
        "standard",
        ("/api/anomalies",),
        ("anomaly_detector",),
        ("AnomaliesPage",),
        ("scheduler", "prometheus", "persistence", "auth", "tests"),
        False,
        "behavioral anomaly detection",
    ),
    FeatureSpec(
        "events",
        "Event Stream",
        "Observability",
        "standard",
        ("/api/events",),
        ("event_stream",),
        ("EventStreamPage",),
        ("streaming", "watcher", "persistence", "auth", "tests"),
        False,
        "live event intelligence",
    ),
    FeatureSpec(
        "incidents_runbooks",
        "Incidents & Runbooks",
        "Operations",
        "core",
        ("/api/incidents", "/api/runbook"),
        ("incident_runbook", "incident_store", "runbook_executor"),
        ("IncidentRunbookPage", "Runbook"),
        ("persistence", "approval", "audit", "auth", "report", "tests"),
        True,
        "ITSM-grade incident lifecycle",
    ),
    FeatureSpec(
        "remediation",
        "Guarded Remediation",
        "Operations",
        "core",
        ("/api/remediation", "/api/playbook"),
        ("remediation", "remediation_playbook"),
        ("RemediationPage",),
        ("dry_run", "approval", "rollback", "auth", "audit", "tests"),
        True,
        "policy-gated safe automation",
    ),
    FeatureSpec(
        "maintenance",
        "Maintenance Windows",
        "Operations",
        "standard",
        ("/api/maintenance",),
        ("maintenance",),
        ("MaintenancePage",),
        ("persistence", "suppression", "auth", "audit"),
        False,
        "change-window aware alerting",
    ),
    FeatureSpec(
        "gitops",
        "GitOps & Reconcile",
        "Platform",
        "standard",
        ("/api/gitops", "/api/gitops-reconcile"),
        ("argocd_client", "gitops_reconcile"),
        ("GitOpsReconcilePage",),
        ("integrations", "drift", "webhook", "auth", "report"),
        False,
        "ArgoCD/Flux reconcile intelligence",
    ),
    FeatureSpec(
        "drift",
        "Drift Detection",
        "Platform",
        "standard",
        ("/api/drift",),
        ("drift_detector",),
        ("DriftPage",),
        ("baseline", "snapshot", "persistence", "auth", "report"),
        False,
        "GitOps drift governance",
    ),
    FeatureSpec(
        "multi_cluster",
        "Multi-Cluster Federation",
        "Platform",
        "core",
        ("/api/multi-cluster", "/api/remote-agent"),
        ("multi_cluster", "remote_agent"),
        ("MultiClusterPage",),
        ("credentials", "agents", "tenant", "auth", "audit", "tests"),
        True,
        "secure fleet federation",
    ),
    FeatureSpec(
        "capacity",
        "Capacity & Scaling",
        "Platform",
        "standard",
        ("/api/capacity", "/api/scaling", "/api/resources"),
        ("capacity_forecast", "predictive_scaling", "resource_estimation"),
        ("CapacityPlanningPage",),
        ("forecasting", "prometheus", "recommendations", "report", "tests"),
        False,
        "predictive capacity planner",
    ),
    FeatureSpec(
        "finops",
        "FinOps",
        "Platform",
        "standard",
        ("/api/finops",),
        ("finops",),
        ("FinOpsPage",),
        ("costs", "rightsizing", "forecasting", "report"),
        False,
        "cloud cost and waste intelligence",
    ),
    FeatureSpec(
        "mesh",
        "Service Mesh",
        "Platform",
        "standard",
        ("/api/mesh",),
        ("service_mesh",),
        ("ServiceMeshPage",),
        ("istio", "mtls", "traffic", "policy", "tests"),
        False,
        "Istio/Linkerd posture and config generation",
    ),
    FeatureSpec(
        "chaos",
        "Chaos Engineering",
        "Operations",
        "standard",
        ("/api/chaos",),
        ("chaos_engineering",),
        ("ChaosEngineeringPage",),
        ("dry_run", "blast_radius", "auth", "safety", "tests"),
        False,
        "safe resilience experiments",
    ),
    FeatureSpec(
        "security",
        "Image Security Scanning",
        "Security",
        "core",
        ("/api/security",),
        ("trivy_scanner", "scanner_integrations"),
        ("SecurityPage",),
        ("scanners", "credentials", "download", "auth", "report"),
        True,
        "enterprise scanner hub",
    ),
    FeatureSpec(
        "supply_chain",
        "Supply Chain Security",
        "Security",
        "core",
        ("/api/supply-chain",),
        ("supply_chain",),
        ("SupplyChainPage",),
        ("sbom", "signature", "eol", "auth", "report", "tests"),
        True,
        "SBOM/signature/vuln governance",
    ),
    FeatureSpec(
        "rbac",
        "RBAC Analyzer",
        "Security",
        "core",
        ("/api/rbac", "/api/rbac-attack"),
        ("rbac_analyzer", "rbac_attack_path"),
        ("RBACPage",),
        ("attack_path", "blast_radius", "auth", "report", "tests"),
        True,
        "identity attack-path analyzer",
    ),
    FeatureSpec(
        "netpol",
        "Network Policy",
        "Security",
        "core",
        ("/api/netpol",),
        ("network_policy",),
        ("NetPolPage",),
        ("topology", "coverage", "cve", "auth", "report", "tests"),
        True,
        "east-west exposure control",
    ),
    FeatureSpec(
        "compliance_policy",
        "Compliance & Policy",
        "Security",
        "standard",
        ("/api/compliance", "/api/policy"),
        ("compliance", "policy_engine"),
        ("CompliancePage", "Policy"),
        ("frameworks", "coverage", "exceptions", "auth", "report"),
        False,
        "continuous control posture",
    ),
    FeatureSpec(
        "insights",
        "AI Insights & Debugging",
        "AI / RCA",
        "standard",
        ("/api/insights",),
        ("insights_features", "insights_debug"),
        ("InsightsPage",),
        ("llm", "debug", "export", "auth", "tests"),
        False,
        "advanced SRE analyst workbench",
    ),
    FeatureSpec(
        "integrations",
        "Integrations Hub",
        "Platform",
        "standard",
        ("/api/integrations",),
        ("integrations_hub",),
        ("Integrations",),
        ("slack", "dispatch", "audit", "auth"),
        False,
        "notification and workflow hub",
    ),
    FeatureSpec(
        "executive",
        "Executive Reporting",
        "Governance",
        "standard",
        ("/api/executive",),
        ("executive_dashboard",),
        ("ExecutiveDashboardPage",),
        ("html", "trend", "report", "export"),
        False,
        "leadership-ready reporting",
    ),
    FeatureSpec(
        "mcp",
        "MCP Tool Server",
        "AI / RCA",
        "standard",
        ("/mcp",),
        ("mcp_server",),
        ("MCP",),
        ("tools", "auth", "resources"),
        False,
        "agent ecosystem interface",
    ),
    FeatureSpec(
        "vs_viz",
        "VirtualService Visualization",
        "Platform",
        "standard",
        ("/api/vs",),
        ("virtual_service_viz",),
        (),
        ("istio", "traffic", "kubernetes"),
        False,
        "Istio traffic graph and orphan detection",
    ),
    FeatureSpec(
        "gateway",
        "Gateway Analyzer",
        "Security",
        "standard",
        ("/api/gateway",),
        ("gateway_analyzer",),
        (),
        ("istio", "kubernetes", "report"),
        False,
        "Istio gateway config audit",
    ),
    FeatureSpec(
        "disruption_sim",
        "Pod Disruption Simulator",
        "Operations",
        "standard",
        ("/api/disruption",),
        ("pod_disruption_sim",),
        (),
        ("kubernetes", "blast_radius", "safety"),
        False,
        "node/zone failure blast radius",
    ),
    FeatureSpec(
        "quota_forecast",
        "Resource Quota Forecast",
        "Platform",
        "standard",
        ("/api/quota-forecast",),
        ("resource_quota_forecast",),
        (),
        ("kubernetes", "forecasting", "report"),
        False,
        "namespace quota breach prediction",
    ),
    FeatureSpec(
        "etcd",
        "etcd Health",
        "Observability",
        "standard",
        ("/api/etcd",),
        ("etcd_health",),
        (),
        ("kubernetes", "metrics", "report"),
        False,
        "etcd cluster health monitoring",
    ),
    FeatureSpec(
        "image_pull",
        "Image Pull Analyzer",
        "Observability",
        "standard",
        ("/api/image-pull",),
        ("image_pull_analyzer",),
        (),
        ("kubernetes", "events", "report"),
        False,
        "registry health and pull failures",
    ),
    FeatureSpec(
        "kernel_params",
        "Node Kernel Params",
        "Platform",
        "standard",
        ("/api/node-kernel",),
        ("node_kernel_params",),
        (),
        ("kubernetes", "report"),
        False,
        "sysctl and kernel tuning audit",
    ),
    FeatureSpec(
        "event_anomaly",
        "Event Anomaly Detection",
        "Observability",
        "standard",
        ("/api/event-anomaly",),
        ("event_anomaly_detector",),
        (),
        ("kubernetes", "events", "report"),
        False,
        "K8s event burst detection",
    ),
    FeatureSpec(
        "rollback",
        "Rollback Advisor",
        "Operations",
        "standard",
        ("/api/rollback",),
        ("rollback_advisor",),
        (),
        ("kubernetes", "report"),
        False,
        "failed rollout detection and rollback",
    ),
    FeatureSpec(
        "multi_container",
        "Multi-Container Debugger",
        "Observability",
        "standard",
        ("/api/multi-container",),
        ("multi_container_debugger",),
        (),
        ("kubernetes", "report"),
        False,
        "init/sidecar container triage",
    ),
    FeatureSpec(
        "cost_trend",
        "Cluster Cost Trend",
        "Platform",
        "standard",
        ("/api/cost-trend",),
        ("cluster_cost_trend",),
        (),
        ("costs", "persistence", "forecasting"),
        False,
        "historical cost tracking",
    ),
    FeatureSpec(
        "admission_wh",
        "Admission Webhook Latency",
        "Security",
        "standard",
        ("/api/admission-webhooks",),
        ("admission_webhook_latency",),
        (),
        ("kubernetes", "report"),
        False,
        "webhook config and risk audit",
    ),
    FeatureSpec(
        "psa",
        "Pod Security Admission",
        "Security",
        "standard",
        ("/api/psa",),
        ("pod_security_admission",),
        (),
        ("kubernetes", "policy", "report"),
        False,
        "PSA/PSS compliance scanner",
    ),
    FeatureSpec(
        "svc_deps",
        "Service Dependency Mapper",
        "Observability",
        "standard",
        ("/api/service-deps",),
        ("service_dependency_mapper",),
        (),
        ("kubernetes", "report"),
        False,
        "auto-discover service dependencies",
    ),
    FeatureSpec(
        "ephemeral_storage",
        "Ephemeral Storage Monitor",
        "Observability",
        "standard",
        ("/api/ephemeral-storage",),
        ("ephemeral_storage_monitor",),
        (),
        ("kubernetes", "report"),
        False,
        "ephemeral storage pressure tracking",
    ),
    FeatureSpec(
        "custom_metrics",
        "Custom Metrics Collector",
        "Observability",
        "standard",
        ("/api/custom-metrics",),
        ("custom_metrics_collector",),
        (),
        ("prometheus", "kubernetes"),
        False,
        "scrape annotation and ServiceMonitor audit",
    ),
    FeatureSpec(
        "blue_green",
        "Blue/Green Tracker",
        "Operations",
        "standard",
        ("/api/blue-green",),
        ("blue_green_tracker",),
        (),
        ("kubernetes", "report"),
        False,
        "blue/green and canary state detection",
    ),
    FeatureSpec(
        "leases",
        "Lease Monitor",
        "Observability",
        "standard",
        ("/api/leases",),
        ("lease_monitor",),
        (),
        ("kubernetes", "report"),
        False,
        "leader election health",
    ),
    FeatureSpec(
        "restarts",
        "Container Restart Analyzer",
        "Observability",
        "standard",
        ("/api/restarts",),
        ("container_restart_analyzer",),
        (),
        ("kubernetes", "report"),
        False,
        "OOM/CrashLoop/Error classification",
    ),
    FeatureSpec(
        "api_audit",
        "Kube API Audit",
        "Security",
        "standard",
        ("/api/api-audit",),
        ("kube_api_audit",),
        (),
        ("kubernetes", "auth", "report"),
        False,
        "suspicious API call analysis",
    ),
    FeatureSpec(
        "drain_planner",
        "Node Drain Planner",
        "Operations",
        "standard",
        ("/api/drain-plan",),
        ("node_drain_planner",),
        (),
        ("kubernetes", "safety", "report"),
        False,
        "safe drain planning with PDB awareness",
    ),
    FeatureSpec(
        "finalizers",
        "Finalizer Analyzer",
        "Operations",
        "standard",
        ("/api/finalizers",),
        ("finalizer_analyzer",),
        (),
        ("kubernetes", "report"),
        False,
        "stuck finalizer and deletion blocker detection",
    ),
    FeatureSpec(
        "hpa_sim",
        "HPA Simulator",
        "Platform",
        "standard",
        ("/api/hpa-sim",),
        ("horizontal_scaling_sim",),
        (),
        ("kubernetes", "forecasting"),
        False,
        "HPA what-if scaling simulator",
    ),
    FeatureSpec(
        "resource_churn",
        "Resource Version Tracker",
        "Observability",
        "standard",
        ("/api/resource-churn",),
        ("resource_version_tracker",),
        (),
        ("kubernetes", "report"),
        False,
        "rapid object update storm detection",
    ),
    FeatureSpec(
        "init_profiler",
        "Init Container Profiler",
        "Observability",
        "standard",
        ("/api/init-containers",),
        ("init_container_profiler",),
        (),
        ("kubernetes", "report"),
        False,
        "init container duration and failure profiling",
    ),
    FeatureSpec(
        "crd_health",
        "CRD Health Checker",
        "Platform",
        "standard",
        ("/api/crds",),
        ("crd_health_checker",),
        (),
        ("kubernetes", "report"),
        False,
        "CRD schema validation and orphan check",
    ),
    FeatureSpec(
        "net_diag",
        "Cluster Networking Diagnostics",
        "Observability",
        "standard",
        ("/api/networking",),
        ("cluster_networking_diag",),
        (),
        ("kubernetes", "report"),
        False,
        "CNI health, CIDR, CoreDNS checks",
    ),
    FeatureSpec(
        "runtime_class",
        "Runtime Class Analyzer",
        "Platform",
        "standard",
        ("/api/runtime-classes",),
        ("runtime_class_analyzer",),
        (),
        ("kubernetes", "report"),
        False,
        "container runtime class audit",
    ),
    FeatureSpec(
        "probes",
        "Probes Analyzer",
        "Observability",
        "standard",
        ("/api/probes",),
        ("probes_analyzer",),
        (),
        ("kubernetes", "report"),
        False,
        "missing/misconfigured probe detection",
    ),
    FeatureSpec(
        "events_timeline",
        "Cluster Events Timeline",
        "Observability",
        "standard",
        ("/api/events-timeline",),
        ("cluster_events_timeline",),
        (),
        ("kubernetes", "events", "search"),
        False,
        "unified filterable event timeline",
    ),
    FeatureSpec(
        "ns_lifecycle",
        "Namespace Lifecycle Auditor",
        "Governance",
        "standard",
        ("/api/ns-lifecycle",),
        ("namespace_lifecycle_auditor",),
        (),
        ("kubernetes", "report"),
        False,
        "stale/abandoned namespace detection",
    ),
    FeatureSpec(
        "secret_rotation",
        "Secret Rotation Tracker",
        "Security",
        "standard",
        ("/api/secret-rotation",),
        ("secret_rotation_tracker",),
        (),
        ("kubernetes", "report"),
        False,
        "unrotated secrets and expiring certs",
    ),
    FeatureSpec(
        "topology_spread",
        "Pod Topology Spread",
        "Platform",
        "standard",
        ("/api/topology-spread",),
        ("pod_topology_spread",),
        (),
        ("kubernetes", "report"),
        False,
        "zone imbalance and spread compliance",
    ),
    FeatureSpec(
        "storage_class",
        "Storage Class Analyzer",
        "Platform",
        "standard",
        ("/api/storage-classes",),
        ("storage_class_analyzer",),
        (),
        ("kubernetes", "report"),
        False,
        "provisioner and reclaim policy audit",
    ),
    FeatureSpec(
        "sa_audit",
        "Service Account Auditor",
        "Security",
        "standard",
        ("/api/sa-audit",),
        ("service_account_auditor",),
        (),
        ("kubernetes", "auth", "report"),
        False,
        "unused SA and privilege analysis",
    ),
    FeatureSpec(
        "viz_heatmap",
        "Pod Resource Heatmap",
        "Visualization",
        "standard",
        ("/api/viz/heatmap",),
        ("pod_resource_heatmap",),
        (),
        ("kubernetes", "ui"),
        False,
        "node×pod CPU/memory color grid",
    ),
    FeatureSpec(
        "viz_deploy_freq",
        "Deployment Frequency",
        "Visualization",
        "standard",
        ("/api/viz/deploy-frequency",),
        ("deployment_frequency_tracker",),
        (),
        ("kubernetes", "ui", "report"),
        False,
        "DORA deployment velocity chart",
    ),
    FeatureSpec(
        "viz_netflow",
        "Network Flow Graph",
        "Visualization",
        "standard",
        ("/api/viz/network-flow",),
        ("network_flow_visualizer",),
        (),
        ("kubernetes", "ui"),
        False,
        "pod-to-pod force-directed network graph",
    ),
    FeatureSpec(
        "viz_treemap",
        "Node Capacity Treemap",
        "Visualization",
        "standard",
        ("/api/viz/treemap",),
        ("node_capacity_treemap",),
        (),
        ("kubernetes", "ui"),
        False,
        "hierarchical node resource treemap",
    ),
    FeatureSpec(
        "viz_sparkline",
        "Error Rate Sparklines",
        "Visualization",
        "standard",
        ("/api/viz/sparklines",),
        ("error_rate_sparkline",),
        (),
        ("kubernetes", "events", "ui"),
        False,
        "per-namespace inline error trends",
    ),
    FeatureSpec(
        "viz_sunburst",
        "Cost Sunburst",
        "Visualization",
        "standard",
        ("/api/viz/cost-sunburst",),
        ("namespace_cost_sunburst",),
        (),
        ("costs", "ui"),
        False,
        "hierarchical namespace cost rings",
    ),
    FeatureSpec(
        "viz_sankey",
        "Pod Lifecycle Sankey",
        "Visualization",
        "standard",
        ("/api/viz/sankey",),
        ("pod_lifecycle_sankey",),
        (),
        ("kubernetes", "ui"),
        False,
        "pod state transition flow diagram",
    ),
    FeatureSpec(
        "viz_radar",
        "Cluster Health Radar",
        "Visualization",
        "standard",
        ("/api/viz/radar",),
        ("cluster_health_radar",),
        (),
        ("kubernetes", "ui"),
        False,
        "8-dimension health radar chart",
    ),
    FeatureSpec(
        "viz_chord",
        "Traffic Flow Chord",
        "Visualization",
        "standard",
        ("/api/viz/chord",),
        ("traffic_flow_chord",),
        (),
        ("kubernetes", "ui"),
        False,
        "namespace-to-namespace chord diagram",
    ),
    FeatureSpec(
        "viz_burn_rate",
        "Error Budget Burn Rate",
        "Visualization",
        "standard",
        ("/api/viz/burn-rate",),
        ("incident_burn_rate",),
        (),
        ("slo", "ui"),
        False,
        "SLO budget consumption gauge + trend",
    ),
    FeatureSpec(
        "viz_pressure",
        "Node Pressure Timeline",
        "Visualization",
        "standard",
        ("/api/viz/node-pressure",),
        ("node_pressure_timeline",),
        (),
        ("kubernetes", "ui"),
        False,
        "DiskPressure/MemoryPressure Gantt chart",
    ),
    FeatureSpec(
        "viz_rbac_sun",
        "RBAC Sunburst",
        "Visualization",
        "standard",
        ("/api/viz/rbac-sunburst",),
        ("rbac_permission_sunburst",),
        (),
        ("kubernetes", "auth", "ui"),
        False,
        "Subject→Role→Resource hierarchy rings",
    ),
    FeatureSpec(
        "viz_waterfall",
        "Scheduling Waterfall",
        "Visualization",
        "standard",
        ("/api/viz/waterfall",),
        ("pod_scheduling_waterfall",),
        (),
        ("kubernetes", "ui"),
        False,
        "pod startup phase breakdown chart",
    ),
    FeatureSpec(
        "viz_config_drift",
        "Config Drift Timeline",
        "Visualization",
        "standard",
        ("/api/viz/config-drift",),
        ("config_drift_timeline",),
        (),
        ("kubernetes", "ui"),
        False,
        "ConfigMap/Secret change timeline",
    ),
    FeatureSpec(
        "viz_cluster_cmp",
        "Cluster Comparison Radar",
        "Visualization",
        "standard",
        ("/api/viz/cluster-radar",),
        ("cluster_comparison_radar",),
        (),
        ("kubernetes", "ui"),
        False,
        "multi-dataset overlay radar",
    ),
    FeatureSpec(
        "viz_scaling",
        "Scaling Timeline",
        "Visualization",
        "standard",
        ("/api/viz/scaling-timeline",),
        ("workload_scaling_timeline",),
        (),
        ("kubernetes", "ui"),
        False,
        "HPA scaling step-line chart",
    ),
    FeatureSpec(
        "viz_dns",
        "DNS Flow Graph",
        "Visualization",
        "standard",
        ("/api/viz/dns-flow",),
        ("dns_query_flow",),
        (),
        ("kubernetes", "ui"),
        False,
        "CoreDNS resolution flow diagram",
    ),
    FeatureSpec(
        "viz_certs",
        "Certificate Expiry Timeline",
        "Visualization",
        "standard",
        ("/api/viz/cert-expiry",),
        ("certificate_expiry_timeline",),
        (),
        ("kubernetes", "ui"),
        False,
        "TLS cert countdown horizontal bar",
    ),
    FeatureSpec(
        "viz_api_lat",
        "API Latency Histogram",
        "Visualization",
        "standard",
        ("/api/viz/api-latency",),
        ("api_server_latency_histogram",),
        (),
        ("kubernetes", "ui"),
        False,
        "kube-apiserver response distribution",
    ),
    FeatureSpec(
        "viz_gauges",
        "Resource Gauges",
        "Visualization",
        "standard",
        ("/api/viz/gauges",),
        ("resource_utilization_gauge",),
        (),
        ("kubernetes", "ui"),
        False,
        "CPU/Memory/Pod donut gauges",
    ),
    FeatureSpec(
        "viz_gantt",
        "Deployment Gantt",
        "Visualization",
        "standard",
        ("/api/viz/gantt",),
        ("deployment_timeline_gantt",),
        (),
        ("kubernetes", "ui"),
        False,
        "rollout timeline Gantt chart",
    ),
    FeatureSpec(
        "viz_calendar",
        "SLA Breach Calendar",
        "Visualization",
        "standard",
        ("/api/viz/sla-calendar",),
        ("sla_breach_calendar",),
        (),
        ("events", "ui"),
        False,
        "daily incident intensity heatmap",
    ),
    FeatureSpec(
        "viz_alert_matrix",
        "Alert Correlation Matrix",
        "Visualization",
        "standard",
        ("/api/viz/alert-matrix",),
        ("alert_correlation_matrix",),
        (),
        ("events", "ui"),
        False,
        "alert co-occurrence heatmap",
    ),
    FeatureSpec(
        "viz_images",
        "Container Image Graph",
        "Visualization",
        "standard",
        ("/api/viz/image-graph",),
        ("container_image_graph",),
        (),
        ("kubernetes", "ui"),
        False,
        "registry→repo→tag tree graph",
    ),
    FeatureSpec(
        "viz_force",
        "Workload Force Graph",
        "Visualization",
        "standard",
        ("/api/viz/force-graph",),
        ("workload_dependency_force_graph",),
        (),
        ("kubernetes", "ui"),
        False,
        "D3 force-directed dependency graph",
    ),
    FeatureSpec(
        "viz_donut",
        "Namespace Donut Charts",
        "Visualization",
        "standard",
        ("/api/viz/donut",),
        ("namespace_resource_donut",),
        (),
        ("kubernetes", "ui"),
        False,
        "CPU/Memory/Pod allocation rings",
    ),
    FeatureSpec(
        "viz_bubble",
        "Replica Bubble Chart",
        "Visualization",
        "standard",
        ("/api/viz/bubble",),
        ("replica_distribution_bubble",),
        (),
        ("kubernetes", "ui"),
        False,
        "workload sizing scatter plot",
    ),
    FeatureSpec(
        "viz_pv_bar",
        "PV Stacked Bar",
        "Visualization",
        "standard",
        ("/api/viz/pv-bar",),
        ("pv_capacity_stacked_bar",),
        (),
        ("kubernetes", "ui"),
        False,
        "storage allocation stacked bars",
    ),
    FeatureSpec(
        "viz_flamegraph",
        "Resource Flamegraph",
        "Visualization",
        "standard",
        ("/api/viz/flamegraph",),
        ("resource_flamegraph",),
        (),
        ("kubernetes", "ui"),
        False,
        "hierarchical CPU/mem consumption flame graph",
    ),
    FeatureSpec(
        "viz_waffle",
        "Pod Status Waffle",
        "Visualization",
        "standard",
        ("/api/viz/waffle",),
        ("pod_status_waffle",),
        (),
        ("kubernetes", "ui"),
        False,
        "proportional pod status grid chart",
    ),
    FeatureSpec(
        "viz_ridgeline",
        "Latency Ridgeline",
        "Visualization",
        "standard",
        ("/api/viz/ridgeline",),
        ("latency_ridgeline",),
        (),
        ("kubernetes", "ui"),
        False,
        "overlapping latency density curves",
    ),
    FeatureSpec(
        "viz_parallel",
        "Parallel Coordinates",
        "Visualization",
        "standard",
        ("/api/viz/parallel-coords",),
        ("resource_parallel_coordinates",),
        (),
        ("kubernetes", "ui"),
        False,
        "multi-dim workload comparison plot",
    ),
    FeatureSpec(
        "viz_stream",
        "Event Stream Graph",
        "Visualization",
        "standard",
        ("/api/viz/stream",),
        ("event_stream_graph",),
        (),
        ("events", "ui"),
        False,
        "temporal volume ThemeRiver flow",
    ),
    FeatureSpec(
        "viz_hexbin",
        "Request Rate Hexbin",
        "Visualization",
        "standard",
        ("/api/viz/hexbin",),
        ("request_rate_hexbin",),
        (),
        ("kubernetes", "ui"),
        False,
        "CPU vs restarts density scatter",
    ),
    FeatureSpec(
        "viz_radial",
        "Radial Activity Chart",
        "Visualization",
        "standard",
        ("/api/viz/radial",),
        ("radial_bar_activity",),
        (),
        ("events", "ui"),
        False,
        "24h polar bar activity pattern",
    ),
    FeatureSpec(
        "viz_adj_matrix",
        "Node Adjacency Matrix",
        "Visualization",
        "standard",
        ("/api/viz/node-matrix",),
        ("node_network_matrix",),
        (),
        ("kubernetes", "ui"),
        False,
        "node-to-node communication density grid",
    ),
    FeatureSpec(
        "viz_lollipop",
        "Compliance Lollipop",
        "Visualization",
        "standard",
        ("/api/viz/lollipop",),
        ("compliance_lollipop",),
        (),
        ("kubernetes", "ui"),
        False,
        "namespace compliance ranked dot plot",
    ),
    FeatureSpec(
        "viz_violin",
        "Pod Age Violin",
        "Visualization",
        "standard",
        ("/api/viz/violin",),
        ("pod_age_distribution",),
        (),
        ("kubernetes", "ui"),
        False,
        "per-namespace age distribution violin",
    ),
    FeatureSpec(
        "viz_circle_pack",
        "Namespace Circle Pack",
        "Visualization",
        "standard",
        ("/api/viz/circle-pack",),
        ("namespace_topology_map",),
        (),
        ("kubernetes", "ui"),
        False,
        "zoomable nested circle layout",
    ),
    FeatureSpec(
        "viz_marimekko",
        "Cost Marimekko",
        "Visualization",
        "standard",
        ("/api/viz/marimekko",),
        ("cost_allocation_marimekko",),
        (),
        ("costs", "ui"),
        False,
        "2D proportional cost allocation mosaic",
    ),
    FeatureSpec(
        "viz_globe",
        "Ingress Traffic Globe",
        "Visualization",
        "standard",
        ("/api/viz/globe",),
        ("ingress_traffic_globe",),
        (),
        ("kubernetes", "ui"),
        False,
        "3D geographic traffic entry visualization",
    ),
    FeatureSpec(
        "viz_dag",
        "Change Impact DAG",
        "Visualization",
        "standard",
        ("/api/viz/dag",),
        ("change_impact_dag",),
        (),
        ("kubernetes", "ui"),
        False,
        "blast radius directed acyclic graph",
    ),
    FeatureSpec(
        "causal_ai",
        "Causal AI Engine",
        "Intelligence",
        "advanced",
        ("/api/ai/causal",),
        ("davis_ai_engine",),
        (),
        ("ai", "rca", "correlation"),
        True,
        "Davis-class multi-signal causal root cause analysis",
    ),
    FeatureSpec(
        "predictive_scale",
        "Predictive Scaler",
        "Intelligence",
        "advanced",
        ("/api/ai/predictive-scaler",),
        ("predictive_scaler",),
        (),
        ("ai", "scaling", "forecast"),
        True,
        "ML-based workload forecasting and proactive scaling",
    ),
    FeatureSpec(
        "auto_remediation",
        "Auto-Remediation Engine",
        "Intelligence",
        "advanced",
        ("/api/ai/remediation",),
        ("auto_remediation_engine",),
        (),
        ("ai", "remediation", "playbook"),
        True,
        "self-healing with approval workflows and blast radius estimation",
    ),
    FeatureSpec(
        "golden_signals",
        "Golden Signal Correlator",
        "Intelligence",
        "advanced",
        ("/api/ai/golden-signals",),
        ("golden_signal_correlator",),
        (),
        ("ai", "correlation", "signals"),
        True,
        "4 golden signals cross-correlation with composite health",
    ),
    FeatureSpec(
        "smart_baselines",
        "Smart Baseline Engine",
        "Intelligence",
        "advanced",
        ("/api/ai/baseline",),
        ("smart_baseline",),
        (),
        ("ai", "anomaly", "baseline"),
        True,
        "dynamic baselining with seasonal decomposition and drift detection",
    ),
    FeatureSpec(
        "alert_reduction",
        "Intelligent Alert Reducer",
        "Intelligence",
        "advanced",
        ("/api/ai/alerts",),
        ("intelligent_alert_reducer",),
        (),
        ("ai", "alerts", "dedup"),
        True,
        "alert fatigue elimination with causal grouping and storm detection",
    ),
    FeatureSpec(
        "business_impact",
        "Business Impact Scorer",
        "Intelligence",
        "advanced",
        ("/api/ai/business-impact",),
        ("business_impact_scorer",),
        (),
        ("ai", "business", "sla"),
        True,
        "revenue/user impact estimation and SLA breach risk",
    ),
    FeatureSpec(
        "entity_graph",
        "Unified Entity Graph",
        "Intelligence",
        "advanced",
        ("/api/ai/entity-graph",),
        ("unified_entity_graph",),
        (),
        ("ai", "topology", "graph"),
        True,
        "Smartscape-class full-stack entity relationship map",
    ),
    FeatureSpec(
        "nl_insights",
        "Natural Language Insights",
        "Intelligence",
        "advanced",
        ("/api/ai/insights",),
        ("natural_language_insights",),
        (),
        ("ai", "nlp", "report"),
        True,
        "executive-ready plain-English cluster narratives",
    ),
    FeatureSpec(
        "chaos_resilience",
        "Chaos Resilience Scorer",
        "Intelligence",
        "advanced",
        ("/api/ai/resilience",),
        ("chaos_resilience_scorer",),
        (),
        ("ai", "chaos", "resilience"),
        True,
        "proactive SPOF detection and chaos experiment recommendations",
    ),
)


CONTROL_PATTERNS: Dict[str, tuple[str, ...]] = {
    "persistence": ("sqlite", "db", "history", "store", "persist", "json.dump"),
    "scheduler": ("scheduler", "thread", "background", "interval"),
    "assertions": ("assertion", "expected", "regex", "slo"),
    "auth": ("require_write", "require_read", "auth", "token"),
    "audit": ("audit", "signal_bus", "emit", "log"),
    "tests": ("test_", "_smoke_check"),
    "kubernetes": ("kubectl", "k8s", "namespace", "pod"),
    "prometheus": ("prometheus", "promql", "_instant", "_range"),
    "metrics": ("metric", "cpu", "memory", "latency"),
    "events": ("event", "warning", "involvedObject"),
    "cache": ("cache", "ttl", "invalidate"),
    "llm": ("llm", "prompt", "model", "analyze"),
    "rag": ("rag", "embedding", "chromadb", "context"),
    "timeline": ("timeline", "ts", "range"),
    "explainability": ("evidence", "confidence", "reason", "hypothesis"),
    "ui": ("Page", "cytoscape", "React"),
    "timeseries": ("timeseries", "_range", "sparkline"),
    "rca": ("root cause", "rca", "analyze"),
    "slo": ("slo", "error_budget", "availability"),
    "integrations": ("url", "token", "webhook", "connection"),
    "search": ("search", "query", "filter"),
    "errors": ("error", "exception", "warning"),
    "streaming": ("StreamingResponse", "stream", "watch"),
    "watcher": ("watcher", "watch", "start"),
    "approval": ("approve", "approval", "confirm"),
    "report": ("report", "summary", "html", "csv"),
    "dry_run": ("dry_run", "dry-run", "preview"),
    "rollback": ("rollback", "undo", "restore"),
    "suppression": ("suppress", "maintenance"),
    "drift": ("drift", "compare", "baseline"),
    "webhook": ("webhook", "hook"),
    "baseline": ("baseline", "snapshot"),
    "snapshot": ("snapshot", "history"),
    "credentials": ("token", "secret", "credential", "kubeconfig"),
    "agents": ("agent", "heartbeat", "remote"),
    "tenant": ("tenant", "isolation"),
    "forecasting": ("forecast", "predict", "trend"),
    "recommendations": ("recommend", "rightsize", "candidate"),
    "costs": ("cost", "billing", "usd"),
    "rightsizing": ("rightsize", "overprov", "requests"),
    "istio": ("istio", "virtualservice", "destinationrule"),
    "mtls": ("mtls", "tls", "authorizationpolicy"),
    "traffic": ("traffic", "rps", "latency"),
    "policy": ("policy", "gatekeeper", "kyverno"),
    "blast_radius": ("blast", "impact", "radius"),
    "safety": ("safety", "guard", "confirm", "dry_run"),
    "scanners": ("trivy", "snyk", "wiz", "grype", "scanner"),
    "download": ("download", "csv", "export"),
    "sbom": ("sbom", "cyclonedx", "spdx"),
    "signature": ("cosign", "signature", "signed"),
    "eol": ("eol", "end of life"),
    "attack_path": ("attack", "path", "privilege"),
    "coverage": ("coverage", "covered", "uncovered"),
    "cve": ("cve", "vulnerability"),
    "frameworks": ("cis", "nist", "soc2", "pci", "hipaa"),
    "exceptions": ("exception", "waiver", "expiry"),
    "debug": ("debug", "diagnostic", "inspector"),
    "export": ("export", "download", "csv", "json"),
    "slack": ("slack",),
    "dispatch": ("dispatch", "send"),
    "html": ("html",),
    "trend": ("trend", "history"),
    "tools": ("tool", "list_tools", "call_tool"),
    "resources": ("resource", "template"),
}


@lru_cache(maxsize=1)
def _ui_text() -> str:
    try:
        return STATIC_INDEX.read_text(encoding="utf-8", errors="ignore").lower()
    except Exception:
        return ""


@lru_cache(maxsize=128)
def _module_text(module_name: str) -> str:
    try:
        spec = importlib.util.find_spec(module_name)
        if not spec or not spec.origin:
            return ""
        path = Path(spec.origin)
        if not path.exists() or path.suffix not in {".py", ".html", ".js"}:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore").lower()
    except Exception:
        return ""


def _module_available(module_name: str) -> bool:
    try:
        return importlib.util.find_spec(module_name) is not None
    except Exception:
        return False


def _route_inventory(app: Any = None) -> List[Dict[str, Any]]:
    routes: List[Dict[str, Any]] = []
    if app is None:
        return routes
    for route in getattr(app, "routes", []) or []:
        path = getattr(route, "path", "")
        methods = sorted((getattr(route, "methods", None) or set()) - {"HEAD", "OPTIONS"})
        if not path or not methods:
            continue
        dep_names = set()
        dependant = getattr(route, "dependant", None)
        for dep in getattr(dependant, "dependencies", []) or []:
            call = getattr(dep, "call", None)
            if call is not None:
                dep_names.add(getattr(call, "__name__", str(call)))
        routes.append(
            {
                "path": path,
                "methods": methods,
                "name": getattr(route, "name", ""),
                "dependencies": sorted(dep_names),
                "mutating": any(m in MUTATING_METHODS for m in methods),
                "write_protected": "require_write" in dep_names,
                "read_protected": "require_read" in dep_names,
            }
        )
    return routes


def _matching_routes(routes: List[Dict[str, Any]], prefixes: Iterable[str]) -> List[Dict[str, Any]]:
    return [r for r in routes if any(r["path"].startswith(prefix) for prefix in prefixes)]


def _control_present(control: str, text: str, ui_text: str) -> bool:
    if control == "ui":
        return bool(ui_text)
    patterns = CONTROL_PATTERNS.get(control, (control,))
    haystack = text + "\n" + ui_text
    return any(p.lower() in haystack for p in patterns)


def _level(score: int) -> str:
    if score >= 90:
        return "elite"
    if score >= 78:
        return "production"
    if score >= 64:
        return "mature"
    if score >= 48:
        return "developing"
    return "needs_hardening"


def _auth_status() -> Dict[str, Any]:
    try:
        from auth import get_auth_status

        return get_auth_status()
    except Exception:
        return {
            "auth_enabled": os.environ.get("AUTH_ENABLED", "false").lower() == "true",
            "readonly_open": os.environ.get("READONLY_OPEN", "true").lower() != "false",
            "admin_token_set": bool(os.environ.get("ADMIN_TOKEN", "")),
            "admin_token_source": "env" if os.environ.get("ADMIN_TOKEN", "") else "",
            "admin_token_persistent": bool(os.environ.get("ADMIN_TOKEN", "")),
            "auth_token_file": os.environ.get("AUTH_TOKEN_FILE"),
            "viewer_token_set": bool(os.environ.get("VIEWER_TOKEN", "")),
            "global_api_auth_middleware": False,
        }


def _score_feature(
    feature: FeatureSpec,
    routes: List[Dict[str, Any]],
    global_write_auth_active: bool = False,
) -> Dict[str, Any]:
    matched_routes = _matching_routes(routes, feature.prefixes)
    mutating = [r for r in matched_routes if r["mutating"]]
    route_protected = [r for r in mutating if r["write_protected"]]
    protected = mutating if global_write_auth_active else route_protected
    modules_available = [m for m in feature.modules if _module_available(m)]
    source = "\n".join(_module_text(m) for m in feature.modules)
    ui = _ui_text()
    ui_hit = any(term.lower() in ui for term in feature.ui_terms) if feature.ui_terms else False

    controls = []
    missing_controls = []
    for control in feature.expected_controls:
        present = _control_present(control, source, ui if ui_hit else "")
        (controls if present else missing_controls).append(control)

    endpoint_score = 1.0 if matched_routes else 0.0
    module_score = (len(modules_available) / len(feature.modules)) if feature.modules else 1.0
    control_score = (len(controls) / len(feature.expected_controls)) if feature.expected_controls else 1.0
    auth_score = 1.0 if not mutating else len(protected) / len(mutating)
    ui_score = 1.0 if ui_hit else 0.25 if feature.ui_terms else 1.0

    score = round(endpoint_score * 22 + module_score * 18 + control_score * 30 + auth_score * 18 + ui_score * 12)
    blockers = []
    if not matched_routes:
        blockers.append("No API surface detected for expected prefixes.")
    if feature.modules and len(modules_available) < len(feature.modules):
        missing = sorted(set(feature.modules) - set(modules_available))
        blockers.append(f"Missing modules: {', '.join(missing)}.")
    if mutating and auth_score < 1:
        blockers.append(f"{len(mutating) - len(route_protected)} mutating endpoints are not write-auth gated.")
    if missing_controls:
        blockers.append(f"Missing controls: {', '.join(missing_controls[:5])}.")
    if feature.critical and score < 78:
        blockers.append("Critical feature is below production threshold.")

    return {
        "id": feature.id,
        "name": feature.name,
        "category": feature.category,
        "tier": feature.tier,
        "target": feature.target,
        "critical": feature.critical,
        "score": score,
        "level": _level(score),
        "status": "ready" if score >= 78 else "needs_work",
        "routes": len(matched_routes),
        "mutating_routes": len(mutating),
        "write_auth_coverage_pct": round(auth_score * 100, 1),
        "write_auth_model": "centralized_middleware" if global_write_auth_active and mutating else "route_dependencies",
        "modules_available": modules_available,
        "modules_expected": list(feature.modules),
        "controls_present": controls,
        "controls_missing": missing_controls,
        "ui_present": ui_hit,
        "blockers": blockers,
        "sample_endpoints": matched_routes[:8],
    }


def _global_controls(routes: List[Dict[str, Any]], auth_status: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    mutating = [r for r in routes if r["mutating"] and r["path"].startswith("/api/")]
    protected = [r for r in mutating if r["write_protected"]]
    auth_status = auth_status or _auth_status()
    auth_enabled = bool(auth_status.get("auth_enabled"))
    admin_set = bool(auth_status.get("admin_token_set"))
    admin_persistent = bool(auth_status.get("admin_token_persistent"))
    global_api_auth = bool(auth_status.get("global_api_auth_middleware"))
    effective_protected = mutating if auth_enabled and global_api_auth else protected
    postgres_configured = bool(os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL"))
    redis_configured = bool(os.environ.get("REDIS_URL"))
    shared_state_ready = postgres_configured and redis_configured
    route_coverage = round((len(protected) / len(mutating) * 100) if mutating else 100, 1)
    effective_coverage = round((len(effective_protected) / len(mutating) * 100) if mutating else 100, 1)
    return {
        "auth_enabled": auth_enabled,
        "readonly_open": bool(auth_status.get("readonly_open")),
        "admin_token_set": admin_set,
        "admin_token_source": auth_status.get("admin_token_source") or "",
        "admin_token_persistent": admin_persistent,
        "auth_token_file": auth_status.get("auth_token_file"),
        "viewer_token_set": bool(auth_status.get("viewer_token_set")),
        "global_api_auth_middleware": global_api_auth,
        "mutating_api_routes": len(mutating),
        "write_protected_routes": len(effective_protected),
        "route_dependency_write_protected_routes": len(protected),
        "centralized_api_auth_routes": len(mutating) if auth_enabled and global_api_auth else 0,
        "route_dependency_write_auth_coverage_pct": route_coverage,
        "effective_write_auth_coverage_pct": effective_coverage,
        "write_auth_coverage_pct": effective_coverage,
        "external_state_backend_configured": shared_state_ready,
        "state_backends": {
            "postgres_configured": postgres_configured,
            "redis_configured": redis_configured,
            "database_url_set": bool(os.environ.get("DATABASE_URL")),
            "postgres_url_set": bool(os.environ.get("POSTGRES_URL")),
            "redis_url_set": bool(os.environ.get("REDIS_URL")),
        },
        "production_gates": {
            "enable_AUTH_ENABLED": auth_enabled,
            "admin_token_available": admin_set,
            "persistent_admin_token": admin_persistent,
            "centralized_api_auth": global_api_auth,
            "shared_postgres_backend": postgres_configured,
            "shared_redis_backend": redis_configured,
            "write_auth_full_coverage": len(effective_protected) == len(mutating) if mutating else True,
        },
    }


def evaluate(app: Any = None) -> Dict[str, Any]:
    routes = _route_inventory(app)
    auth_status = _auth_status()
    global_write_auth_active = bool(auth_status.get("auth_enabled") and auth_status.get("global_api_auth_middleware"))
    features = [_score_feature(feature, routes, global_write_auth_active) for feature in FEATURES]
    avg_score = round(sum(f["score"] for f in features) / len(features), 1) if features else 0
    critical = [f for f in features if f["critical"]]
    critical_ready = [f for f in critical if f["score"] >= 78]
    by_category: Dict[str, List[Dict[str, Any]]] = {}
    for feature in features:
        by_category.setdefault(feature["category"], []).append(feature)

    category_summary = []
    for category, items in sorted(by_category.items()):
        category_summary.append(
            {
                "category": category,
                "features": len(items),
                "avg_score": round(sum(i["score"] for i in items) / len(items), 1),
                "ready": sum(1 for i in items if i["score"] >= 78),
                "blockers": sum(len(i["blockers"]) for i in items),
            }
        )

    global_controls = _global_controls(routes, auth_status)
    top_blockers = []
    if not global_controls["auth_enabled"]:
        top_blockers.append("AUTH_ENABLED is false; production write gates are advisory until auth is enabled.")
    if not global_controls["admin_token_set"]:
        top_blockers.append("ADMIN_TOKEN is not configured; set a persistent admin token before production.")
    elif not global_controls["admin_token_persistent"]:
        top_blockers.append("Admin token is not persistent; set ADMIN_TOKEN or AUTH_TOKEN_FILE on durable storage.")
    if not global_controls["global_api_auth_middleware"]:
        top_blockers.append(
            "Central /api auth middleware is not installed; future mutating routes may bypass write auth."
        )
    if global_controls["write_auth_coverage_pct"] < 100:
        top_blockers.append(
            f"Only {global_controls['write_auth_coverage_pct']}% of mutating /api routes are write-auth gated."
        )
    if not global_controls["state_backends"]["postgres_configured"]:
        top_blockers.append("No shared Postgres backend is configured; durable multi-replica state remains limited.")
    if not global_controls["state_backends"]["redis_configured"]:
        top_blockers.append(
            "No Redis backend is configured; distributed cache, locks, and live coordination remain limited."
        )

    feature_blockers = [
        {"feature": f["name"], "score": f["score"], "blockers": f["blockers"][:3]}
        for f in sorted(features, key=lambda x: x["score"])
        if f["blockers"]
    ][:10]

    return {
        "schema": "feature-maturity.v1",
        "overview": {
            "features_total": len(features),
            "avg_score": avg_score,
            "platform_level": _level(round(avg_score)),
            "production_ready_features": sum(1 for f in features if f["score"] >= 78),
            "critical_ready": len(critical_ready),
            "critical_total": len(critical),
            "routes_total": len(routes),
        },
        "global_controls": global_controls,
        "category_summary": category_summary,
        "top_blockers": top_blockers,
        "feature_blockers": feature_blockers,
        "features": sorted(features, key=lambda f: (f["category"], -f["score"], f["name"])),
        "recommendations": [
            "Enable AUTH_ENABLED=true and set ADMIN_TOKEN, or mount AUTH_TOKEN_FILE=/data/admin_token on durable storage.",
            "Keep the central /api auth middleware enabled so every current and future mutating route is write-gated.",
            "Move SQLite/in-memory state to Postgres plus Redis for multi-replica production deployments.",
            "Add evidence-linked audit logs for every generated recommendation and remediation action.",
            "Promote topology, synthetic, correlation, and incident workflows to first-class SLO-backed features.",
            "Add CI coverage that exercises every feature page and every critical API route.",
        ],
    }


def catalog() -> Dict[str, Any]:
    return {
        "schema": "feature-catalog.v1",
        "features": [
            {
                "id": f.id,
                "name": f.name,
                "category": f.category,
                "tier": f.tier,
                "target": f.target,
                "prefixes": list(f.prefixes),
                "modules": list(f.modules),
                "expected_controls": list(f.expected_controls),
                "critical": f.critical,
            }
            for f in FEATURES
        ],
    }
