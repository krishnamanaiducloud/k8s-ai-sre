"""
mcp_server.py — Model Context Protocol (MCP) server for K8s AI SRE.

Exposes the existing SRE agent capabilities as MCP tools and resources
so external AI clients (Claude Desktop, VS Code Copilot, etc.) can
interact with the cluster analysis engine.

DOES NOT modify any existing code — purely additive integration.

Usage:
    # stdio transport (for Claude Desktop / IDE integrations)
    python mcp_server.py

    # Or import and mount on the existing FastAPI app (SSE transport)
    # See mount_sse_on_fastapi() at the bottom.

Requires: pip install mcp
"""

import os
import sys
import json
import asyncio
import logging
import re
import concurrent.futures
from dataclasses import dataclass
from typing import Any

log = logging.getLogger(__name__)

try:
    from mcp.server import Server
    from mcp.types import (
        Tool,
        TextContent,
        Resource,
        ResourceTemplate,
    )

    MCP_PACKAGE_AVAILABLE = True
except ImportError:
    MCP_PACKAGE_AVAILABLE = False

    class Server:  # type: ignore[no-redef]
        def __init__(self, name: str):
            self.name = name

        def list_tools(self):
            return lambda fn: fn

        def call_tool(self):
            return lambda fn: fn

        def list_resources(self):
            return lambda fn: fn

        def list_resource_templates(self):
            return lambda fn: fn

        def read_resource(self):
            return lambda fn: fn

        def create_initialization_options(self):
            return {}

        async def run(self, *args, **kwargs):
            raise RuntimeError("mcp package is not installed")

    @dataclass
    class Tool:  # type: ignore[no-redef]
        name: str
        description: str
        inputSchema: dict

    @dataclass
    class TextContent:  # type: ignore[no-redef]
        type: str
        text: str

    @dataclass
    class Resource:  # type: ignore[no-redef]
        uri: str
        name: str
        description: str
        mimeType: str

    @dataclass
    class ResourceTemplate:  # type: ignore[no-redef]
        uriTemplate: str
        name: str
        description: str


# Ensureapp/ is on sys.path so agent imports work
_APP_DIR = os.path.dirname(os.path.abspath(__file__))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from agent import analyze
from cluster_scan import scan_quick_cluster, scan_nodes as _scan_nodes
from pod_scan import scan_pod
from intent_router import detect_intent, route_intent

# Thread pool for blocking kubectl / LLM calls
_executor = concurrent.futures.ThreadPoolExecutor(max_workers=8)

# MCPServer Instance


# ═════════════════════════════════════════════════════════════════════════════
# TOOLS — callable functions for AI clients
# ═════════════════════════════════════════════════════════════════════════════


async def list_tools() -> list[Tool]:
    """Advertise available K8s SRE tools."""
    return [
        Tool(
            name="cluster_health",
            description=(
                "Perform a full cluster health analysis. Returns root cause analysis "
                "of failing pods, node issues, storage problems, and remediation steps. "
                "Supports clusters with 250K+ pods."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "depth": {
                        "type": "string",
                        "enum": ["quick", "deep"],
                        "default": "quick",
                        "description": "Scan depth: 'quick' for fast overview, 'deep' for comprehensive analysis",
                    }
                },
            },
        ),
        Tool(
            name="node_status",
            description=(
                "Analyze Kubernetes node health: conditions, resource pressure, "
                "disk/memory/PID pressure, pod distribution, and storage issues."
            ),
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="analyze_pod",
            description=(
                "Deep-dive analysis of a specific pod. Retrieves logs, events, "
                "describe output, and performs root cause analysis."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "pod_name": {
                        "type": "string",
                        "description": "Full pod name (e.g. 'broken-app-7cc75ddcd-82rcc')",
                    },
                    "namespace": {
                        "type": "string",
                        "description": "Namespace (optional — auto-detected if omitted)",
                    },
                },
                "required": ["pod_name"],
            },
        ),
        Tool(
            name="diagnose",
            description=(
                "General-purpose Kubernetes SRE diagnosis. Accepts any natural language "
                "question and routes to the appropriate analysis pipeline: cluster health, "
                "node status, pod analysis, log search, trace analysis, cost analysis, etc."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "question": {
                        "type": "string",
                        "description": "Natural language question (e.g. 'why is my pod crashing', 'cluster health')",
                    }
                },
                "required": ["question"],
            },
        ),
        Tool(
            name="get_failing_pods",
            description=(
                "List all failing pods across the cluster with status, restart count, "
                "and severity classification. Lightweight — no LLM call."
            ),
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="get_cluster_events",
            description=(
                "Retrieve recent warning and error events from the cluster. "
                "Useful for correlating failures and identifying root causes."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "namespace": {
                        "type": "string",
                        "description": "Filter events to a specific namespace (optional)",
                    },
                    "limit": {
                        "type": "integer",
                        "default": 50,
                        "description": "Maximum number of events to return",
                    },
                },
            },
        ),
        Tool(
            name="gitops_status",
            description=(
                "Get GitOps reconciliation status: ArgoCD application sync state, "
                "Flux CD kustomization/HelmRelease readiness, Helm release health, "
                "shadow deployments (unmanaged), and failed applies."
            ),
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="get_cluster_audit",
            description=(
                "Run a local Kubernetes best-practices audit across security, "
                "reliability, and efficiency checks. Returns grouped findings with "
                "remediation guidance."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "default": 50,
                        "description": "Maximum number of findings to include in the response",
                    }
                },
            },
        ),
        Tool(
            name="observability_status",
            description=(
                "Check connected observability apps: Prometheus, Grafana, Loki, "
                "Jaeger/Tempo, alerting, and key platform feature health."
            ),
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="loki_search",
            description="Search Grafana Loki logs by text and optional namespace.",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Case-insensitive text/regex to search for"},
                    "namespace": {"type": "string", "description": "Optional Kubernetes namespace"},
                    "hours": {"type": "integer", "default": 1},
                    "limit": {"type": "integer", "default": 50},
                },
                "required": ["query"],
            },
        ),
        Tool(
            name="trace_service",
            description="Inspect one service with tracing backend data and kubectl fallback evidence.",
            inputSchema={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Service as namespace/name or backend service.name"},
                    "mode": {"type": "string", "enum": ["slow", "errors", "bottleneck"], "default": "slow"},
                    "lookback_minutes": {"type": "integer", "default": 60},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["service"],
            },
        ),
        Tool(
            name="servicenow_status",
            description="Check ServiceNow incident integration configuration.",
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="servicenow_create_incident",
            description="Create a ServiceNow incident for an SRE finding when ServiceNow is configured.",
            inputSchema={
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "urgency": {"type": "integer", "default": 2},
                },
                "required": ["title", "description"],
            },
        ),
        Tool(
            name="topology_map",
            description=(
                "Build the live Kubernetes service/workload topology, with "
                "Prometheus traffic when available and Kubernetes fallback flows."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "namespace": {"type": "string", "description": "Optional namespace filter"},
                    "include_pods": {"type": "boolean", "default": False},
                    "include_idle": {"type": "boolean", "default": True},
                    "window": {"type": "string", "default": "5m", "description": "Prometheus traffic window"},
                },
            },
        ),
        Tool(
            name="platform_blueprint_studio",
            description=(
                "Category: Architecture. Designs, validates, visualizes, compares, "
                "estimates cost for, and reverse engineers infrastructure, Kubernetes, "
                "CI/CD, observability, security, and Docker architectures."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["generate", "reverse", "validate", "render", "diff", "cost"],
                        "default": "generate",
                    },
                    "prompt": {"type": "string", "description": "Plain English architecture request."},
                    "source_text": {
                        "type": "string",
                        "description": "YAML, Helm, Terraform, Compose, Dockerfile, or OpenShift template text.",
                    },
                    "source_type": {"type": "string", "default": "auto"},
                    "architecture_json": {
                        "type": "object",
                        "description": "Canonical graph with nodes, edges, groups, metadata.",
                    },
                    "current_architecture": {"type": "object"},
                    "target_architecture": {"type": "object"},
                    "cloud_provider": {"type": "string", "enum": ["", "aws", "azure", "gcp", "hybrid", "onprem"]},
                    "platform": {
                        "type": "string",
                        "enum": [
                            "",
                            "generic",
                            "kind",
                            "openshift",
                            "eks",
                            "aks",
                            "gke",
                            "rke",
                            "rke2",
                            "k3s",
                            "rancher",
                            "bare-metal",
                        ],
                    },
                    "diagram_type": {
                        "type": "string",
                        "enum": [
                            "",
                            "full",
                            "kubernetes",
                            "infrastructure",
                            "cicd",
                            "observability",
                            "security",
                            "docker",
                        ],
                    },
                    "components": {"type": "array", "items": {"type": "string"}},
                    "use_ai": {"type": "boolean", "default": True},
                },
            },
        ),
        Tool(
            name="visualization_studio",
            description=(
                "Create visualizations, dashboards, topology diagrams, correlations, "
                "forecasts, metric queries, chart recommendations, and exports."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["query", "build", "ai", "export", "templates", "saved", "save"],
                        "default": "ai",
                    },
                    "prompt": {"type": "string", "description": "Natural language visualization request."},
                    "data_source": {"type": "string"},
                    "metric": {"type": "string"},
                    "chart_type": {"type": "string"},
                    "aggregation": {"type": "string"},
                    "group_by": {"type": "string"},
                    "time_range": {"type": "string"},
                    "formula": {"type": "string"},
                    "topology_type": {"type": "string"},
                    "mode": {"type": "string", "enum": ["", "correlation", "forecast"]},
                    "metric_x": {"type": "string"},
                    "metric_y": {"type": "string"},
                    "format": {
                        "type": "string",
                        "enum": ["json", "csv", "excel", "svg", "png", "pdf", "dashboard-json"],
                    },
                    "dashboard": {"type": "object"},
                },
            },
        ),
        Tool(
            name="correlation_rca",
            description=(
                "Run deterministic RCA correlation and include the v2 hypothesis "
                "engine output for temporally related signals."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "context": {"type": "string", "description": "Optional incident context"},
                    "tenant": {"type": "string", "description": "Optional tenant or cluster label"},
                    "window_s": {"type": "integer", "default": 900},
                },
            },
        ),
        Tool(
            name="helm_releases",
            description="List Helm releases across namespaces using the agent's Helm CLI.",
            inputSchema={
                "type": "object",
                "properties": {
                    "namespace": {"type": "string", "description": "Optional namespace filter"},
                },
            },
        ),
    ]


def _json_text(payload: Any) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, default=str)


async def _run_in_executor(fn, *args) -> Any:
    """Run a blocking function in the thread pool."""
    loop = asyncio.get_event_loop()
    return await asyncio.wait_for(
        loop.run_in_executor(_executor, fn, *args),
        timeout=180,
    )


async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    """Dispatch MCP tool calls to the existing SRE engine."""
    try:
        if name == "cluster_health":
            depth = arguments.get("depth", "quick")
            question = "cluster health" if depth == "quick" else "deep cluster health analysis"
            result = await _run_in_executor(analyze, question)

        elif name == "node_status":
            result = await _run_in_executor(analyze, "node status")

        elif name == "analyze_pod":
            pod_name = arguments.get("pod_name", "")
            namespace = arguments.get("namespace", "")
            question = f"analyze pod {pod_name}"
            if namespace:
                question += f" in namespace {namespace}"
            result = await _run_in_executor(analyze, question)

        elif name == "diagnose":
            question = arguments.get("question", "")
            if not question:
                return [TextContent(type="text", text="ERROR: 'question' parameter is required.")]
            result = await _run_in_executor(analyze, question)

        elif name == "get_failing_pods":
            data = await _run_in_executor(scan_quick_cluster)
            failing_raw = data.get("failing_pods", "")
            if not failing_raw or not failing_raw.strip():
                result = "No failing pods detected. Cluster appears healthy."
            else:
                from cluster_scan import parse_failing_pods

                pods = parse_failing_pods(failing_raw)
                lines = [f"Failing pods: {len(pods)}\n"]
                for p in pods[:50]:
                    lines.append(
                        f"  {p['namespace']}/{p['pod']}  "
                        f"status={p['status']}  restarts={p['restarts']}  "
                        f"severity={p.get('severity', 'UNKNOWN')}"
                    )
                if len(pods) > 50:
                    lines.append(f"\n  ... and {len(pods) - 50} more")
                result = "\n".join(lines)

        elif name == "get_cluster_events":
            namespace = arguments.get("namespace", "")
            limit = arguments.get("limit", 50)
            if namespace:
                cmd = f"kubectl get events -n {namespace} --field-selector type=Warning --sort-by=.metadata.creationTimestamp | tail -{limit}"
            else:
                cmd = f"kubectl get events -A --field-selector type=Warning --sort-by=.metadata.creationTimestamp | tail -{limit}"
            from cluster_scan import run

            result = await _run_in_executor(run, cmd)
            if not result or not result.strip():
                result = "No warning events found."

        elif name == "gitops_status":
            import gitops_reconcile

            # Run fresh analysis if no cached data
            analysis = gitops_reconcile.get_last_analysis()
            if not analysis:
                analysis = await _run_in_executor(gitops_reconcile.run_analysis)
            if analysis:
                result = gitops_reconcile.build_llm_summary()
            else:
                result = "No GitOps tools detected (ArgoCD/Flux/Helm not installed or not reachable)."

        elif name == "get_cluster_audit":
            import cluster_audit

            limit = int(arguments.get("limit", 50) or 50)
            report = await _run_in_executor(cluster_audit.run_scan)
            lines = [
                f"Cluster audit score: {report.get('score')}/100",
                f"Findings: {report.get('total_findings', 0)}",
                f"By severity: {json.dumps(report.get('by_severity', {}), sort_keys=True)}",
                "",
            ]
            for finding in report.get("findings", [])[: max(1, min(limit, 200))]:
                lines.append(
                    f"- [{finding['severity']}] {finding['resource']} "
                    f"{finding['check_id']}: {finding['message']} "
                    f"Remediation: {finding['remediation']}"
                )
            result = "\n".join(lines)

        elif name == "observability_status":

            def _snapshot():
                import grafana_client
                import loki_client
                import trace_client
                import integrations_hub
                import prometheus_query as prom

                return {
                    "prometheus": {"available": prom.is_available(), "url": getattr(prom, "PROMETHEUS_URL", "")},
                    "grafana": grafana_client.test_connection(),
                    "loki": loki_client.test_connection(),
                    "tracing": trace_client.test_connection(),
                    "servicenow": integrations_hub.servicenow_status(),
                }

            result = _json_text(await _run_in_executor(_snapshot))

        elif name == "loki_search":
            import loki_client

            query = str(arguments.get("query") or "")
            namespace = str(arguments.get("namespace") or "") or None
            hours = int(arguments.get("hours", 1) or 1)
            limit = int(arguments.get("limit", 50) or 50)
            if not query:
                return [TextContent(type="text", text="ERROR: 'query' parameter is required.")]

            def _search():
                status = loki_client.test_connection()
                lines = loki_client.search_logs(query, namespace=namespace, hours=hours, limit=max(1, min(limit, 200)))
                return {"status": status, "count": len(lines), "lines": lines[:limit]}

            result = _json_text(await _run_in_executor(_search))

        elif name == "trace_service":
            import trace_client

            service = str(arguments.get("service") or "")
            mode = str(arguments.get("mode") or "slow")
            lookback = int(arguments.get("lookback_minutes", 60) or 60)
            limit = int(arguments.get("limit", 10) or 10)
            if not service:
                return [TextContent(type="text", text="ERROR: 'service' parameter is required.")]

            def _trace():
                if mode == "errors":
                    traces = trace_client.get_error_traces(service, lookback_minutes=lookback, limit=limit)
                    if not traces:
                        traces = [
                            t
                            for t in trace_client.kubectl_build_traces()
                            if service in t.get("root_service", "") and t.get("has_errors")
                        ][:limit]
                    return {"mode": mode, "service": service, "count": len(traces), "traces": traces}
                if mode == "bottleneck":
                    result = trace_client.find_bottleneck(service, lookback_minutes=lookback)
                    if result.get("error"):
                        result = trace_client.kubectl_find_bottleneck(service=service)
                    return result
                traces = trace_client.get_slow_traces(service, lookback_minutes=lookback, limit=limit)
                if not traces:
                    traces = [t for t in trace_client.kubectl_build_traces() if service in t.get("root_service", "")][
                        :limit
                    ]
                return {"mode": mode, "service": service, "count": len(traces), "traces": traces}

            result = _json_text(await _run_in_executor(_trace))

        elif name == "servicenow_status":
            import integrations_hub

            result = _json_text(integrations_hub.servicenow_status())

        elif name == "servicenow_create_incident":
            import integrations_hub

            title = str(arguments.get("title") or "")
            description = str(arguments.get("description") or "")
            urgency = int(arguments.get("urgency", 2) or 2)
            if not title or not description:
                return [TextContent(type="text", text="ERROR: 'title' and 'description' are required.")]
            result = _json_text(
                await _run_in_executor(
                    integrations_hub.servicenow_create_incident,
                    title,
                    description,
                    urgency,
                )
            )

        elif name == "topology_map":
            import topology_engine

            namespace = str(arguments.get("namespace") or "")
            include_pods = bool(arguments.get("include_pods", False))
            include_idle = bool(arguments.get("include_idle", True))
            window = str(arguments.get("window") or "5m")
            graph = await _run_in_executor(
                topology_engine.build_live_topology,
                namespace,
                include_pods,
                include_idle,
                250,
                window,
            )
            payload = {
                "namespace": namespace or "all",
                "node_count": len(graph.get("nodes", [])),
                "edge_count": len(graph.get("edges", [])),
                "prometheus_available": graph.get("prometheus_available"),
                "prometheus_traffic": graph.get("prometheus_traffic"),
                "traffic_message": graph.get("traffic_message", ""),
                "sources": graph.get("sources", []),
                "nodes": graph.get("nodes", [])[:30],
                "edges": graph.get("edges", [])[:60],
            }
            result = _json_text(payload)

        elif name == "platform_blueprint_studio":
            import platform_blueprint_studio

            action = str(arguments.get("action") or "generate").lower()
            if action == "reverse":
                payload = await _run_in_executor(platform_blueprint_studio.reverse_engineer, arguments)
            elif action == "validate":
                payload = await _run_in_executor(platform_blueprint_studio.validate_architecture, arguments)
            elif action == "render":
                payload = await _run_in_executor(platform_blueprint_studio.render_architecture, arguments)
            elif action == "diff":
                payload = await _run_in_executor(platform_blueprint_studio.compare_architectures, arguments)
            elif action == "cost":
                payload = await _run_in_executor(platform_blueprint_studio.estimate_cost, arguments)
            else:
                payload = await _run_in_executor(platform_blueprint_studio.generate_blueprint, arguments)
            result = _json_text(payload)

        elif name == "visualization_studio":
            import visualization_studio

            action = str(arguments.get("action") or "ai").lower()
            if action == "templates":
                payload = visualization_studio.catalog()
            elif action == "saved":
                payload = visualization_studio.list_saved()
            elif action == "save":
                payload = await _run_in_executor(visualization_studio.save_dashboard, arguments)
            elif action == "query":
                payload = await _run_in_executor(visualization_studio.query, arguments)
            elif action == "build":
                payload = await _run_in_executor(visualization_studio.build, arguments)
            elif action == "export":
                payload = await _run_in_executor(visualization_studio.export, arguments)
            else:
                payload = await _run_in_executor(visualization_studio.ai, arguments)
            result = _json_text(payload)

        elif name == "correlation_rca":
            import correlation_engine

            context = str(arguments.get("context") or "")
            tenant = str(arguments.get("tenant") or "")
            window_s = int(arguments.get("window_s", 900) or 900)
            corr = await _run_in_executor(lambda: correlation_engine.run_correlation(context=context, tenant=tenant))
            hypotheses = []
            try:
                import correlation_v2

                produced = correlation_v2.correlate(window_s=max(60, min(window_s, 86400)))
                hypotheses = [h.to_dict() for h in (produced or correlation_v2.recent_hypotheses(limit=5))[:5]]
            except Exception:
                hypotheses = []
            result = _json_text(
                {
                    "ts": corr.get("ts"),
                    "signal_count": corr.get("signal_count"),
                    "problem_count": corr.get("problem_count", 0),
                    "correlations": corr.get("correlations", {}).get("summary", {}),
                    "rca": corr.get("rca", {}),
                    "hypotheses": hypotheses,
                }
            )

        elif name == "helm_releases":
            import helm_manager

            namespace = str(arguments.get("namespace") or "")
            result = _json_text(helm_manager.list_releases(namespace=namespace, all_namespaces=not bool(namespace)))

        else:
            result = (
                "ERROR: Unknown tool "
                f"'{name}'. Available: cluster_health, node_status, analyze_pod, diagnose, "
                "get_failing_pods, get_cluster_events, gitops_status, get_cluster_audit, "
                "observability_status, loki_search, trace_service, servicenow_status, "
                "servicenow_create_incident, topology_map, platform_blueprint_studio, visualization_studio, correlation_rca, helm_releases"
            )

        return [TextContent(type="text", text=result)]

    except asyncio.TimeoutError:
        return [TextContent(type="text", text="ERROR: Request timed out (>180s). Cluster may be unreachable.")]
    except Exception as e:
        return [TextContent(type="text", text=f"ERROR: {str(e)}")]


# ═════════════════════════════════════════════════════════════════════════════
# RESOURCES — static/dynamic data exposed to AI clients
# ═════════════════════════════════════════════════════════════════════════════


async def list_resources() -> list[Resource]:
    """Expose cluster data as browsable MCP resources."""
    return [
        Resource(
            uri="k8s://cluster/health",
            name="Cluster Health Overview",
            description="Current cluster health status with failing pods and node conditions",
            mimeType="text/plain",
        ),
        Resource(
            uri="k8s://cluster/nodes",
            name="Node Status",
            description="All nodes with conditions, capacity, and resource usage",
            mimeType="text/plain",
        ),
        Resource(
            uri="k8s://cluster/events",
            name="Recent Warning Events",
            description="Recent warning and error events across all namespaces",
            mimeType="text/plain",
        ),
        Resource(
            uri="observability://status",
            name="Observability Status",
            description="Prometheus, Grafana, Loki, tracing, and ServiceNow integration status",
            mimeType="application/json",
        ),
        Resource(
            uri="observability://tracing/diagnostics",
            name="Tracing Diagnostics",
            description="Tracing backend diagnostics with Kubernetes service fallback information",
            mimeType="application/json",
        ),
        Resource(
            uri="integrations://servicenow/status",
            name="ServiceNow Status",
            description="ServiceNow incident integration configuration status",
            mimeType="application/json",
        ),
    ]


async def list_resource_templates() -> list[ResourceTemplate]:
    """Expose parameterized resources."""
    return [
        ResourceTemplate(
            uriTemplate="k8s://namespaces/{namespace}/pods",
            name="Namespace Pods",
            description="List pods in a specific namespace with their status",
        ),
        ResourceTemplate(
            uriTemplate="k8s://pods/{namespace}/{pod_name}",
            name="Pod Details",
            description="Detailed information about a specific pod",
        ),
    ]


async def read_resource(uri: str) -> str:
    """Fetch the content of an MCP resource."""
    from cluster_scan import run

    uri = str(uri)
    if uri.startswith(("k8s://namespaces/", "k8s://pods/")):
        label = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
        if not re.fullmatch(rf"k8s://(?:namespaces/{label}/pods|pods/{label}/{label}(?:\.{label})*)", uri):
            raise ValueError("Invalid namespace or pod resource URI")

    if uri == "k8s://cluster/health":
        data = await _run_in_executor(scan_quick_cluster)
        parts = []
        if data.get("nodes"):
            parts.append(f"=== NODES ===\n{data['nodes']}")
        if data.get("node_usage"):
            parts.append(f"\n=== NODE USAGE ===\n{data['node_usage']}")
        if data.get("failing_pods"):
            parts.append(f"\n=== FAILING PODS ===\n{data['failing_pods']}")
        else:
            parts.append("\n=== FAILING PODS ===\nNone — cluster appears healthy")
        return "\n".join(parts) if parts else "No cluster data available."

    elif uri == "k8s://cluster/nodes":
        result = await _run_in_executor(run, "kubectl get nodes -o wide")
        usage = await _run_in_executor(run, "kubectl top nodes 2>/dev/null || echo 'metrics unavailable'")
        return f"=== NODES ===\n{result}\n\n=== RESOURCE USAGE ===\n{usage}"

    elif uri == "k8s://cluster/events":
        result = await _run_in_executor(
            run, "kubectl get events -A --field-selector type=Warning --sort-by=.metadata.creationTimestamp | tail -100"
        )
        return result if result and result.strip() else "No warning events."

    elif uri == "observability://status":

        def _status():
            import grafana_client
            import loki_client
            import trace_client
            import integrations_hub
            import prometheus_query as prom

            return {
                "prometheus": {"available": prom.is_available(), "url": getattr(prom, "PROMETHEUS_URL", "")},
                "grafana": grafana_client.test_connection(),
                "loki": loki_client.test_connection(),
                "tracing": trace_client.test_connection(),
                "servicenow": integrations_hub.servicenow_status(),
            }

        return _json_text(await _run_in_executor(_status))

    elif uri == "observability://tracing/diagnostics":
        import trace_client

        return _json_text(await _run_in_executor(trace_client.diagnose_tracing))

    elif uri == "integrations://servicenow/status":
        import integrations_hub

        return _json_text(integrations_hub.servicenow_status())

    elif uri.startswith("k8s://namespaces/"):
        parts = uri.replace("k8s://namespaces/", "").split("/")
        namespace = parts[0] if parts else "default"
        result = await _run_in_executor(run, f"kubectl get pods -n {namespace} -o wide")
        return result if result else f"No pods found in namespace '{namespace}'."

    elif uri.startswith("k8s://pods/"):
        parts = uri.replace("k8s://pods/", "").split("/")
        if len(parts) >= 2:
            namespace, pod_name = parts[0], parts[1]
            result = await _run_in_executor(run, f"kubectl describe pod {pod_name} -n {namespace}")
            return result if result else f"Pod '{pod_name}' not found in namespace '{namespace}'."

    return f"Unknown resource: {uri}"


# ═════════════════════════════════════════════════════════════════════════════
# SSE TRANSPORT — Mount on existing FastAPI app (optional)
# ═════════════════════════════════════════════════════════════════════════════


def _create_server():
    """Register the same HTTP bridge functions for either MCP SDK interface."""
    if hasattr(Server, "list_tools"):
        legacy = Server("k8s-ai-sre")
        for handler in (list_tools, call_tool, list_resources, list_resource_templates, read_resource):
            getattr(legacy, handler.__name__)()(handler)
        return legacy

    from mcp import types

    async def tools(ctx, params):
        return types.ListToolsResult(tools=await list_tools())

    async def resources(ctx, params):
        return types.ListResourcesResult(resources=await list_resources())

    async def templates(ctx, params):
        return types.ListResourceTemplatesResult(resourceTemplates=await list_resource_templates())

    async def invoke(ctx, params):
        contents = await call_tool(params.name, params.arguments or {})
        return types.CallToolResult(content=contents, isError=tool_error(contents))

    async def read(ctx, params):
        uri = str(params.uri)
        text = await read_resource(uri)
        mime = "application/json" if uri.startswith(("observability://", "integrations://")) else "text/plain"
        return types.ReadResourceResult(contents=[types.TextResourceContents(uri=uri, mimeType=mime, text=text)])

    return Server(
        "k8s-ai-sre",
        on_list_tools=tools,
        on_call_tool=invoke,
        on_list_resources=resources,
        on_list_resource_templates=templates,
        on_read_resource=read,
    )


def tool_error(contents):
    return any(item.text.lstrip().upper().startswith(("ERROR:", "TIMEOUT:")) for item in contents)


server = _create_server()


def mount_sse_on_fastapi(app):
    """Mount the SDK as ASGI handlers. The transport writes the entire response."""
    if not MCP_PACKAGE_AVAILABLE:
        return False
    try:
        from mcp.server.sse import SseServerTransport
        from starlette.routing import Route

        transport = SseServerTransport("/mcp/messages/")

        class Stream:
            async def __call__(self, scope, receive, send):
                async with transport.connect_sse(scope, receive, send) as streams:
                    await server.run(*streams, server.create_initialization_options())

        class Messages:
            async def __call__(self, scope, receive, send):
                await transport.handle_post_message(scope, receive, send)

        app.router.routes.extend(
            [
                Route("/mcp/sse", Stream(), methods=["GET"], name="mcp-stream"),
                Route("/mcp/messages/", Messages(), methods=["POST"], name="mcp-messages"),
            ]
        )

        @app.get("/mcp/status")
        async def mcp_status():
            """Health check for MCP integration."""
            tools = await list_tools()
            resources = await list_resources()
            return {
                "status": "active",
                "transport": "sse",
                "tools": len(tools),
                "resources": len(resources),
                "tool_names": [t.name for t in tools],
            }

        log.info("MCP SSE transport mounted at /mcp/sse")
        return True
    except ImportError:
        log.info("mcp package not installed; SSE transport disabled. Install the mcp package to enable it.")
        return False
    except Exception as e:
        log.warning("Failed to mount MCP SSE transport: %s", e)
        return False


# ═════════════════════════════════════════════════════════════════════════════
# STDIO TRANSPORT — For Claude Desktop / IDE integrations
# ═════════════════════════════════════════════════════════════════════════════


async def _run_stdio():
    """Run the MCP server over stdio (standard transport for desktop clients)."""
    from mcp.server.stdio import stdio_server

    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == "__main__":
    asyncio.run(_run_stdio())
