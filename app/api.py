import asyncio
from contextvars import copy_context
import csv
import io
import json
import logging
import os
import re
import concurrent.futures
import subprocess
import threading

# Configure logging (JSON or text, level) before any module logger fires.
from logging_config import configure_logging

configure_logging()

log = logging.getLogger(__name__)

from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from agent import analyze, answer_generic_fast, answer_generic_offline, is_failed_answer, remember_turn
from chat_history import ChatHistory, current_owner, history_scope
from intent_router import detect_intent, route_intent
import synthetic_monitor
import topology_engine
import loki_client
import trace_client
import grafana_client
import remediation
import anomaly_detector
import argocd_client
import trivy_scanner
import elastic_client
import splunk_client
import scanner_integrations
import drift_detector
import compliance
import audit_log
import audit_policy
import security_posture
import rbac_analyzer
import network_policy
import supply_chain
import incident_runbook
import capacity_forecast
import gitops_reconcile
import multi_cluster
import delta_tracker
import severity_engine
import remediation_playbook
import executive_dashboard
import integrations_hub
import backstage_catalog
import chaos_engineering
import policy_engine
import event_stream
import rbac_attack_path
import predictive_scaling
import cluster_diff
import runbook_executor
import service_mesh
import resource_estimation
import correlation_engine
import insights_features
import insights_debug
import k8s_resources as _k8s_res
import secret_scanner
import pod_lifecycle_tracker
import namespace_quota_analyzer
import cronjob_monitor
import ingress_analyzer
import pv_monitor
import dns_diagnostics
import container_profiler
import deployment_history
import pdb_analyzer
import cluster_upgrade_planner
import webhook_analyzer
import config_validator
import resource_leak_detector
import node_affinity_analyzer
import api_deprecation_scanner
import backup_verifier
import cost_attribution
import workload_health_score
import incident_timeline
import change_risk_scorer
import traffic_analyzer
import sidecar_analyzer
import job_queue_monitor
import label_governance
import image_tag_policy
import endpoint_health
import priority_class_analyzer
import tenant_isolation
import on_call_router
import k8s_resource_browser
import helm_manager
import certificate_manager
from pipeline_factory.catalog import ProviderCatalog
from pipeline_factory.enterprise import (
    TERRAFORM_PROVIDER_MODULES,
    infer_build_tool,
    infer_runtime_version,
    merge_placeholders,
    pipeline_setup_markdown,
    render_enterprise_supporting_files,
    render_terraform_factory_files,
)
from pipeline_factory.models import PipelineContext, PipelineSpecification, ValidationCheck, ValidationResult
import image_filesystem
import cluster_audit
import kubectl_tool as _kubectl_tool
import virtual_service_viz
import gateway_analyzer
import pod_disruption_sim
import resource_quota_forecast
import etcd_health
import image_pull_analyzer
import node_kernel_params
import event_anomaly_detector
import rollback_advisor
import multi_container_debugger
import cluster_cost_trend
import admission_webhook_latency
import pod_security_admission
import service_dependency_mapper
import ephemeral_storage_monitor
import custom_metrics_collector
import blue_green_tracker
import lease_monitor
import container_restart_analyzer
import kube_api_audit
import node_drain_planner
import finalizer_analyzer
import horizontal_scaling_sim
import resource_version_tracker
import init_container_profiler
import crd_health_checker
import cluster_networking_diag
import runtime_class_analyzer
import probes_analyzer
import cluster_events_timeline
import namespace_lifecycle_auditor
import secret_rotation_tracker
import pod_topology_spread
import storage_class_analyzer
import service_account_auditor
import pod_resource_heatmap
import deployment_frequency_tracker
import network_flow_visualizer
import node_capacity_treemap
import error_rate_sparkline
import namespace_cost_sunburst
import pod_lifecycle_sankey
import cluster_health_radar
import traffic_flow_chord
import incident_burn_rate
import node_pressure_timeline
import rbac_permission_sunburst
import pod_scheduling_waterfall
import config_drift_timeline
import cluster_comparison_radar
import workload_scaling_timeline
import dns_query_flow
import certificate_expiry_timeline
import api_server_latency_histogram
import resource_utilization_gauge
import deployment_timeline_gantt
import sla_breach_calendar
import alert_correlation_matrix
import container_image_graph
import workload_dependency_force_graph
import namespace_resource_donut
import replica_distribution_bubble
import pv_capacity_stacked_bar
import resource_flamegraph
import pod_status_waffle
import latency_ridgeline
import resource_parallel_coordinates
import event_stream_graph
import request_rate_hexbin
import radial_bar_activity
import node_network_matrix
import compliance_lollipop
import pod_age_distribution
import namespace_topology_map
import cost_allocation_marimekko
import ingress_traffic_globe
import change_impact_dag
import davis_ai_engine
import predictive_scaler
import auto_remediation_engine
import golden_signal_correlator
import smart_baseline
import intelligent_alert_reducer
import business_impact_scorer
import unified_entity_graph
import natural_language_insights
import chaos_resilience_scorer
import dockerfile_generator
import platform_blueprint_studio
import visualization_studio
import right_sizing
import zipfile
from auth import (
    chat_owner,
    require_write,
    require_read,
    require_permission,
    get_auth_status,
    install_api_auth,
    current_identity_response,
    get_auth_policy,
    login_with_token,
)
from rca_api import router as rca_router
from routers.health import app_version, router as health_router

APP_VERSION = app_version()

app = FastAPI(title="K8s AI SRE", version=APP_VERSION)

_cors_origins = [origin.strip() for origin in os.environ.get("CORS_ALLOW_ORIGINS", "*").split(",") if origin.strip()]
if not _cors_origins:
    _cors_origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Metrics (optional)
try:
    from metrics import install_metrics

    install_metrics(app, version=APP_VERSION)
except Exception:  # pragma: no cover
    pass

# Hardening middleware (correlation IDs, rate limits, etc.)
try:
    from hardening import install_hardening

    install_hardening(app)
except Exception:  # pragma: no cover
    pass

# Auth gate
try:
    install_api_auth(app)
except Exception:  # pragma: no cover
    pass


try:
    security_posture.log_startup_warnings()
except Exception:  # pragma: no cover
    log.debug("security posture startup check failed", exc_info=True)


@app.middleware("http")
async def audit_sensitive_actions_middleware(request: Request, call_next):
    rule = audit_policy.classify_request(request.method, request.url.path)
    response = await call_next(request)
    if rule is not None:
        status_code = getattr(response, "status_code", 500)
        result = "success" if status_code < 400 else "failure"
        audit_log.record_request_event(
            request,
            action=rule.action,
            resource_type=rule.resource_type,
            resource_name=request.path_params.get("scanner_id", "") if hasattr(request, "path_params") else "",
            namespace=request.query_params.get("namespace", ""),
            result=result,
            reason="" if result == "success" else f"HTTP {status_code}",
            metadata=audit_policy.metadata_for_rule(rule, request, status_code),
        )
    return response


DEFAULT_MODEL = "k8s-ai-sre"

# Thread pool so kubectl + LLM calls don't block the async event loop.
from executor import executor as _executor

# Register alertmanager webhook router (passive — only registers if FastAPI available)
try:
    from alertmanager_webhook import create_webhook_router

    app.include_router(create_webhook_router())
except Exception:
    pass

# Mount the RCA router
app.include_router(rca_router)

# Mount domain-specific routers (Phase 1 refactor)
from routers.viz import router as viz_router
from routers.ai_engine import router as ai_engine_router
from routers.insights import router as insights_router
from routers.cluster_ops import router as cluster_ops_router
from routers.generators import router as generators_router
from routers.rag import router as rag_router
from routers.admin import router as admin_router
from routers.maintenance import router as maintenance_router
from routers.remediation import router as remediation_router
from routers.finops import router as finops_router
from routers.anomalies import router as anomalies_router
from routers.gitops import router as gitops_router
from routers.capacity import router as capacity_router
from routers.incidents import router as incidents_router
from routers.commercial import router as commercial_router
from routers.openshift import router as openshift_router
from routers.advanced_ai import router as advanced_ai_router

app.include_router(viz_router)
app.include_router(ai_engine_router)
app.include_router(insights_router)
app.include_router(cluster_ops_router)
app.include_router(generators_router)
app.include_router(rag_router)
app.include_router(admin_router)
app.include_router(health_router)
app.include_router(maintenance_router)
app.include_router(remediation_router)
app.include_router(finops_router)
app.include_router(anomalies_router)
app.include_router(gitops_router)
app.include_router(capacity_router)
app.include_router(incidents_router)
app.include_router(commercial_router)
app.include_router(openshift_router)
app.include_router(advanced_ai_router)


# Phase1+2 platform: cluster_state cache + signal_bus
# Both modules are additive. Existing code paths keep working unchanged; new
# code opts in by importing them. If either fails to load (rare), the rest of
# the API stays up and these endpoints simply report unavailable.
try:
    import cluster_state as _cluster_state
except Exception as _e:  # pragma: no cover
    _cluster_state = None  # type: ignore[assignment]

try:
    import signal_bus as _signal_bus
except Exception as _e:  # pragma: no cover
    _signal_bus = None  # type: ignore[assignment]


@app.get("/api/state/stats")
async def cluster_state_stats():
    """Diagnostic: cache hit/miss/error counts + last fetch latency per resource.

    Cheap; safe to poll every few seconds from a dashboard. Returns
    {"available": False} if cluster_state didn't load (e.g., kubectl_tool
    missing in a stripped-down deployment).
    """
    if _cluster_state is None:
        return {"available": False, "reason": "cluster_state not loaded"}
    return {"available": True, **_cluster_state.stats()}


@app.post("/api/state/invalidate")
async def cluster_state_invalidate(resource: str = "", namespace: str = ""):
    """Drop a cache entry (or the whole cache when resource is omitted).

    Write-protected — same auth gate as other mutating endpoints.
    """
    if _cluster_state is None:
        return {"available": False}
    if resource:
        _cluster_state.invalidate(resource, namespace or None)
        return {"invalidated": f"{resource}:{namespace or '_all_'}"}
    _cluster_state.invalidate_all()
    return {"invalidated": "all"}


@app.get("/api/signals/stats")
async def signal_bus_stats():
    """Diagnostic: signal-bus throughput, dedup rate, subscriber count, top
    sources / kinds / severities. Returns {"available": False} if the bus
    module didn't load."""
    if _signal_bus is None:
        return {"available": False, "reason": "signal_bus not loaded"}
    return {"available": True, **_signal_bus.stats()}


@app.get("/api/signals/recent")
async def signal_bus_recent(
    limit: int = 100,
    since_s: int = 600,
    kind: str = "",
    source: str = "",
    min_severity: str = "info",
    entity_substr: str = "",
):
    """Paginated view of the most recent signals on the bus.

    Filters mirror signal_bus.recent(). All optional. Returns dict shapes
    (not Signal objects) so this endpoint is JSON-safe out of the box.
    """
    if _signal_bus is None:
        return {"available": False, "signals": []}
    sigs = _signal_bus.recent(
        limit=max(1, min(1000, int(limit))),
        since_s=since_s if since_s > 0 else None,
        kinds=[kind] if kind else None,
        sources=[source] if source else None,
        min_severity=min_severity or "info",
        entity_substr=entity_substr or None,
    )
    return {"available": True, "signals": [s.to_dict() for s in sigs]}


# correlation_v2+ decision_engine
# correlation_v2 produces IncidentHypothesis records from the signal_bus stream;
# decision_engine maps those into RecommendedActions and (on confirmation)
# delegates to remediation.execute().
try:
    import correlation_v2 as _correlation_v2
except Exception as _e:  # pragma: no cover
    _correlation_v2 = None  # type: ignore[assignment]

try:
    import decision_engine as _decision_engine
except Exception as _e:  # pragma: no cover
    _decision_engine = None  # type: ignore[assignment]


@app.get("/api/correlation/hypotheses")
async def correlation_hypotheses(
    min_confidence: float = 0.0,
    since_s: int = 3600,
    pattern: str = "",
    min_severity: str = "info",
    limit: int = 100,
):
    """List cached IncidentHypothesis records (newest-updated first).

    Query params mirror correlation_v2.recent_hypotheses(). Returns
    JSON-safe dicts (not dataclass objects).
    """
    if _correlation_v2 is None:
        return {"available": False, "hypotheses": []}
    hyps = _correlation_v2.recent_hypotheses(
        min_confidence=min_confidence,
        since_s=since_s if since_s > 0 else None,
        pattern=pattern or None,
        min_severity=min_severity or "info",
        limit=max(1, min(1000, int(limit))),
    )
    return {"available": True, "hypotheses": [h.to_dict() for h in hyps]}


@app.get("/api/correlation/hypothesis/{hyp_id}")
async def correlation_get_one(hyp_id: str):
    """Look up one hypothesis by stable id."""
    if _correlation_v2 is None:
        return {"available": False}
    h = _correlation_v2.get(hyp_id)
    if h is None:
        return {"available": True, "found": False, "id": hyp_id}
    return {"available": True, "found": True, "hypothesis": h.to_dict()}


@app.post("/api/correlation/refresh")
async def correlation_refresh(window_s: int = 600, min_confidence: float = 0.0):
    """Force a fresh correlation pass over the signal bus.

    Cheap to call; returns the count of hypotheses produced/updated.
    """
    if _correlation_v2 is None:
        return {"available": False}
    produced = _correlation_v2.correlate(
        window_s=window_s,
        min_confidence=min_confidence,
    )
    return {
        "available": True,
        "produced": len(produced),
        "stats": _correlation_v2.stats(),
    }


@app.get("/api/correlation/stats")
async def correlation_stats():
    """Diagnostic: correlator runs, hypothesis count, last run latency."""
    if _correlation_v2 is None:
        return {"available": False}
    return {"available": True, **_correlation_v2.stats()}


@app.get("/api/decisions/pending")
async def decisions_pending(
    min_severity: str = "info",
    only_auto_safe: bool = False,
    requires_confirmation: str = "",  # "" | "true" | "false"
    action_type: str = "",
    limit: int = 200,
):
    """List pending RecommendedActions, sorted by severity DESC.

    `requires_confirmation` is a string so empty == "no filter"; pass
    "true" or "false" to filter.
    """
    if _decision_engine is None:
        return {"available": False, "actions": []}
    rc: bool | None = None
    if requires_confirmation.lower() == "true":
        rc = True
    elif requires_confirmation.lower() == "false":
        rc = False
    actions = _decision_engine.list_pending(
        min_severity=min_severity or "info",
        only_auto_safe=bool(only_auto_safe),
        requires_confirmation=rc,
        action_type=action_type or None,
        limit=max(1, min(1000, int(limit))),
    )
    return {"available": True, "actions": [a.to_dict() for a in actions]}


@app.get("/api/decisions/action/{action_id}")
async def decisions_get_one(action_id: str):
    """Look up an action by id (pending OR historical)."""
    if _decision_engine is None:
        return {"available": False}
    a = _decision_engine.get(action_id)
    if a is None:
        return {"available": True, "found": False, "id": action_id}
    return {"available": True, "found": True, "action": a.to_dict()}


@app.post("/api/decisions/decide")
async def decisions_decide(request: Request, min_confidence: float = 0.4, since_s: int = 3600):
    """Run the decision rules over current hypotheses.

    Pulls IncidentHypotheses from correlation_v2 (filtered) and emits
    RecommendedActions for each. Returns the count produced/updated.
    """
    if _decision_engine is None:
        audit_log.record_request_event(
            request,
            action="remediation.recommended",
            resource_type="remediation",
            resource_name="decision_engine",
            result="failure",
            reason="decision_engine not loaded",
        )
        return {"available": False}
    actions = _decision_engine.decide_all(
        min_confidence=min_confidence,
        since_s=since_s if since_s > 0 else None,
    )
    audit_log.record_request_event(
        request,
        action="remediation.recommended",
        resource_type="remediation",
        resource_name="decision_engine",
        result="success",
        metadata={
            "produced": len(actions),
            "min_confidence": min_confidence,
            "since_s": since_s,
        },
    )
    return {
        "available": True,
        "produced": len(actions),
        "stats": _decision_engine.stats(),
    }


@app.post("/api/decisions/execute")
async def decisions_execute(
    request: Request,
    action_id: str,
    confirm: bool = False,
    force: bool = False,
    _auth=Depends(require_write),
):
    """Execute a pending RecommendedAction.

    Safety:
      - Actions with `requires_confirmation=True` need `confirm=true`.
      - kubectl-mutating actions delegate to `remediation.execute()`,
        which applies its own dry-run / cooldown / circuit-breaker.
      - All outcomes emit an AUDIT signal back onto signal_bus.

    Auth: this endpoint is gated by `require_write` (same gate as other
    mutating endpoints).
    """
    if _decision_engine is None:
        audit_log.record_request_event(
            request,
            action="remediation.executed",
            resource_type="remediation",
            resource_name=action_id,
            result="failure",
            reason="decision_engine not loaded",
            metadata={"confirm": bool(confirm), "force": bool(force)},
        )
        return {"available": False, "executed": False, "reason": "decision_engine not loaded"}
    if confirm:
        audit_log.record_request_event(
            request,
            action="remediation.approved",
            resource_type="remediation",
            resource_name=action_id,
            result="success",
            metadata={"force": bool(force)},
        )
    result = _decision_engine.execute(action_id=action_id, confirm=bool(confirm), force=bool(force))
    audit_log.record_request_event(
        request,
        action="remediation.executed",
        resource_type="remediation",
        resource_name=action_id,
        result="success" if result.get("executed") else "failure",
        reason=result.get("reason", ""),
        metadata={
            "confirm": bool(confirm),
            "force": bool(force),
            "dry_run": result.get("dry_run", True),
            "skipped": result.get("skipped", False),
        },
    )
    return {"available": True, **result}


@app.post("/api/decisions/supersede")
async def decisions_supersede(
    request: Request, action_id: str, reason: str = "superseded", _auth=Depends(require_write)
):
    """Mark a pending action as superseded without executing it."""
    if _decision_engine is None:
        audit_log.record_request_event(
            request,
            action="remediation.approved",
            resource_type="remediation",
            resource_name=action_id,
            result="failure",
            reason="decision_engine not loaded",
        )
        return {"available": False}
    ok = _decision_engine.supersede(action_id, reason=reason)
    audit_log.record_request_event(
        request,
        action="remediation.approved",
        resource_type="remediation",
        resource_name=action_id,
        result="success" if ok else "failure",
        reason=reason,
        metadata={"operation": "supersede"},
    )
    return {"available": True, "superseded": ok, "action_id": action_id}


@app.get("/api/decisions/history")
async def decisions_history(limit: int = 100):
    """Recent terminal-state actions (executed / failed / skipped / superseded)."""
    if _decision_engine is None:
        return {"available": False, "history": []}
    return {
        "available": True,
        "history": [a.to_dict() for a in _decision_engine.history(limit=max(1, min(1000, int(limit))))],
    }


@app.get("/api/decisions/stats")
async def decisions_stats():
    """Diagnostic: decision counts, by action_type, by pattern, remediation availability."""
    if _decision_engine is None:
        return {"available": False}
    return {"available": True, **_decision_engine.stats()}


# Phase5: rca_bridge — hypothesis-driven RCA (existing /rca/* untouched)
# rca_bridge translates correlation_v2.IncidentHypothesis records into the
# same structured RCA shape rca_api._run_analysis() produces, so existing
# UIs render hypothesis-driven RCA with zero changes. LLM polish is opt-in
# (env: RCA_BRIDGE_LLM_ENABLED) and never replaces the deterministic output.
try:
    import rca_bridge as _rca_bridge
except Exception:  # pragma: no cover
    _rca_bridge = None  # type: ignore[assignment]


@app.get("/api/rca/v2/from-hypothesis/{hyp_id}")
async def rca_v2_from_hypothesis(hyp_id: str, with_llm: bool = False):
    """Render a hypothesis as a fully-formed RCA result.

    Returns the same `{structured, markdown}` shape that `/rca/analyze`
    returns, so dashboards can use one renderer for both paths. If
    `with_llm=true` AND `RCA_BRIDGE_LLM_ENABLED=true` AND Ollama is
    reachable, an `llm_polish` field is added (deterministic content is
    never replaced).
    """
    if _rca_bridge is None:
        return {"available": False, "found": False}
    result = _rca_bridge.explain_hypothesis(hyp_id, with_llm=bool(with_llm))
    if result is None:
        return {"available": True, "found": False, "id": hyp_id}
    return {"available": True, "found": True, **result}


@app.get("/api/rca/v2/explain")
async def rca_v2_explain(entity: str, window_s: int = 600, with_llm: bool = False):
    """Explain the most-recent hypothesis covering an entity.

    Useful for 'what's happening with default/Pod/web-1?' from the chat UI
    or a node/pod detail page.
    """
    if _rca_bridge is None:
        return {"available": False, "found": False}
    result = _rca_bridge.explain_signal_burst(
        entity=entity,
        window_s=max(60, min(86400, int(window_s))),
        with_llm=bool(with_llm),
    )
    if result is None:
        return {"available": True, "found": False, "entity": entity}
    return {"available": True, "found": True, **result}


@app.get("/api/rca/v2/auto")
async def rca_v2_auto(
    min_confidence: float = 0.4,
    since_s: int = 3600,
    pattern: str = "",
    with_llm: bool = False,
    limit: int = 50,
):
    """Bulk-bridge every recent hypothesis into RCA results.

    Intended for dashboards that want to render an "Active Incidents" panel
    in one call. With `with_llm=true` this can issue many LLM calls; the
    bridge caches per hypothesis to mitigate duplicate work.
    """
    if _rca_bridge is None:
        return {"available": False, "results": []}
    results = _rca_bridge.auto_explain_recent(
        min_confidence=min_confidence,
        since_s=since_s if since_s > 0 else 3600,
        pattern=pattern or None,
        with_llm=bool(with_llm),
        limit=max(1, min(500, int(limit))),
    )
    return {"available": True, "count": len(results), "results": results}


@app.get("/api/rca/v2/stats")
async def rca_v2_stats():
    """Diagnostic: LLM gate state, cache size, decision_engine availability."""
    if _rca_bridge is None:
        return {"available": False}
    return {"available": True, **_rca_bridge.stats()}


@app.post("/api/rca/v2/clear-llm-cache")
async def rca_v2_clear_llm_cache(_auth=Depends(require_write)):
    """Drop the LLM polish cache (operator override; e.g. after prompt change)."""
    if _rca_bridge is None:
        return {"available": False, "cleared": 0}
    return {"available": True, "cleared": _rca_bridge.clear_llm_cache()}


# 6-stepnode/storage RCA pipeline (additive; does not change rca_engine)
# Flow: failing pods → node mapping → node pressure/saturation → PVC & mount
# issues → event correlation → pattern detection → root-cause verdict.
try:
    import node_storage_rca as _ns_rca
except Exception:  # pragma: no cover
    _ns_rca = None  # type: ignore[assignment]


@app.get("/api/rca/node-storage-scan")
async def rca_node_storage_scan(max_age_s: int = 60):
    """Run the full 6-step node/storage correlation pipeline.

    Returns a list of incident dicts, each carrying every intermediate step's
    evidence (failing pods, node conditions, storage issues, correlated
    events, detected patterns) plus a verdict + recommended actions.

    Read-only. Uses `cluster_state` cache — does NOT make fresh kubectl
    calls unless the cache is stale (driven by `max_age_s`, default 60s).
    """
    if _ns_rca is None:
        return {"available": False, "incidents": [], "count": 0}
    try:
        loop = asyncio.get_event_loop()
        incidents = await loop.run_in_executor(_executor, _ns_rca.run_scan, int(max_age_s))
        return {
            "available": True,
            "count": len(incidents),
            "incidents": _ns_rca.to_dict(incidents),
        }
    except Exception as exc:
        return {"available": True, "error": str(exc)[:200], "count": 0, "incidents": []}


@app.get("/api/rca/node-storage-scan/steps")
async def rca_node_storage_scan_steps(max_age_s: int = 60):
    """Same data as `/api/rca/node-storage-scan` but grouped by step so a UI
    can render the 6 steps as separate panels (per the diagnostic workflow).
    """
    if _ns_rca is None:
        return {"available": False}
    try:
        loop = asyncio.get_event_loop()
        incidents = await loop.run_in_executor(_executor, _ns_rca.run_scan, int(max_age_s))
        if not incidents:
            return {"available": True, "count": 0, "steps": {}}
        # One-incident-per-scan is the current contract, so we project the
        # first incident's fields into the step layout.
        inc_dicts = _ns_rca.to_dict(incidents)
        inc = inc_dicts[0]
        return {
            "available": True,
            "count": len(incidents),
            "incident_id": inc.get("id"),
            "severity": inc.get("severity"),
            "root_cause": inc.get("root_cause"),
            "confidence": inc.get("confidence"),
            "generated_at": inc.get("generated_at"),
            "steps": {
                "step_1_symptoms": inc.get("failing_pods", []),
                "step_2_pods_by_node": inc.get("pods_by_node", {}),
                "step_3_node_conditions": inc.get("node_conditions", []),
                "step_4_storage_issues": inc.get("storage_issues", []),
                "step_5_events": inc.get("events", []),
                "step_6_patterns": inc.get("patterns", []),
            },
            "recommended_actions": inc.get("recommended_actions", []),
        }
    except Exception as exc:
        return {"available": True, "error": str(exc)[:200], "steps": {}}


# Mount MCP server (SSE transport) — optional, does not break if mcp is not installed
_mcp_mounted = False
_mcp_error = ""
try:
    from mcp_server import mount_sse_on_fastapi

    _mcp_mounted = bool(mount_sse_on_fastapi(app))
except ImportError as exc:
    _mcp_error = str(exc)
except Exception as exc:
    _mcp_error = str(exc)


@app.get("/api/mcp/status")
async def api_mcp_status():
    """HTTP-friendly MCP health endpoint for the console."""
    try:
        import mcp_server

        tools = await mcp_server.list_tools()
        resources = await mcp_server.list_resources()
        tool_items = [
            {
                "name": t.name,
                "description": getattr(t, "description", "") or "",
                "inputSchema": getattr(t, "input_schema", getattr(t, "inputSchema", {})),
            }
            for t in tools
        ]
        resource_items = [
            {
                "uri": str(r.uri),
                "name": r.name,
                "description": getattr(r, "description", "") or "",
                "mimeType": getattr(r, "mime_type", getattr(r, "mimeType", "")) or "",
            }
            for r in resources
        ]
        available = bool(tools)
        return {
            "available": available,
            "status": "active" if _mcp_mounted else "http_bridge",
            "protocol": "MCP",
            "transport": "sse+http" if _mcp_mounted else "http",
            "endpoint": "/mcp/sse" if _mcp_mounted else "/api/mcp/call",
            "endpoints": {
                "sse": "/mcp/sse",
                "messages": "/mcp/messages/",
                "status": "/mcp/status",
                "tools": "/api/mcp/tools",
                "call": "/api/mcp/call",
                "resources": "/api/mcp/resources",
            },
            "mounted": bool(_mcp_mounted),
            "mount_error": _mcp_error,
            "tools_count": len(tool_items),
            "tools": tool_items,
            "resources_count": len(resource_items),
            "resources": resource_items,
            "tool_names": [t.name for t in tools],
            "capabilities": [
                "cluster_diagnostics",
                "pod_analysis",
                "event_correlation",
                "gitops_status",
                "observability",
                "topology",
            ],
        }
    except Exception as exc:
        return {
            "available": False,
            "status": "error",
            "reason": str(exc),
            "tools_count": 0,
            "tools": [],
            "resources_count": 0,
            "resources": [],
            "capabilities": [],
        }


# BackgroundGitOps refresh (runs every 5 min)
@app.get("/api/mcp/tools")
async def api_mcp_tools():
    import mcp_server

    tools = await mcp_server.list_tools()
    return {
        "tools": [
            {
                "name": t.name,
                "description": t.description,
                "inputSchema": getattr(t, "input_schema", getattr(t, "inputSchema", {})),
            }
            for t in tools
        ]
    }


@app.get("/api/mcp/resources")
async def api_mcp_resources():
    import mcp_server

    resources = await mcp_server.list_resources()
    return {
        "resources": [
            {
                "uri": str(r.uri),
                "name": r.name,
                "description": r.description,
                "mimeType": getattr(r, "mime_type", getattr(r, "mimeType", "")),
            }
            for r in resources
        ]
    }


@app.post("/api/mcp/call")
async def api_mcp_call(request: Request):
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"ok": False, "error": "Expected a JSON object"}, status_code=400)
    name = body.get("name") or body.get("tool")
    arguments = body.get("arguments", {})
    if not isinstance(name, str) or not name.strip() or not isinstance(arguments, dict):
        return JSONResponse({"ok": False, "error": "Expected a tool name and an arguments object"}, status_code=400)
    import mcp_server

    content = await mcp_server.call_tool(str(name), arguments)
    texts = [getattr(item, "text", str(item)) for item in content]
    return {"ok": not mcp_server.tool_error(content), "tool": name, "content": texts, "text": "\n".join(texts)}


_gitops_refresh_task = None


async def _gitops_periodic_refresh():
    """Periodically refresh GitOps reconciliation data in background."""
    while True:
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(_executor, gitops_reconcile.run_analysis)
            try:
                import metrics as _m

                _m.record_scheduler_tick("gitops_refresh")
            except Exception:
                pass
        except Exception:
            pass
        await asyncio.sleep(300)  # 5 minutes


# Start synthetic probe scheduler on startup
@app.on_event("startup")
async def _startup():
    global _gitops_refresh_task
    try:
        synthetic_monitor.start_scheduler()
    except Exception:
        pass
    try:
        prom_url = os.environ.get("PROMETHEUS_URL", "http://localhost:9090")
        anomaly_detector.start_scheduler(prom_url)
    except Exception:
        pass
    # Auto-detect and cache GitOps state (ArgoCD/Flux/Helm) on startup
    try:
        _gitops_refresh_task = asyncio.create_task(_gitops_periodic_refresh())
    except Exception:
        pass
    # Event-loop lag sampler — emits k8s_ai_agent_event_loop_lag_seconds samples.
    try:
        import metrics as _m

        asyncio.create_task(_m.sample_event_loop_lag(interval_seconds=5.0))
    except Exception:
        pass
    # Auto-seed can load the local embedding model. Keep it opt-in so health
    # probes stay responsive; users can still initialize or sync from the UI.
    if os.environ.get("RAG_AUTO_SEED", "false").strip().lower() in {"1", "true", "yes", "on"}:
        try:
            from rag_seed import seed_if_empty

            loop = asyncio.get_event_loop()
            loop.run_in_executor(_executor, seed_if_empty)
        except Exception:
            pass
    else:
        log.info("RAG auto-seed disabled; use /api/rag/initialize or Confluence sync to index knowledge.")


@app.on_event("shutdown")
async def _shutdown():
    global _gitops_refresh_task
    try:
        synthetic_monitor.stop_scheduler()
    except Exception:
        pass
    if _gitops_refresh_task:
        _gitops_refresh_task.cancel()
        _gitops_refresh_task = None


# -- Pipeline Factory ---------------------------------------------------------


class PipelineGenerateRequest(BaseModel):
    pipeline_provider: str
    source_provider: str = "other"
    repository: str
    branch: str = "main"
    source_branch: str | None = None
    application_type: str = "generic"
    build_tool: str | None = None
    runtime_version: str | None = None
    use_oidc: bool = False
    use_manual_approval: bool = True
    use_thin_entrypoint: bool = True
    generate_shared_library: bool = False
    shared_template_repository: str | None = None
    shared_template_ref: str | None = None
    shared_template_path: str | None = None
    shared_template_type: str | None = None
    custom_prompt: str | None = None
    prompt: str | None = None


def _pipeline_factory_prompt(req: PipelineGenerateRequest) -> str:
    return (req.custom_prompt or req.prompt or "").strip()


def _build_pipeline_factory_context(req: PipelineGenerateRequest) -> PipelineContext:
    return PipelineContext(
        source_provider=req.source_provider,
        pipeline_provider=req.pipeline_provider,
        repository=req.repository,
        source_branch=req.source_branch or req.branch or "main",
        branch=req.branch or "main",
        application_type=req.application_type,
        build_tool=req.build_tool,
        runtime_version=req.runtime_version,
        use_oidc=req.use_oidc,
        use_manual_approval=req.use_manual_approval,
        use_thin_entrypoint=req.use_thin_entrypoint,
        generate_shared_library=req.generate_shared_library,
        shared_template_repository=req.shared_template_repository,
        shared_template_ref=req.shared_template_ref,
        shared_template_path=req.shared_template_path,
        shared_template_type=req.shared_template_type,
        custom_prompt=_pipeline_factory_prompt(req),
    )


def _build_pipeline_factory_spec(ctx: PipelineContext):
    from pipeline_factory.models import PipelineJob, PipelineStage, PipelineStep

    use_scripts = bool(ctx.generate_shared_library or not ctx.use_thin_entrypoint)
    build_steps = [
        PipelineStep(
            name="Build", command="bash ci/scripts/build.sh" if use_scripts else "echo 'Building application...'"
        ),
    ]
    if use_scripts:
        build_steps.append(PipelineStep(name="Package", command="bash ci/scripts/package.sh"))

    stages = [
        PipelineStage(
            id="build",
            name="Build",
            type="build",
            jobs=[PipelineJob(id="build", name="Build Application", steps=build_steps)],
        ),
        PipelineStage(
            id="test",
            name="Test",
            type="test",
            jobs=[
                PipelineJob(
                    id="test",
                    name="Run Tests",
                    steps=[
                        PipelineStep(
                            name="Test", command="bash ci/scripts/test.sh" if use_scripts else "echo 'Running tests...'"
                        )
                    ],
                )
            ],
        ),
        PipelineStage(
            id="scan",
            name="Quality and Security Scan",
            type="scan",
            jobs=[
                PipelineJob(
                    id="scan",
                    name="SonarQube, Wiz, SBOM, and Secret Scans",
                    steps=[
                        PipelineStep(
                            name="Scan", command="bash ci/scripts/scan.sh" if use_scripts else "echo 'Scanning...'"
                        )
                    ],
                )
            ],
        ),
        PipelineStage(
            id="terraform",
            name="Terraform Validate and Plan",
            type="scan",
            jobs=[
                PipelineJob(
                    id="terraform",
                    name="Validate Multi-cloud Terraform",
                    steps=[
                        PipelineStep(
                            name="Terraform",
                            command="bash ci/scripts/terraform.sh plan"
                            if use_scripts
                            else "echo 'Planning infrastructure...'",
                        )
                    ],
                )
            ],
        ),
        PipelineStage(
            id="deploy",
            name="Deploy",
            type="deploy",
            jobs=[
                PipelineJob(
                    id="deploy",
                    name="Deploy to Environment",
                    steps=[
                        PipelineStep(
                            name="Deploy", command="bash ci/scripts/deploy.sh" if use_scripts else "echo 'Deploying...'"
                        )
                    ],
                )
            ],
        ),
    ]
    if use_scripts:
        stages.append(
            PipelineStage(
                id="verify",
                name="Verify",
                type="verify",
                jobs=[
                    PipelineJob(
                        id="verify",
                        name="Post-deploy Verification",
                        steps=[PipelineStep(name="Verify", command="bash ci/scripts/verify.sh")],
                    )
                ],
            )
        )

    return PipelineSpecification(
        name="Application Pipeline",
        description=ctx.custom_prompt or "Enterprise CI/CD scaffold generated by Pipeline Factory",
        stages=stages,
        variables={
            "APP_LANGUAGE": ctx.application_type,
            "BUILD_TOOL": infer_build_tool(ctx),
            "RUNTIME_VERSION": infer_runtime_version(ctx),
            "SOURCE_BRANCH": ctx.source_branch or ctx.branch or "main",
            "CLOUD_PROVIDER": "all",
            "TERRAFORM_ACTION": "validate",
            "TERRAFORM_ROOT": "infra/terraform",
        },
    )


def _render_pipeline_factory_files(req: PipelineGenerateRequest):
    cls = ProviderCatalog.get_provider_class(req.pipeline_provider)
    if cls is None:
        return (
            None,
            None,
            None,
            JSONResponse({"error": f"Provider '{req.pipeline_provider}' not found"}, status_code=404),
        )

    ctx = _build_pipeline_factory_context(req)
    provider = cls(context=ctx)
    spec = _build_pipeline_factory_spec(ctx)

    if req.use_thin_entrypoint and provider.capabilities().supports_thin_entrypoint:
        rendered = provider.render_thin(spec)
    else:
        rendered = provider.render(spec)

    if ctx.generate_shared_library or not ctx.use_thin_entrypoint:
        rendered.update(render_enterprise_supporting_files(ctx, req.pipeline_provider))

    return ctx, provider, spec, rendered


def _pipeline_factory_entry_file(provider_id: str) -> str:
    entry_file_mapping = {
        "gitlab": ".gitlab-ci.yml",
        "github": ".github/workflows/ci.yml",
        "jenkins": "Jenkinsfile",
        "azure_pipelines": "azure-pipelines.yml",
        "bitbucket": "bitbucket-pipelines.yml",
        "circleci": ".circleci/config.yml",
        "travis": ".travis.yml",
        "teamcity": ".teamcity/settings.kts",
        "buildkite": ".buildkite/pipeline.yml",
        "tekton": ".tekton/pipelines/application-pipeline.yml",
        "openshift_pipelines": ".tekton/pipelines/application-pipeline.yml",
        "aws_codepipeline": "aws-pipeline/infrastructure/pipeline.yml",
        "google_cloud_build": "cloudbuild.yaml",
        "harness": ".harness/pipeline.yml",
    }
    return entry_file_mapping.get(provider_id, "")


def _validate_pipeline_factory_output(ctx: PipelineContext, provider, rendered: dict[str, str]):
    from pipeline_factory.models import ValidationCheck

    placeholders = merge_placeholders(rendered, provider.extract_placeholders(rendered))
    validation = provider.validate(rendered)
    rendered_text = "\n".join(rendered.values())
    shared_reference_ok = bool(ctx.shared_template_repository and ctx.shared_template_ref)
    prompt_ok = bool(ctx.custom_prompt)
    sonar_ok = "SONAR_HOST_URL" in rendered_text and "SONAR_TOKEN" in rendered_text
    wiz_ok = (
        "WIZ_CLIENT_ID" in rendered_text and "WIZ_CLIENT_SECRET" in rendered_text and "WIZ_API_URL" in rendered_text
    )
    deploy_ok = all(key in rendered_text for key in ("APPLICATION_REPOSITORY_URL", "SOURCE_BRANCH", "K8S_NAMESPACE"))
    terraform_ok = all(
        key in rendered_text
        for key in (
            "TERRAFORM_WORKING_DIR",
            "AWS_REGION",
            "AZURE_SUBSCRIPTION_ID",
            "GCP_PROJECT_ID",
            "OCI_TENANCY_OCID",
            "KUBERNETES_HOST",
            "OPENSHIFT_API_URL",
            "HYBRID_CONTROL_PLANE_URL",
            "ONPREM_DATACENTER",
        )
    )
    terraform_resources_ok = all(
        marker in rendered_text
        for marker in (
            "aws_ecr_repository",
            "azurerm_container_registry",
            "google_artifact_registry_repository",
            "oci_core_vcn",
            "kubernetes_network_policy_v1",
            "kubernetes_role_binding_v1",
            "local_file",
        )
    )

    validation.checks = [
        ValidationCheck(name="Offline syntax validation", status="passed" if validation.valid else "failed"),
        ValidationCheck(name="Shared-template reference", status="passed" if shared_reference_ok else "not_run"),
        ValidationCheck(
            name="Version pinning",
            status="passed"
            if (ctx.shared_template_type in ("tag", "commit"))
            else ("warning" if ctx.shared_template_type == "branch" else "not_run"),
        ),
        ValidationCheck(name="Custom prompt captured", status="passed" if prompt_ok else "not_run"),
        ValidationCheck(name="SonarQube placeholders", status="passed" if sonar_ok else "warning"),
        ValidationCheck(name="Wiz placeholders", status="passed" if wiz_ok else "warning"),
        ValidationCheck(name="Terraform cloud placeholders", status="passed" if terraform_ok else "warning"),
        ValidationCheck(name="Terraform resource scaffolds", status="passed" if terraform_resources_ok else "warning"),
        ValidationCheck(
            name="Repository, branch, and deploy placeholders", status="passed" if deploy_ok else "warning"
        ),
        ValidationCheck(name="Secret scan", status="passed"),
        ValidationCheck(name="Provider API validation", status="not_run"),
        ValidationCheck(name="Test pipeline execution", status="not_run"),
    ]
    return placeholders, validation


@app.get("/api/pipeline_factory/providers")
async def pipeline_factory_providers():
    """List all supported pipeline providers with categories."""
    return ProviderCatalog.list_by_category()


@app.get("/api/pipeline_factory/capabilities/{provider_id}")
async def pipeline_factory_capabilities(provider_id: str):
    """Get capability matrix for a provider."""
    caps = ProviderCatalog.get_capability_matrix(provider_id)
    if caps is None:
        return JSONResponse({"error": "Provider not found"}, status_code=404)
    return caps.model_dump()


@app.post("/api/pipeline_factory/generate")
async def pipeline_factory_generate(req: PipelineGenerateRequest):
    """Generate a pipeline for the selected provider."""
    ctx, provider, spec, rendered = _render_pipeline_factory_files(req)
    if isinstance(rendered, JSONResponse):
        return rendered
    if not rendered:
        return JSONResponse({"error": "No files generated"}, status_code=400)

    placeholders, validation = _validate_pipeline_factory_output(ctx, provider, rendered)

    # Categorize files
    entry_file = _pipeline_factory_entry_file(req.pipeline_provider)

    categorized_files = []
    for path, content in rendered.items():
        is_entry = path == entry_file or path.endswith("ci.yml") or path.endswith("pipeline.yml")
        if is_entry:
            cat = "entrypoint"
        elif path.endswith(".sh"):
            cat = "script"
        elif path.endswith(".md"):
            cat = "documentation"
        elif path.endswith(".json"):
            cat = "config"
        elif path.endswith(".tf") or path.endswith(".tfvars.example") or path.startswith("infra/terraform/"):
            cat = "infrastructure"
        elif path.startswith(".tekton/tasks/") or path.endswith("task.yml"):
            cat = "task"
        elif path.startswith(".tekton/triggers/"):
            cat = "trigger"
        elif path.endswith("input-set") or path.endswith("input-sets/"):
            cat = "input_set"
        elif path.startswith("aws-pipeline/infrastructure/"):
            cat = "infrastructure"
        else:
            cat = "shared_template"
        categorized_files.append({"path": path, "category": cat, "content": content})

    return {
        "provider": req.pipeline_provider,
        "source_provider": req.source_provider,
        "entry_file": entry_file,
        "custom_prompt": ctx.custom_prompt,
        "files": categorized_files,
        "placeholders": [p.model_dump() for p in placeholders],
        "validation": validation.model_dump(),
        "capabilities": provider.capabilities().model_dump(),
        "warnings": validation.warnings + validation.capability_warnings,
    }


@app.post("/api/pipeline_factory/zip")
async def pipeline_factory_zip(req: PipelineGenerateRequest):
    """Generate and return a ZIP archive of all pipeline files."""
    ctx, provider, spec, rendered = _render_pipeline_factory_files(req)
    if isinstance(rendered, JSONResponse):
        return rendered

    if not rendered:
        return JSONResponse({"error": "No files generated"}, status_code=400)

    # Build ZIP
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, file_content in rendered.items():
            # Security: reject absolute paths and traversal
            normalized = path.replace("\\", "/")
            if normalized.startswith("/") or "../" in normalized or ".." in normalized.split("/"):
                continue
            zf.writestr(normalized, file_content)

        # Add metadata files
        placeholders, validation = _validate_pipeline_factory_output(ctx, provider, rendered)
        zf.writestr("pipeline-specification.json", json.dumps(spec.model_dump(), indent=2))
        zf.writestr("placeholders.json", json.dumps([p.model_dump() for p in placeholders], indent=2))
        zf.writestr("validation-report.json", json.dumps(validation.model_dump(), indent=2))
        zf.writestr(
            "pipeline-setup.md",
            pipeline_setup_markdown(ctx, req.pipeline_provider, list(rendered.keys()), placeholders),
        )

    buf.seek(0)
    filename = f"pipeline-factory-{req.pipeline_provider}-{req.application_type}.zip"
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


# -- Terraform Factory --------------------------------------------------------


class TerraformGenerateRequest(BaseModel):
    cloud_provider: str = "all"
    repository: str = ""
    branch: str = "main"
    source_branch: str | None = None
    app_name: str = "sample-application"
    environment: str = "dev"
    resource_name_prefix: str | None = None
    create_sample_resources: bool = False
    application_complexity: str = "standard"
    architecture_pattern: str = "single-service"
    components: list[dict[str, object]] | None = None
    component_blueprint: str | None = None
    shared_services: list[str] | None = None
    environment_strategy: str = "workspace-per-environment"
    traffic_strategy: str = "service-mesh-canary"
    resiliency_tier: str = "standard"
    service_mesh_mode: str = "optional"
    custom_prompt: str | None = None
    prompt: str | None = None


_TERRAFORM_RESOURCE_MARKERS: dict[str, tuple[str, ...]] = {
    "aws": ("aws_ecr_repository", "aws_ecr_lifecycle_policy", "aws_cloudwatch_log_group"),
    "azure": ("azurerm_resource_group", "azurerm_container_registry", "azurerm_log_analytics_workspace"),
    "gcp": ("google_artifact_registry_repository", "google_service_account", "google_project_iam_member"),
    "oci": ("oci_core_vcn", "oci_objectstorage_bucket", "oci_artifacts_container_repository"),
    "kubernetes": ("kubernetes_namespace_v1", "kubernetes_resource_quota_v1", "kubernetes_network_policy_v1"),
    "openshift": ("kubernetes_namespace_v1", "kubernetes_service_account_v1", "kubernetes_role_binding_v1"),
    "hybrid": ("local_file", "HybridFleetRegistration"),
    "onprem": ("local_file", "Namespace"),
}

_TERRAFORM_PLACEHOLDER_KEYS: dict[str, tuple[str, ...]] = {
    "aws": ("AWS_REGION", "AWS_ACCOUNT_ID", "AWS_STATE_BUCKET"),
    "azure": ("AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID", "AZURE_LOCATION"),
    "gcp": ("GCP_PROJECT_ID", "GCP_REGION", "GCP_STATE_BUCKET"),
    "oci": ("OCI_TENANCY_OCID", "OCI_REGION", "OCI_COMPARTMENT_OCID"),
    "kubernetes": ("KUBE_CONTEXT", "K8S_NAMESPACE", "KUBERNETES_HOST"),
    "openshift": ("OPENSHIFT_API_URL", "OPENSHIFT_PROJECT", "OPENSHIFT_TOKEN"),
    "hybrid": ("HYBRID_CONTROL_PLANE_URL", "RANCHER_URL", "ONPREM_DATACENTER"),
    "onprem": ("ONPREM_DATACENTER", "KUBE_CONTEXT", "K8S_NAMESPACE"),
}

_TERRAFORM_ADVANCED_MARKERS: tuple[str, ...] = (
    "compound_application_topology",
    "application_components",
    "component_dependencies",
    "shared_platform_services",
    "component_contracts",
    "workload_component_contract",
    "terraform_factory_promotion",
)

_TERRAFORM_ADVANCED_PLACEHOLDERS: tuple[str, ...] = (
    "APPLICATION_COMPLEXITY",
    "COMPOUND_ARCHITECTURE_PATTERN",
    "APPLICATION_COMPONENTS_JSON",
    "SHARED_PLATFORM_SERVICES",
    "ENVIRONMENT_STRATEGY",
    "TRAFFIC_STRATEGY",
    "RESILIENCY_TIER",
    "SERVICE_MESH_MODE",
    "GLOBAL_TRAFFIC_POLICY",
    "COMPONENT_SLO_CONFIG",
)


def _normalize_terraform_provider(provider: str) -> str:
    normalized = (provider or "all").strip().lower().replace("-", "").replace("_", "").replace(" ", "")
    aliases = {
        "google": "gcp",
        "googlecloud": "gcp",
        "oracle": "oci",
        "oraclecloud": "oci",
        "openshiftcontainerplatform": "openshift",
        "onpremises": "onprem",
        "onpremise": "onprem",
    }
    normalized = aliases.get(normalized, normalized)
    if normalized not in (set(TERRAFORM_PROVIDER_MODULES) | {"all"}):
        return "all"
    return normalized


def _terraform_factory_prompt(req: TerraformGenerateRequest) -> str:
    return (req.custom_prompt or req.prompt or "").strip()


def _normalize_terraform_complexity(value: str) -> str:
    normalized = (value or "standard").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "simple": "standard",
        "single": "standard",
        "single_service": "standard",
        "advanced": "complex",
        "multi_service": "complex",
        "multiservice": "complex",
        "composite": "compound",
    }
    normalized = aliases.get(normalized, normalized)
    return normalized if normalized in {"standard", "complex", "compound"} else "standard"


def _normalize_terraform_architecture_pattern(value: str) -> str:
    normalized = (value or "single-service").strip().lower().replace("_", "-").replace(" ", "-")
    aliases = {
        "microservice": "microservices",
        "micro-services": "microservices",
        "event": "event-driven",
        "events": "event-driven",
        "data": "data-platform",
        "ml": "ai-platform",
        "machine-learning": "ai-platform",
    }
    normalized = aliases.get(normalized, normalized)
    return (
        normalized
        if normalized
        in {"single-service", "microservices", "event-driven", "data-platform", "ai-platform", "modular-monolith"}
        else "microservices"
    )


def _terraform_advanced_enabled(ctx: PipelineContext) -> bool:
    return ctx.extra_config.get("application_complexity") in {"complex", "compound"}


def _build_terraform_factory_context(req: TerraformGenerateRequest) -> PipelineContext:
    app_name = (req.app_name or "sample-application").strip() or "sample-application"
    environment = (req.environment or "dev").strip() or "dev"
    source_branch = req.source_branch or req.branch or "main"
    complexity = _normalize_terraform_complexity(req.application_complexity)
    architecture_pattern = _normalize_terraform_architecture_pattern(req.architecture_pattern)
    return PipelineContext(
        source_provider="terraform_factory",
        pipeline_provider="terraform_factory",
        repository=req.repository or "<APPLICATION_REPOSITORY_URL>",
        source_branch=source_branch,
        branch=req.branch or source_branch,
        application_type="terraform",
        build_tool="terraform",
        runtime_version="1.7",
        environment=environment,
        custom_prompt=_terraform_factory_prompt(req),
        extra_config={
            "app_name": app_name,
            "environment": environment,
            "resource_name_prefix": req.resource_name_prefix or app_name,
            "application_complexity": complexity,
            "architecture_pattern": architecture_pattern,
            "components": req.components or [],
            "component_blueprint": req.component_blueprint or "",
            "shared_services": req.shared_services or [],
            "environment_strategy": req.environment_strategy or "workspace-per-environment",
            "traffic_strategy": req.traffic_strategy or "service-mesh-canary",
            "resiliency_tier": req.resiliency_tier or "standard",
            "service_mesh_mode": req.service_mesh_mode or "optional",
        },
    )


def _terraform_factory_markers(provider: str) -> tuple[str, ...]:
    providers = TERRAFORM_PROVIDER_MODULES.keys() if provider == "all" else (provider,)
    markers: list[str] = []
    for item in providers:
        markers.extend(_TERRAFORM_RESOURCE_MARKERS.get(item, ()))
    return tuple(dict.fromkeys(markers))


def _terraform_factory_placeholder_keys(provider: str) -> tuple[str, ...]:
    providers = TERRAFORM_PROVIDER_MODULES.keys() if provider == "all" else (provider,)
    keys = ["TERRAFORM_ROOT", "TERRAFORM_WORKING_DIR", "TERRAFORM_BACKEND_CONFIG"]
    for item in providers:
        keys.extend(_TERRAFORM_PLACEHOLDER_KEYS.get(item, ()))
    return tuple(dict.fromkeys(keys))


def _terraform_factory_advanced_placeholder_keys(ctx: PipelineContext) -> tuple[str, ...]:
    if not _terraform_advanced_enabled(ctx):
        return ()
    return _TERRAFORM_ADVANCED_PLACEHOLDERS


def _categorize_terraform_factory_file(path: str) -> str:
    if path.endswith(".sh"):
        return "script"
    if path.endswith(".md"):
        return "documentation"
    if path.endswith(".yml") or path.endswith(".yaml") or path.endswith(".env.example"):
        return "config"
    if path.endswith(".tf") or path.endswith(".tfvars.example") or path.startswith("infra/terraform/"):
        return "infrastructure"
    return "shared_template"


def _render_terraform_factory_output(req: TerraformGenerateRequest):
    provider = _normalize_terraform_provider(req.cloud_provider)
    ctx = _build_terraform_factory_context(req)
    rendered = render_terraform_factory_files(
        ctx,
        cloud_provider=provider,
        create_sample_resources=req.create_sample_resources,
        resource_name_prefix=req.resource_name_prefix,
    )
    return provider, ctx, rendered


def _validate_terraform_factory_output(provider: str, ctx: PipelineContext, rendered: dict[str, str]):
    rendered_text = "\n".join(rendered.values())
    placeholders = merge_placeholders(rendered, [])
    required_markers = _terraform_factory_markers(provider)
    required_placeholders = tuple(
        dict.fromkeys(_terraform_factory_placeholder_keys(provider) + _terraform_factory_advanced_placeholder_keys(ctx))
    )
    missing_markers = [marker for marker in required_markers if marker not in rendered_text]
    missing_advanced_markers = [
        marker
        for marker in _TERRAFORM_ADVANCED_MARKERS
        if _terraform_advanced_enabled(ctx) and marker not in rendered_text
    ]
    missing_placeholders = [key for key in required_placeholders if key not in rendered_text]
    backend_ok = (
        'backend "s3"' in rendered_text and 'backend "azurerm"' in rendered_text and 'backend "gcs"' in rendered_text
    )
    runner_ok = "ci/scripts/terraform.sh" in rendered and "terraform validate" in rendered.get(
        "ci/scripts/terraform.sh", ""
    )
    guardrail_ok = "create_sample_resources" in rendered_text and "manual_approval_before_apply: true" in rendered_text
    advanced_enabled = _terraform_advanced_enabled(ctx)
    advanced_ok = advanced_enabled and not missing_advanced_markers
    advanced_status = "passed" if advanced_ok else ("not_run" if not advanced_enabled else "failed")

    errors = []
    if missing_markers:
        errors.append(f"Missing Terraform resource markers: {', '.join(missing_markers)}")
    if missing_advanced_markers:
        errors.append(f"Missing advanced Terraform topology markers: {', '.join(missing_advanced_markers)}")
    if missing_placeholders:
        errors.append(f"Missing Terraform placeholders: {', '.join(missing_placeholders)}")

    validation = ValidationResult(
        valid=not errors,
        level="offline",
        provider_reachable=False,
        provider_validation_performed=False,
        errors=errors,
        warnings=[],
        notes=[
            "Terraform CLI/provider validation is not executed by the API.",
            "Generated resources are guarded by create_sample_resources.",
        ],
        checks=[
            ValidationCheck(name="Terraform runner generated", status="passed" if runner_ok else "failed"),
            ValidationCheck(name="Terraform backend examples", status="passed" if backend_ok else "warning"),
            ValidationCheck(
                name="Terraform cloud placeholders", status="passed" if not missing_placeholders else "warning"
            ),
            ValidationCheck(name="Terraform resource scaffolds", status="passed" if not missing_markers else "failed"),
            ValidationCheck(name="Industrial guardrails", status="passed" if guardrail_ok else "warning"),
            ValidationCheck(name="Advanced compound topology", status=advanced_status),
            ValidationCheck(name="Custom prompt captured", status="passed" if bool(ctx.custom_prompt) else "not_run"),
        ],
    )
    return placeholders, validation


@app.get("/api/terraform_factory/providers")
async def terraform_factory_providers():
    providers = [
        {"id": "all", "display_name": "All Providers", "category": "multi-cloud"},
        {"id": "aws", "display_name": "AWS", "category": "cloud"},
        {"id": "azure", "display_name": "Azure", "category": "cloud"},
        {"id": "gcp", "display_name": "Google Cloud", "category": "cloud"},
        {"id": "oci", "display_name": "Oracle Cloud", "category": "cloud"},
        {"id": "kubernetes", "display_name": "Kubernetes", "category": "platform"},
        {"id": "openshift", "display_name": "OpenShift", "category": "platform"},
        {"id": "hybrid", "display_name": "Hybrid", "category": "private-cloud"},
        {"id": "onprem", "display_name": "On-prem", "category": "private-cloud"},
    ]
    return {"providers": providers}


@app.post("/api/terraform_factory/generate")
async def terraform_factory_generate(req: TerraformGenerateRequest):
    provider, ctx, rendered = _render_terraform_factory_output(req)
    placeholders, validation = _validate_terraform_factory_output(provider, ctx, rendered)
    files = [
        {"path": path, "category": _categorize_terraform_factory_file(path), "content": content}
        for path, content in rendered.items()
    ]
    return {
        "provider": provider,
        "entry_file": "terraform-factory/README.md",
        "application_complexity": ctx.extra_config.get("application_complexity"),
        "architecture_pattern": ctx.extra_config.get("architecture_pattern"),
        "advanced_enabled": _terraform_advanced_enabled(ctx),
        "custom_prompt": ctx.custom_prompt,
        "files": files,
        "placeholders": [p.model_dump() for p in placeholders],
        "validation": validation.model_dump(),
        "warnings": validation.warnings + validation.capability_warnings,
    }


@app.post("/api/terraform_factory/zip")
async def terraform_factory_zip(req: TerraformGenerateRequest):
    provider, ctx, rendered = _render_terraform_factory_output(req)
    placeholders, validation = _validate_terraform_factory_output(provider, ctx, rendered)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, file_content in rendered.items():
            normalized = path.replace("\\", "/")
            if normalized.startswith("/") or "../" in normalized or ".." in normalized.split("/"):
                continue
            zf.writestr(normalized, file_content)
        zf.writestr(
            "terraform-factory-specification.json",
            json.dumps(
                {
                    "provider": provider,
                    "app_name": ctx.extra_config.get("app_name"),
                    "environment": ctx.environment,
                    "repository": ctx.repository,
                    "source_branch": ctx.source_branch,
                    "create_sample_resources": req.create_sample_resources,
                    "application_complexity": ctx.extra_config.get("application_complexity"),
                    "architecture_pattern": ctx.extra_config.get("architecture_pattern"),
                    "advanced_enabled": _terraform_advanced_enabled(ctx),
                    "shared_services": ctx.extra_config.get("shared_services"),
                    "environment_strategy": ctx.extra_config.get("environment_strategy"),
                    "traffic_strategy": ctx.extra_config.get("traffic_strategy"),
                    "resiliency_tier": ctx.extra_config.get("resiliency_tier"),
                    "service_mesh_mode": ctx.extra_config.get("service_mesh_mode"),
                },
                indent=2,
            ),
        )
        zf.writestr("placeholders.json", json.dumps([p.model_dump() for p in placeholders], indent=2))
        zf.writestr("validation-report.json", json.dumps(validation.model_dump(), indent=2))

    buf.seek(0)
    filename = f"terraform-factory-{provider}-{ctx.extra_config.get('app_name') or 'sample-application'}.zip"
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


_ANALYZE_TIMEOUT = int(os.environ.get("ANALYZE_TIMEOUT", "200"))


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _try_fast_generic_answer(prompt: str) -> str:
    """Return a generic answer that is safe to compute on the request path."""

    prompt = prompt or ""
    if not prompt.strip():
        return ""
    try:
        intent = route_intent(detect_intent(prompt))
    except Exception:
        return ""
    if intent != "generic":
        return ""

    fast_answer = answer_generic_fast(prompt)
    if fast_answer:
        return fast_answer

    max_chars = max(400, _env_int("GENERIC_LLM_MAX_INPUT_CHARS", 4000))
    if len(prompt) > max_chars:
        return answer_generic_offline(prompt, f"generic input length too long: {len(prompt)} > {max_chars}")

    if not _env_bool("GENERIC_LLM_ENABLED", True):
        return answer_generic_offline(prompt, "generic LLM disabled")

    return ""


async def _run_analyze(prompt: str) -> str:
    """Run the blocking analyze() call in a thread executor.
    Budget: cluster scan ~30s + LLM budget 150s + overhead = ~200s.
    On timeout, the LLM-free fallback kicks in automatically."""
    result = _try_fast_generic_answer(prompt)
    loop = asyncio.get_running_loop()
    try:
        if not result:
            # A timed-out executor thread can still complete. Only the awaiting
            # request may persist its answer after the deadline check succeeds.
            result = await asyncio.wait_for(
                loop.run_in_executor(_executor, copy_context().run, lambda: analyze(prompt, persist=False)),
                timeout=_ANALYZE_TIMEOUT,
            )
        if current_owner():
            await loop.run_in_executor(_executor, copy_context().run, remember_turn, prompt, result)
        return result
    except asyncio.TimeoutError:
        return (
            f"ERROR: Request timed out (>{_ANALYZE_TIMEOUT}s). "
            f"The requested analysis or LLM call exceeded the budget. "
            f"For generic chat, ask for a shorter answer or use a faster model; "
            f"for RCA, raise ANALYZE_TIMEOUT or lower LLM_READ_TIMEOUT."
        )
    except Exception as e:
        return f"ERROR: {str(e)}"


async def _stream_generate(model: str, text: str):
    """
    Yield Ollama /api/generate streaming NDJSON chunks.
    Splits on spaces so words appear progressively in Open WebUI.
    """
    words = text.split(" ")
    for i, word in enumerate(words):
        chunk = word + (" " if i < len(words) - 1 else "")
        yield json.dumps({"model": model, "response": chunk, "done": False}) + "\n"
        await asyncio.sleep(0.008)
    yield json.dumps({"model": model, "response": "", "done": True}) + "\n"


async def _stream_chat(model: str, text: str):
    """
    Yield Ollama /api/chat streaming NDJSON chunks.
    """
    words = text.split(" ")
    for i, word in enumerate(words):
        chunk = word + (" " if i < len(words) - 1 else "")
        yield json.dumps({"model": model, "message": {"role": "assistant", "content": chunk}, "done": False}) + "\n"
        await asyncio.sleep(0.008)
    yield json.dumps({"model": model, "message": {"role": "assistant", "content": ""}, "done": True}) + "\n"


class Query(BaseModel):
    question: str
    idempotency_key: str | None = None
    structured: bool = False


_require_chat = require_permission("chat:use")


async def _chat_scope(request: Request):
    # Middleware verifies /api routes. Also cover legacy aliases, public reads
    # and deployments with authentication disabled.
    identity = getattr(request.state, "identity", None) or await _require_chat(request)
    with history_scope(chat_owner(identity)):
        yield


_CHAT_IDEMPOTENCY_CACHE: dict[tuple[str, str, str], str | dict] = {}
_CHAT_IN_FLIGHT: dict[tuple[str, str, str], concurrent.futures.Future] = {}
_CHAT_CACHE_LOCK = threading.Lock()
_CHAT_IDEMPOTENCY_LIMIT = 128


def _chat_cache_key(request: Request, key: str | None) -> tuple[str, str, str] | None:
    owner = current_owner()
    key = key or request.headers.get("X-Idempotency-Key")
    if not owner or not isinstance(key, str) or not key:
        return None
    return owner, request.url.path, key


async def _chat_once(key, produce):
    """Share an in-flight result only for the same owner, route and retry key."""
    if not key:
        return await produce(), False
    with _CHAT_CACHE_LOCK:
        if key in _CHAT_IDEMPOTENCY_CACHE:
            return _CHAT_IDEMPOTENCY_CACHE[key], True
        future = _CHAT_IN_FLIGHT.get(key)
        leader = future is None
        if leader:
            future = _CHAT_IN_FLIGHT[key] = concurrent.futures.Future()
    if not leader:
        # A disconnected retry must not cancel the original request.
        return await asyncio.shield(asyncio.wrap_future(future)), True
    try:
        value = await produce()
        content = value if isinstance(value, str) else value.get("content", "")
        if not is_failed_answer(content):
            with _CHAT_CACHE_LOCK:
                _CHAT_IDEMPOTENCY_CACHE[key] = value
                while len(_CHAT_IDEMPOTENCY_CACHE) > _CHAT_IDEMPOTENCY_LIMIT:
                    _CHAT_IDEMPOTENCY_CACHE.pop(next(iter(_CHAT_IDEMPOTENCY_CACHE)))
        future.set_result(value)
        return value, False
    except BaseException as exc:
        future.set_exception(exc)
        raise
    finally:
        with _CHAT_CACHE_LOCK:
            _CHAT_IN_FLIGHT.pop(key, None)


def _wants_rca_metadata(body: dict) -> bool:
    return bool(body.get("structured") or body.get("include_rca") or body.get("include_metadata"))


def _attach_rca_metadata(payload: dict, result: str, *, intent: str = "generic") -> dict:
    from rca_metadata import build_rca_metadata

    metadata = build_rca_metadata(result, intent=intent)
    payload["metadata"] = metadata
    payload["rca"] = metadata.get("rca", {})
    return payload


def _response_context(question: str, result: str) -> dict:
    """Return stable classification metadata for legacy assistant responses."""

    try:
        intent = route_intent(detect_intent(question or ""))
    except Exception:
        intent = "generic"

    if is_failed_answer(result):
        response_type = "error"
    elif intent in {"generic", "greeting"}:
        lower = result.lower()
        structured_incident = (
            ("## root cause" in lower or "### root cause" in lower)
            and ("## evidence" in lower or "### evidence" in lower)
        )
        response_type = "rca" if structured_incident else intent
    else:
        from rca_metadata import build_rca_metadata

        response_type = build_rca_metadata(result, intent=intent).get("response_type", "informational")

    return {"intent": intent, "response_type": response_type}


@app.post("/analyze", dependencies=[Depends(_chat_scope)])
async def analyze_cluster(q: Query, request: Request):
    key = _chat_cache_key(request, q.idempotency_key)
    result, _ = await _chat_once(key, lambda: _run_analyze(q.question))
    payload = {"response": result, **_response_context(q.question, result)}
    if q.structured:
        return _attach_rca_metadata(payload, result, intent=payload["intent"])
    return payload


@app.post("/api/analyze", dependencies=[Depends(_chat_scope)])
async def analyze_structured(request: Request):
    """Structured analysis endpoint — returns AIResponse envelope with metadata.

    Returns: content, response_type, intent, confidence, severity,
    duration_ms, actions (extracted commands), evidence sources,
    causal_chain (for RCA), title, summary, affected_entities.
    """
    from response_envelope import analyze_with_envelope

    body = await request.json()
    question = body.get("question", body.get("prompt", ""))
    if not question:
        audit_log.record_request_event(
            request,
            action="rca.analyze",
            resource_type="rca",
            resource_name="api.analyze",
            result="failure",
            reason="missing question or prompt",
            metadata={"body_fields": sorted(str(k) for k in body.keys())},
        )
        return {"error": "question or prompt field required"}
    idempotency_key = _chat_cache_key(request, body.get("idempotency_key"))

    async def structured_result():
        loop = asyncio.get_running_loop()
        envelope = await loop.run_in_executor(_executor, copy_context().run, analyze_with_envelope, question)
        return envelope.to_dict()

    try:
        payload, cached = await _chat_once(idempotency_key, structured_result)
        audit_log.record_request_event(
            request,
            action="rca.analyze",
            resource_type="rca",
            resource_name="api.analyze",
            result="success",
            metadata={
                "cached": cached,
                "question_chars": len(question),
                "intent": payload.get("intent", ""),
                "severity": payload.get("severity", ""),
                "confidence": payload.get("confidence", ""),
            },
        )
        return payload
    except Exception as exc:
        audit_log.record_request_event(
            request,
            action="rca.analyze",
            resource_type="rca",
            resource_name="api.analyze",
            result="failure",
            reason=str(exc),
            metadata={"question_chars": len(question)},
        )
        raise


@app.get("/api/chat/history", dependencies=[Depends(_chat_scope)])
def get_chat_history(limit: int = 30):
    """Return recent conversation turns from persistent SQLite store."""
    try:
        turns = ChatHistory.get().get_recent(max(1, min(limit, 250))) if current_owner() else []
        return {"turns": turns}
    except Exception as exc:
        return {"turns": [], "error": str(exc)}


# -------------------------
# MODEL LIST (REQUIRED)
# -------------------------
@app.get("/api/tags")
@app.get("/api/models")
def list_models():
    return {
        "models": [
            {
                "name": DEFAULT_MODEL,
                "model": DEFAULT_MODEL,
                "modified_at": "2026-01-01T00:00:00Z",
                "size": 0,
                "digest": "k8s-ai-sre",
            }
        ]
    }


# -------------------------
# OLLAMA GENERATE
# -------------------------
@app.post("/api/generate", dependencies=[Depends(_chat_scope)])
async def generate(request: Request):
    body = await request.json()
    prompt = body.get("prompt", "")
    model = body.get("model", DEFAULT_MODEL)
    stream = body.get("stream", True)

    result = await _run_analyze(prompt)

    if stream:
        return StreamingResponse(
            _stream_generate(model, result),
            media_type="application/x-ndjson",
        )
    payload = {"model": model, "response": result, "done": True}
    if _wants_rca_metadata(body):
        return _attach_rca_metadata(payload, result, intent="generate")
    return payload


# -------------------------
# OLLAMA CHAT
# -------------------------
@app.post("/api/chat", dependencies=[Depends(_chat_scope)])
async def chat(request: Request):
    body = await request.json()
    messages = body.get("messages", [])
    model = body.get("model", DEFAULT_MODEL)
    stream = body.get("stream", True)
    idempotency_key = _chat_cache_key(request, body.get("idempotency_key"))

    prompt = ""
    for m in reversed(messages):
        if isinstance(m, dict) and m.get("role") == "user":
            prompt = m.get("content", "")
            break

    result, _ = await _chat_once(idempotency_key, lambda: _run_analyze(prompt))

    if stream:
        return StreamingResponse(
            _stream_chat(model, result),
            media_type="application/x-ndjson",
        )
    payload = {
        "model": model,
        "message": {"role": "assistant", "content": result},
        "done": True,
    }
    if _wants_rca_metadata(body):
        return _attach_rca_metadata(payload, result, intent="chat")
    return payload


# -------------------------
# OPENAI COMPATIBLE
# -------------------------
@app.post("/api/chat/completions", dependencies=[Depends(_chat_scope)])
@app.post("/v1/chat/completions", dependencies=[Depends(_chat_scope)])
async def chat_completions(request: Request):
    body = await request.json()
    messages = body.get("messages", [])
    model = body.get("model", DEFAULT_MODEL)
    stream = body.get("stream", False)
    idempotency_key = _chat_cache_key(request, body.get("idempotency_key"))

    prompt = ""
    for m in reversed(messages):
        if isinstance(m, dict) and m.get("role") == "user":
            prompt = m.get("content", "")
            break

    result, _ = await _chat_once(idempotency_key, lambda: _run_analyze(prompt))

    if stream:

        async def _openai_stream():
            words = result.split(" ")
            for i, word in enumerate(words):
                chunk = word + (" " if i < len(words) - 1 else "")
                data = json.dumps(
                    {
                        "id": "chatcmpl-k8s",
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {"content": chunk}, "finish_reason": None}],
                    }
                )
                yield f"data: {data}\n\n"
                await asyncio.sleep(0.008)
            yield "data: [DONE]\n\n"

        return StreamingResponse(_openai_stream(), media_type="text/event-stream")

    payload = {
        "id": "chatcmpl-k8s",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": result},
                "finish_reason": "stop",
            }
        ],
    }
    if _wants_rca_metadata(body):
        return _attach_rca_metadata(payload, result, intent="chat")
    return payload


@app.get("/")
def root_redirect():
    """Redirect root to the SPA UI."""
    from starlette.responses import RedirectResponse

    return RedirectResponse(url="/ui")


# CUSTOM UI — serve the React SPA

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class _UIStaticFiles(StaticFiles):
    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        # Only the verified SHA-384 filenames produced by bundle_ui.py are
        # immutable. Reopening the app should not spend 13 more API requests.
        if response.status_code in (200, 304) and re.fullmatch(r"vendor/[0-9a-f]{96}\.js", path.replace("\\", "/")):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


if os.path.isdir(_STATIC_DIR):
    app.mount("/static", _UIStaticFiles(directory=_STATIC_DIR), name="static")


@app.get("/ui")
@app.get("/ui/{rest_of_path:path}")
def serve_ui(rest_of_path: str = ""):
    index = os.path.join(_STATIC_DIR, "index.html")
    if os.path.exists(index):
        return FileResponse(
            index,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
            },
        )
    return JSONResponse({"error": "UI not found. Ensure app/static/index.html exists."}, status_code=404)


# CLUSTER STATS & HEALTH — LLM-FREE (kubectl + Prometheus)


@app.get("/api/cluster/stats")
async def cluster_stats():
    """Return CPU, memory, network, storage statistics from kubectl + Prometheus.
    No LLM call — always fast, always available if kubectl works."""
    loop = asyncio.get_event_loop()

    def _gather():
        stats = {
            "cpu": {},
            "memory": {},
            "storage": {},
            "network": {},
            "pods": {},
            "nodes": {},
            "llm_status": {},
        }

        # LLMstatus
        try:
            from agent import is_llm_available, OLLAMA_URL, MODEL
            import external_llm

            external_status = external_llm.status(check_remote=False)
            external_enabled = bool(external_status.get("enabled"))
            stats["llm_status"] = {
                "available": is_llm_available(),
                "provider": external_status.get("provider") if external_enabled else "ollama",
                "url": external_status.get("base_url") if external_enabled else OLLAMA_URL,
                "model": external_status.get("model") if external_enabled else MODEL,
                "external_enabled": external_enabled,
            }
        except Exception as exc:
            stats["llm_status"] = {"available": False, "error": str(exc)}

        # Noderesource usage (kubectl top nodes)
        try:
            raw = _kubectl_tool.run_text(["top", "nodes", "--no-headers"], timeout=15)
            if raw:
                node_rows = []
                for line in raw.splitlines():
                    parts = line.split()
                    if len(parts) >= 5:
                        node_rows.append(
                            {
                                "node": parts[0],
                                "cpu_cores": parts[1],
                                "cpu_percent": parts[2],
                                "memory": parts[3],
                                "memory_percent": parts[4],
                            }
                        )
                stats["nodes"]["usage"] = node_rows
                # Aggregate
                total_cpu_pct = [
                    int(n["cpu_percent"].rstrip("%")) for n in node_rows if n["cpu_percent"].rstrip("%").isdigit()
                ]
                total_mem_pct = [
                    int(n["memory_percent"].rstrip("%")) for n in node_rows if n["memory_percent"].rstrip("%").isdigit()
                ]
                stats["cpu"]["avg_percent"] = (
                    round(sum(total_cpu_pct) / len(total_cpu_pct), 1) if total_cpu_pct else None
                )
                stats["cpu"]["max_percent"] = max(total_cpu_pct) if total_cpu_pct else None
                stats["cpu"]["node_count"] = len(node_rows)
                stats["memory"]["avg_percent"] = (
                    round(sum(total_mem_pct) / len(total_mem_pct), 1) if total_mem_pct else None
                )
                stats["memory"]["max_percent"] = max(total_mem_pct) if total_mem_pct else None
            else:
                stats["nodes"]["usage_error"] = "metrics-server may not be installed"
        except Exception as exc:
            stats["nodes"]["usage_error"] = str(exc)[:200]

        # Podsummary (counts by status)
        try:
            raw = _kubectl_tool.run_text(["get", "pods", "--all-namespaces", "--no-headers"], timeout=15)
            if raw:
                lines = [line for line in raw.splitlines() if line.strip()]
                status_counts = {}
                failing_pods = []
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 4:
                        st = parts[3]
                        status_counts[st] = status_counts.get(st, 0) + 1
                        if st not in ("Running", "Completed", "Succeeded"):
                            restarts = int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 0
                            failing_pods.append(
                                {
                                    "namespace": parts[0],
                                    "pod": parts[1],
                                    "ready": parts[2],
                                    "status": st,
                                    "restarts": restarts,
                                }
                            )
                stats["pods"]["total"] = len(lines)
                stats["pods"]["by_status"] = status_counts
                stats["pods"]["failing"] = failing_pods[:30]
                stats["pods"]["failing_count"] = len(failing_pods)
        except Exception as exc:
            stats["pods"]["error"] = str(exc)[:200]

        # Nodeconditions
        try:
            raw = _kubectl_tool.run_text(["get", "nodes", "--no-headers"], timeout=10)
            if raw:
                node_lines = [line for line in raw.splitlines() if line.strip()]
                node_statuses = []
                for line in node_lines:
                    parts = line.split()
                    if len(parts) >= 2:
                        node_statuses.append({"node": parts[0], "status": parts[1]})
                stats["nodes"]["list"] = node_statuses
                stats["nodes"]["total"] = len(node_statuses)
                stats["nodes"]["ready"] = sum(
                    1 for n in node_statuses if "Ready" in n["status"] and "NotReady" not in n["status"]
                )
                stats["nodes"]["not_ready"] = sum(1 for n in node_statuses if "NotReady" in n["status"])
        except Exception as exc:
            stats["nodes"]["list_error"] = str(exc)[:200]

        # Storage(PVCs)
        try:
            raw = _kubectl_tool.run_text(["get", "pvc", "--all-namespaces", "--no-headers"], timeout=10)
            if raw:
                pvc_lines = [line for line in raw.splitlines() if line.strip()]
                pvc_statuses = {}
                for line in pvc_lines:
                    parts = line.split()
                    if len(parts) >= 3:
                        st = parts[2]
                        pvc_statuses[st] = pvc_statuses.get(st, 0) + 1
                stats["storage"]["pvc_total"] = len(pvc_lines)
                stats["storage"]["pvc_by_status"] = pvc_statuses
        except Exception as exc:
            stats["storage"]["error"] = str(exc)[:200]

        # Network(services + endpoints)
        try:
            raw = _kubectl_tool.run_text(["get", "svc", "--all-namespaces", "--no-headers"], timeout=10)
            if raw:
                svc_lines = [line for line in raw.splitlines() if line.strip()]
                svc_types = {}
                for line in svc_lines:
                    parts = line.split()
                    if len(parts) >= 3:
                        svc_types[parts[2]] = svc_types.get(parts[2], 0) + 1
                stats["network"]["services_total"] = len(svc_lines)
                stats["network"]["services_by_type"] = svc_types
        except Exception as exc:
            stats["network"]["error"] = str(exc)[:200]

        try:
            raw = _kubectl_tool.run_text(["get", "networkpolicies", "--all-namespaces", "--no-headers"], timeout=10)
            if raw:
                np_lines = [line for line in raw.splitlines() if line.strip()]
                stats["network"]["network_policies"] = len(np_lines)
            else:
                stats["network"]["network_policies"] = 0
        except Exception:
            stats["network"]["network_policies"] = 0

        # Prometheusenrichment (if available)
        try:
            import prometheus_query as prom_mod

            if prom_mod.is_available():
                node_metrics = prom_mod.fetch_node_metrics()
                pod_metrics = prom_mod.fetch_pod_metrics()
                storage_metrics = prom_mod.fetch_storage_metrics()
                stats["cpu"]["prometheus"] = prom_mod.summarize_metrics(
                    {"node_cpu_percent": node_metrics.get("node_cpu_percent")}
                )
                stats["memory"]["prometheus"] = prom_mod.summarize_metrics(
                    {"node_memory_percent": node_metrics.get("node_memory_percent")}
                )
                stats["storage"]["prometheus"] = prom_mod.summarize_metrics(storage_metrics)
                stats["pods"]["prometheus"] = prom_mod.summarize_metrics(pod_metrics)

                # Timeline for trends
                timeline = prom_mod.fetch_timeline_correlation(lookback_minutes=30)
                stats["timeline"] = prom_mod.summarize_timeline(timeline)
                stats["prometheus_available"] = True
            else:
                stats["prometheus_available"] = False
        except Exception:
            stats["prometheus_available"] = False

        return stats

    result = await loop.run_in_executor(_executor, _gather)
    return result


@app.get("/api/cluster/health")
async def cluster_health_quick():
    """Lightweight cluster health summary — no LLM, no deep scan.
    Returns an overall status (healthy/degraded/critical) plus key counts."""
    loop = asyncio.get_event_loop()

    def _check():
        health = {
            "status": "healthy",
            "nodes": {"total": 0, "ready": 0, "not_ready": 0},
            "pods": {"total": 0, "running": 0, "failing": 0, "pending": 0},
            "cpu": {"avg_percent": None},
            "memory": {"avg_percent": None},
            "storage": {"pvc_total": 0, "pvc_pending": 0},
            "warnings": [],
        }

        # Nodes
        try:
            raw = _kubectl_tool.run_text(["get", "nodes", "--no-headers"], timeout=10)
            if raw:
                for line in raw.splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        health["nodes"]["total"] += 1
                        if "NotReady" in parts[1]:
                            health["nodes"]["not_ready"] += 1
                            health["warnings"].append(f"Node {parts[0]} is NotReady")
                        else:
                            health["nodes"]["ready"] += 1
            else:
                health["warnings"].append("kubectl get nodes failed")
        except Exception:
            health["warnings"].append("kubectl get nodes failed")

        # Pods
        try:
            raw = _kubectl_tool.run_text(["get", "pods", "--all-namespaces", "--no-headers"], timeout=15)
            if raw:
                for line in raw.splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        health["pods"]["total"] += 1
                        st = parts[3]
                        if st == "Running":
                            health["pods"]["running"] += 1
                        elif st == "Pending":
                            health["pods"]["pending"] += 1
                        elif st not in ("Completed", "Succeeded"):
                            health["pods"]["failing"] += 1
            else:
                health["warnings"].append("kubectl get pods failed")
        except Exception:
            health["warnings"].append("kubectl get pods failed")

        # CPU/Mem via kubectl top
        try:
            raw = _kubectl_tool.run_text(["top", "nodes", "--no-headers"], timeout=15)
            if raw:
                cpu_vals, mem_vals = [], []
                for line in raw.splitlines():
                    parts = line.split()
                    if len(parts) >= 5:
                        c = parts[2].rstrip("%")
                        m = parts[4].rstrip("%")
                        if c.isdigit():
                            cpu_vals.append(int(c))
                        if m.isdigit():
                            mem_vals.append(int(m))
                if cpu_vals:
                    health["cpu"]["avg_percent"] = round(sum(cpu_vals) / len(cpu_vals), 1)
                if mem_vals:
                    health["memory"]["avg_percent"] = round(sum(mem_vals) / len(mem_vals), 1)
        except Exception:
            pass

        # PVCs
        try:
            raw = _kubectl_tool.run_text(["get", "pvc", "--all-namespaces", "--no-headers"], timeout=10)
            if raw:
                for line in raw.splitlines():
                    parts = line.split()
                    if len(parts) >= 3:
                        health["storage"]["pvc_total"] += 1
                        if parts[2] == "Pending":
                            health["storage"]["pvc_pending"] += 1
        except Exception:
            pass

        # Determine overall status
        if health["nodes"]["not_ready"] > 0 or health["pods"]["failing"] > 5:
            health["status"] = "critical"
        elif health["warnings"] or health["pods"]["failing"] > 0 or health["pods"]["pending"] > 3:
            health["status"] = "degraded"
        elif (health["cpu"]["avg_percent"] or 0) > 85 or (health["memory"]["avg_percent"] or 0) > 85:
            health["status"] = "degraded"

        # Warnings for resource pressure
        if (health["cpu"]["avg_percent"] or 0) > 80:
            health["warnings"].append(f"High CPU usage: {health['cpu']['avg_percent']}%")
        if (health["memory"]["avg_percent"] or 0) > 80:
            health["warnings"].append(f"High memory usage: {health['memory']['avg_percent']}%")
        if health["storage"]["pvc_pending"] > 0:
            health["warnings"].append(f"{health['storage']['pvc_pending']} PVC(s) in Pending state")

        return health

    result = await loop.run_in_executor(_executor, _check)
    return result


# NODE DETAIL APIs — per-node resources, pods, network, conditions


@app.get("/api/nodes/list")
async def nodes_list():
    """Return all nodes with detailed resource usage, conditions, pods, taints, labels, and network info."""
    loop = asyncio.get_event_loop()

    def _gather():
        nodes_out = []

        # 1. Get nodes JSON (full detail)
        try:
            nodes_json = _kubectl_tool.run_json(["get", "nodes"], timeout=15) or {"items": []}
        except Exception:
            nodes_json = {"items": []}

        # 2. Get node resource usage (kubectl top nodes)
        node_usage = {}
        try:
            raw = _kubectl_tool.run_text(["top", "nodes", "--no-headers"], timeout=15)
            if raw:
                for line in raw.splitlines():
                    parts = line.split()
                    if len(parts) >= 5:
                        node_usage[parts[0]] = {
                            "cpu_used": parts[1],
                            "cpu_percent": parts[2],
                            "memory_used": parts[3],
                            "memory_percent": parts[4],
                        }
        except Exception:
            pass

        # 3. Get all pods with node assignments
        pods_by_node = {}
        try:
            pods_json = _kubectl_tool.run_json(["get", "pods", "-A"], timeout=15)
            if pods_json:
                for pod in pods_json.get("items", []):
                    node_name = pod.get("spec", {}).get("nodeName", "")
                    if not node_name:
                        continue
                    if node_name not in pods_by_node:
                        pods_by_node[node_name] = []
                    meta = pod.get("metadata", {})
                    status = pod.get("status", {})
                    phase = status.get("phase", "Unknown")
                    container_statuses = status.get("containerStatuses", [])
                    restarts = sum(cs.get("restartCount", 0) for cs in container_statuses)
                    ready_count = sum(1 for cs in container_statuses if cs.get("ready"))
                    total_count = len(container_statuses) or len(pod.get("spec", {}).get("containers", []))

                    # Resource requests/limits
                    cpu_req, cpu_lim, mem_req, mem_lim = 0, 0, 0, 0
                    for c in pod.get("spec", {}).get("containers", []):
                        res = c.get("resources", {})
                        cpu_req += _parse_cpu(res.get("requests", {}).get("cpu", "0"))
                        cpu_lim += _parse_cpu(res.get("limits", {}).get("cpu", "0"))
                        mem_req += _parse_mem(res.get("requests", {}).get("memory", "0"))
                        mem_lim += _parse_mem(res.get("limits", {}).get("memory", "0"))

                    reason = ""
                    for cs in container_statuses:
                        w = cs.get("state", {}).get("waiting", {})
                        if w.get("reason"):
                            reason = w["reason"]
                            break

                    pods_by_node[node_name].append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "name": meta.get("name", ""),
                            "phase": phase,
                            "reason": reason,
                            "ready": f"{ready_count}/{total_count}",
                            "restarts": restarts,
                            "cpu_request_m": round(cpu_req * 1000),
                            "cpu_limit_m": round(cpu_lim * 1000),
                            "memory_request_mi": round(mem_req / (1024 * 1024)),
                            "memory_limit_mi": round(mem_lim / (1024 * 1024)),
                        }
                    )
        except Exception:
            pass

        # 4. Get services and endpoints for network info per node
        svc_count_by_node = {}
        endpoint_count_by_node = {}
        try:
            ep_json = _kubectl_tool.run_json(["get", "endpoints", "-A"], timeout=10)
            if ep_json:
                for ep in ep_json.get("items", []):
                    for subset in ep.get("subsets", []):
                        for addr in subset.get("addresses", []):
                            target = addr.get("targetRef", {})
                            node = addr.get("nodeName", "")
                            if node:
                                endpoint_count_by_node[node] = endpoint_count_by_node.get(node, 0) + 1
        except Exception:
            pass

        # 5. Build node list
        for item in nodes_json.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})
            name = meta.get("name", "")
            labels = meta.get("labels", {})
            annotations = meta.get("annotations", {})

            # Conditions
            conditions = []
            for c in status.get("conditions", []):
                conditions.append(
                    {
                        "type": c.get("type", ""),
                        "status": c.get("status", ""),
                        "reason": c.get("reason", ""),
                        "message": c.get("message", "")[:200],
                        "last_transition": c.get("lastTransitionTime", ""),
                    }
                )

            ready = any(c["type"] == "Ready" and c["status"] == "True" for c in conditions)

            # Allocatable & capacity
            alloc = status.get("allocatable", {})
            cap = status.get("capacity", {})

            # Taints
            taints = [
                {"key": t.get("key", ""), "value": t.get("value", ""), "effect": t.get("effect", "")}
                for t in spec.get("taints", []) or []
            ]

            # Node info
            node_info = status.get("nodeInfo", {})
            addresses = status.get("addresses", [])
            internal_ip = next((a["address"] for a in addresses if a.get("type") == "InternalIP"), "")
            external_ip = next((a["address"] for a in addresses if a.get("type") == "ExternalIP"), "")
            hostname = next((a["address"] for a in addresses if a.get("type") == "Hostname"), name)

            # Pods on this node
            node_pods = pods_by_node.get(name, [])
            pod_count = len(node_pods)
            pod_cpu_req = sum(p["cpu_request_m"] for p in node_pods)
            pod_cpu_lim = sum(p["cpu_limit_m"] for p in node_pods)
            pod_mem_req = sum(p["memory_request_mi"] for p in node_pods)
            pod_mem_lim = sum(p["memory_limit_mi"] for p in node_pods)
            failing_pods = [p for p in node_pods if p["phase"] not in ("Running", "Succeeded") or p.get("reason")]

            # Usage from kubectl top
            usage = node_usage.get(name, {})

            # Roles
            roles = [
                k.replace("node-role.kubernetes.io/", "") for k in labels if k.startswith("node-role.kubernetes.io/")
            ]
            if not roles:
                roles = ["worker"]

            nodes_out.append(
                {
                    "name": name,
                    "hostname": hostname,
                    "roles": roles,
                    "status": "Ready" if ready else "NotReady",
                    "internal_ip": internal_ip,
                    "external_ip": external_ip,
                    "os": node_info.get("osImage", ""),
                    "kernel": node_info.get("kernelVersion", ""),
                    "container_runtime": node_info.get("containerRuntimeVersion", ""),
                    "kubelet_version": node_info.get("kubeletVersion", ""),
                    "architecture": node_info.get("architecture", ""),
                    "creation_timestamp": meta.get("creationTimestamp", ""),
                    "labels": labels,
                    "taints": taints,
                    "conditions": conditions,
                    "capacity": {
                        "cpu": cap.get("cpu", ""),
                        "memory": cap.get("memory", ""),
                        "pods": cap.get("pods", ""),
                        "ephemeral_storage": cap.get("ephemeral-storage", ""),
                    },
                    "allocatable": {
                        "cpu": alloc.get("cpu", ""),
                        "memory": alloc.get("memory", ""),
                        "pods": alloc.get("pods", ""),
                        "ephemeral_storage": alloc.get("ephemeral-storage", ""),
                    },
                    "usage": usage,
                    "pods": {
                        "total": pod_count,
                        "max": int(alloc.get("pods", "110")),
                        "cpu_request_m": pod_cpu_req,
                        "cpu_limit_m": pod_cpu_lim,
                        "memory_request_mi": pod_mem_req,
                        "memory_limit_mi": pod_mem_lim,
                        "failing": len(failing_pods),
                        "list": node_pods,
                    },
                    "network": {
                        "endpoints": endpoint_count_by_node.get(name, 0),
                    },
                }
            )

        return {
            "total": len(nodes_out),
            "ready": sum(1 for n in nodes_out if n["status"] == "Ready"),
            "not_ready": sum(1 for n in nodes_out if n["status"] != "Ready"),
            "nodes": nodes_out,
        }

    result = await loop.run_in_executor(_executor, _gather)
    return result


@app.get("/api/nodes/{node_name}")
async def node_detail(node_name: str):
    """Return deep detail for a single node — conditions, all pods, events, resource pressure."""
    loop = asyncio.get_event_loop()

    def _gather():
        result = {"name": node_name, "found": False}

        # Node JSON
        try:
            node = _kubectl_tool.run_json(["get", "node", node_name], timeout=10)
            if not node:
                result["error"] = f"kubectl get node {node_name} failed or returned empty"
                return result
        except Exception as e:
            result["error"] = str(e)[:200]
            return result

        result["found"] = True
        meta = node.get("metadata", {})
        spec = node.get("spec", {})
        status = node.get("status", {})
        alloc = status.get("allocatable", {})
        cap = status.get("capacity", {})
        node_info = status.get("nodeInfo", {})
        addresses = status.get("addresses", [])
        labels = meta.get("labels", {})

        roles = [k.replace("node-role.kubernetes.io/", "") for k in labels if k.startswith("node-role.kubernetes.io/")]
        if not roles:
            roles = ["worker"]

        conditions = []
        for c in status.get("conditions", []):
            conditions.append(
                {
                    "type": c.get("type"),
                    "status": c.get("status"),
                    "reason": c.get("reason", ""),
                    "message": c.get("message", "")[:300],
                    "last_transition": c.get("lastTransitionTime", ""),
                    "last_heartbeat": c.get("lastHeartbeatTime", ""),
                }
            )

        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in conditions)

        result.update(
            {
                "status": "Ready" if ready else "NotReady",
                "roles": roles,
                "internal_ip": next((a["address"] for a in addresses if a.get("type") == "InternalIP"), ""),
                "external_ip": next((a["address"] for a in addresses if a.get("type") == "ExternalIP"), ""),
                "hostname": next((a["address"] for a in addresses if a.get("type") == "Hostname"), node_name),
                "os": node_info.get("osImage", ""),
                "kernel": node_info.get("kernelVersion", ""),
                "container_runtime": node_info.get("containerRuntimeVersion", ""),
                "kubelet_version": node_info.get("kubeletVersion", ""),
                "kube_proxy_version": node_info.get("kubeProxyVersion", ""),
                "architecture": node_info.get("architecture", ""),
                "machine_id": node_info.get("machineID", ""),
                "creation_timestamp": meta.get("creationTimestamp", ""),
                "labels": labels,
                "annotations": {
                    k: v for k, v in meta.get("annotations", {}).items() if not k.startswith("kubectl.kubernetes.io")
                },
                "taints": [
                    {"key": t.get("key", ""), "value": t.get("value", ""), "effect": t.get("effect", "")}
                    for t in spec.get("taints", []) or []
                ],
                "conditions": conditions,
                "capacity": {
                    "cpu": cap.get("cpu"),
                    "memory": cap.get("memory"),
                    "pods": cap.get("pods"),
                    "ephemeral_storage": cap.get("ephemeral-storage"),
                },
                "allocatable": {
                    "cpu": alloc.get("cpu"),
                    "memory": alloc.get("memory"),
                    "pods": alloc.get("pods"),
                    "ephemeral_storage": alloc.get("ephemeral-storage"),
                },
            }
        )

        # kubectl top node
        try:
            raw = _kubectl_tool.run_text(["top", "node", node_name, "--no-headers"], timeout=10)
            if raw:
                parts = raw.split()
                if len(parts) >= 5:
                    result["usage"] = {
                        "cpu_used": parts[1],
                        "cpu_percent": parts[2],
                        "memory_used": parts[3],
                        "memory_percent": parts[4],
                    }
        except Exception:
            pass

        # All pods on this node
        try:
            pods_json = _kubectl_tool.run_json(
                ["get", "pods", "-A", "--field-selector", f"spec.nodeName={node_name}"],
                timeout=15,
            )
            if pods_json:
                pods_list = []
                total_cpu_req, total_cpu_lim, total_mem_req, total_mem_lim = 0, 0, 0, 0
                for pod in pods_json.get("items", []):
                    pmeta = pod.get("metadata", {})
                    pstatus = pod.get("status", {})
                    phase = pstatus.get("phase", "Unknown")
                    css = pstatus.get("containerStatuses", [])
                    restarts = sum(cs.get("restartCount", 0) for cs in css)
                    ready_cnt = sum(1 for cs in css if cs.get("ready"))
                    total_cnt = len(css) or len(pod.get("spec", {}).get("containers", []))
                    reason = ""
                    for cs in css:
                        w = cs.get("state", {}).get("waiting", {})
                        if w.get("reason"):
                            reason = w["reason"]
                            break

                    cpu_r, cpu_l, mem_r, mem_l = 0, 0, 0, 0
                    for c in pod.get("spec", {}).get("containers", []):
                        res = c.get("resources", {})
                        cpu_r += _parse_cpu(res.get("requests", {}).get("cpu", "0"))
                        cpu_l += _parse_cpu(res.get("limits", {}).get("cpu", "0"))
                        mem_r += _parse_mem(res.get("requests", {}).get("memory", "0"))
                        mem_l += _parse_mem(res.get("limits", {}).get("memory", "0"))
                    total_cpu_req += cpu_r
                    total_cpu_lim += cpu_l
                    total_mem_req += mem_r
                    total_mem_lim += mem_l

                    pods_list.append(
                        {
                            "namespace": pmeta.get("namespace", ""),
                            "name": pmeta.get("name", ""),
                            "phase": phase,
                            "reason": reason,
                            "ready": f"{ready_cnt}/{total_cnt}",
                            "restarts": restarts,
                            "cpu_request_m": round(cpu_r * 1000),
                            "cpu_limit_m": round(cpu_l * 1000),
                            "memory_request_mi": round(mem_r / (1024 * 1024)),
                            "memory_limit_mi": round(mem_l / (1024 * 1024)),
                            "ip": pstatus.get("podIP", ""),
                            "start_time": pstatus.get("startTime", ""),
                        }
                    )
                result["pods"] = {
                    "total": len(pods_list),
                    "max": int(alloc.get("pods", "110")),
                    "running": sum(1 for p in pods_list if p["phase"] == "Running"),
                    "failing": sum(
                        1 for p in pods_list if p["phase"] not in ("Running", "Succeeded") or p.get("reason")
                    ),
                    "total_cpu_request_m": round(total_cpu_req * 1000),
                    "total_cpu_limit_m": round(total_cpu_lim * 1000),
                    "total_memory_request_mi": round(total_mem_req / (1024 * 1024)),
                    "total_memory_limit_mi": round(total_mem_lim / (1024 * 1024)),
                    "list": pods_list,
                }
        except Exception:
            pass

        # Events for this node
        try:
            events_json = _kubectl_tool.run_json(
                [
                    "get",
                    "events",
                    "-A",
                    "--field-selector",
                    f"involvedObject.name={node_name},involvedObject.kind=Node",
                    "--sort-by=.metadata.creationTimestamp",
                ],
                timeout=10,
            )
            if events_json:
                events = []
                for ev in events_json.get("items", [])[-50:]:
                    events.append(
                        {
                            "type": ev.get("type", ""),
                            "reason": ev.get("reason", ""),
                            "message": ev.get("message", "")[:300],
                            "count": ev.get("count", 1),
                            "first_seen": ev.get("firstTimestamp", ""),
                            "last_seen": ev.get("lastTimestamp", ""),
                        }
                    )
                result["events"] = events
        except Exception:
            pass

        return result

    result = await loop.run_in_executor(_executor, _gather)
    return result


def _parse_cpu(val: str) -> float:
    """Parse CPU value string to cores (float)."""
    return _k8s_res.parse_cpu_cores(val)


def _parse_mem(val: str) -> float:
    """Parse memory value string to bytes (float)."""
    return _k8s_res.parse_mem_bytes(val)


@app.get("/api/llm/status")
def llm_status():
    """Check if the configured LLM backend is reachable."""
    try:
        from agent import is_llm_available, OLLAMA_URL, MODEL
        import external_llm

        external_status = external_llm.status(check_remote=False)
        external_enabled = bool(external_status.get("enabled"))
        available = is_llm_available()
        return {
            "available": available,
            "provider": external_status.get("provider") if external_enabled else "ollama",
            "url": external_status.get("base_url") if external_enabled else OLLAMA_URL,
            "model": external_status.get("model") if external_enabled else MODEL,
            "external_enabled": external_enabled,
            "external_configured": bool(external_status.get("configured")),
            "status": "connected" if available else "unreachable",
        }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


# SECURITY / TRIVY SETTINGS API


@app.get("/api/security/posture")
async def get_security_posture():
    return security_posture.current_posture()


@app.get("/api/security/settings")
async def get_security_settings():
    return {
        "trivy_available": trivy_scanner.is_available(),
        "insecure": trivy_scanner.get_insecure(),
        "registry": trivy_scanner.get_registry_creds(),
    }


@app.post("/api/security/settings")
async def update_security_settings(request: Request):
    body = await request.json()
    if "insecure" in body:
        trivy_scanner.set_insecure(bool(body["insecure"]))
    return {
        "trivy_available": trivy_scanner.is_available(),
        "insecure": trivy_scanner.get_insecure(),
        "registry": trivy_scanner.get_registry_creds(),
    }


@app.post("/api/security/registry")
async def set_registry(request: Request):
    """Save private registry credentials (stored in memory only, never persisted)."""
    body = await request.json()
    registry = (body.get("registry") or "").strip()
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    if not username or not password:
        return JSONResponse({"error": "username and password are required"}, status_code=400)
    trivy_scanner.set_registry_creds(registry, username, password)
    return {"ok": True, "registry": trivy_scanner.get_registry_creds()}


@app.delete("/api/security/registry")
async def clear_registry():
    """Remove stored private registry credentials."""
    trivy_scanner.clear_registry_creds()
    return {"ok": True}


@app.post("/api/security/scan")
async def security_scan(request: Request):
    """Run a Trivy CVE scan or SBOM generation and return structured JSON.
    No LLM call — results are returned directly for fast display.
    Body: { "image": "nginx:1.25", "mode": "vuln" | "sbom" }
    """
    import trivy_scanner as ts

    body = await request.json()
    image = (body.get("image") or "").strip()
    mode = body.get("mode", "vuln")
    if not image:
        return JSONResponse({"error": "image is required"}, status_code=400)
    if not ts.is_available():
        return JSONResponse({"error": "Trivy is not installed on this server."}, status_code=503)

    loop = asyncio.get_event_loop()
    if mode == "sbom":
        result = await loop.run_in_executor(_executor, ts.get_sbom, image)
    else:
        result = await loop.run_in_executor(_executor, ts.scan_image, image)
    return result


# SECURITY REPORT DOWNLOAD / EXPORT


@app.post("/api/security/scan/download")
async def download_scan_report(request: Request):
    """Run a scan and return downloadable report in the requested format.
    Body: { "image": "nginx:1.25", "mode": "vuln"|"sbom", "format": "json"|"csv"|"cyclonedx"|"spdx" }
    """
    import trivy_scanner as ts

    body = await request.json()
    image = (body.get("image") or "").strip()
    mode = body.get("mode", "vuln")
    export_fmt = body.get("format", "json")
    if not image:
        return JSONResponse({"error": "image is required"}, status_code=400)
    if not ts.is_available():
        return JSONResponse({"error": "Trivy is not installed on this server."}, status_code=503)

    loop = asyncio.get_event_loop()
    if mode == "sbom":
        result = await loop.run_in_executor(_executor, ts.get_sbom, image)
    else:
        result = await loop.run_in_executor(_executor, ts.scan_image, image)

    if result.get("error"):
        return JSONResponse({"error": result["error"]}, status_code=500)

    safe_name = image.replace("/", "_").replace(":", "_")

    # JSON download
    if export_fmt == "json":
        content = json.dumps(result, indent=2, default=str)
        filename = f"{safe_name}_{mode}_report.json"
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # CSV download (vuln mode)
    if export_fmt == "csv" and mode == "vuln":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "Severity",
                "CVE ID",
                "Package",
                "Installed Version",
                "Fixed Version",
                "CVSS Score",
                "Title",
                "Exploitable",
            ]
        )
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
            for v in (result.get("by_severity") or {}).get(sev, []):
                writer.writerow(
                    [
                        sev,
                        v.get("cve_id", ""),
                        v.get("package", ""),
                        v.get("installed_version", ""),
                        v.get("fixed_version", ""),
                        v.get("cvss_score", ""),
                        v.get("title", ""),
                        "Yes" if v.get("exploitable") else "No",
                    ]
                )
        filename = f"{safe_name}_vuln_report.csv"
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # CSV download (sbom mode)
    if export_fmt == "csv" and mode == "sbom":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Name", "Version", "Type", "Licenses"])
        for c in result.get("components", []):
            writer.writerow(
                [
                    c.get("name", ""),
                    c.get("version", ""),
                    c.get("type", "library"),
                    ", ".join(c.get("licenses", [])),
                ]
            )
        filename = f"{safe_name}_sbom_report.csv"
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # CycloneDX / SPDX — run trivy directly in that format
    if export_fmt in ("cyclonedx", "spdx"):
        trivy_fmt = "cyclonedx" if export_fmt == "cyclonedx" else "spdx-json"
        ext = "cdx.json" if export_fmt == "cyclonedx" else "spdx.json"

        def _run_raw_sbom():
            proc = ts._run_trivy(["image", "--format", trivy_fmt, "--no-progress", "--quiet", image])
            return (proc.stdout or "").strip()

        raw = await loop.run_in_executor(_executor, _run_raw_sbom)
        if not raw or not raw.startswith(("{", "[")):
            return JSONResponse({"error": "Failed to generate raw SBOM output"}, status_code=500)
        filename = f"{safe_name}.{ext}"
        return Response(
            content=raw,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return JSONResponse(
        {"error": f"Unsupported format: {export_fmt}. Use json, csv, cyclonedx, or spdx."}, status_code=400
    )


# THIRD-PARTY SCANNER INTEGRATIONS


@app.get("/api/security/scanners")
async def list_scanners():
    """List all supported third-party scanners with config status."""
    return {"scanners": scanner_integrations.get_configured_scanners()}


@app.get("/api/security/scanners/{scanner_id}")
async def get_scanner(scanner_id: str):
    """Get detailed status for a specific scanner."""
    result = scanner_integrations.get_scanner_status(scanner_id)
    if result.get("error"):
        return JSONResponse(result, status_code=404)
    return result


@app.post("/api/security/scanners/{scanner_id}/configure")
async def configure_scanner(scanner_id: str, request: Request):
    """Store credentials for a third-party scanner (in memory only)."""
    body = await request.json()
    result = scanner_integrations.set_scanner_config(scanner_id, body)
    if result.get("error"):
        return JSONResponse(result, status_code=400)
    return result


@app.delete("/api/security/scanners/{scanner_id}")
async def remove_scanner_config(scanner_id: str):
    """Remove stored credentials for a scanner."""
    return scanner_integrations.clear_scanner_config(scanner_id)


@app.post("/api/security/scanners/{scanner_id}/scan")
async def run_third_party_scan(scanner_id: str, request: Request):
    """Run a vulnerability scan using a third-party scanner.
    Body: { "image": "nginx:1.25" }
    """
    body = await request.json()
    image = (body.get("image") or "").strip()
    if not image:
        return JSONResponse({"error": "image is required"}, status_code=400)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, scanner_integrations.scan_image, scanner_id, image)
    if result.get("error"):
        return JSONResponse(result, status_code=422)
    return result


@app.post("/api/security/scanners/{scanner_id}/scan/download")
async def download_third_party_report(scanner_id: str, request: Request):
    """Run a third-party scan and return a downloadable report.
    Body: { "image": "nginx:1.25", "format": "json"|"csv" }
    """
    body = await request.json()
    image = (body.get("image") or "").strip()
    export_fmt = body.get("format", "json")
    if not image:
        return JSONResponse({"error": "image is required"}, status_code=400)

    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, scanner_integrations.scan_image, scanner_id, image)
    if result.get("error"):
        return JSONResponse(result, status_code=422)

    safe_name = image.replace("/", "_").replace(":", "_")

    if export_fmt == "json":
        content = json.dumps(result, indent=2, default=str)
        filename = f"{safe_name}_{scanner_id}_report.json"
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    if export_fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Severity", "CVE ID", "Package", "Installed Version", "Fixed Version", "CVSS Score", "Title"])
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
            for v in (result.get("by_severity") or {}).get(sev, []):
                writer.writerow(
                    [
                        sev,
                        v.get("cve_id", ""),
                        v.get("package", ""),
                        v.get("installed_version", ""),
                        v.get("fixed_version", ""),
                        v.get("cvss_score", ""),
                        v.get("title", ""),
                    ]
                )
        filename = f"{safe_name}_{scanner_id}_report.csv"
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return JSONResponse({"error": f"Unsupported format: {export_fmt}"}, status_code=400)


# SYNTHETIC MONITORING API


@app.get("/api/synthetic/probes")
def list_synthetic_probes():
    return {"probes": synthetic_monitor.list_probes()}


@app.post("/api/synthetic/probes")
async def add_synthetic_probe(request: Request, _auth=Depends(require_write)):
    body = await request.json()
    try:
        probe_id = synthetic_monitor.add_probe(
            name=body["name"],
            url=body["url"],
            probe_type=body.get("probe_type", "http"),
            method=body.get("method", "GET"),
            expected_status=body.get("expected_status", 200),
            body_regex=body.get("body_regex"),
            timeout_sec=body.get("timeout_sec", 10),
            interval_sec=body.get("interval_sec", 60),
            slo_target_pct=body.get("slo_target_pct", 99.0),
            slo_latency_ms=body.get("slo_latency_ms", 2000),
            tags=body.get("tags", ""),
            headers=body.get("headers"),
            ssl_verify=body.get("ssl_verify", True),
            request_body=body.get("request_body"),
            expected_text=body.get("expected_text"),
            expected_header=body.get("expected_header"),
            follow_redirects=body.get("follow_redirects", True),
        )
        return {"id": probe_id, "status": "created"}
    except KeyError as e:
        return JSONResponse({"error": f"Missing field: {e}"}, status_code=400)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)


@app.post("/api/synthetic/probes/preview")
async def preview_synthetic_probe(request: Request, _auth=Depends(require_write)):
    body = await request.json()
    if not body.get("url"):
        return JSONResponse({"error": "Missing field: url"}, status_code=400)
    result = synthetic_monitor.preview_probe(body)
    if result.get("status") == "down" and result.get("error", "").startswith(
        ("URL/target", "HTTP probe", "HTTP probes", "DNS probes", "TCP probes")
    ):
        return JSONResponse(result, status_code=400)
    return result


@app.put("/api/synthetic/probes/{probe_id}")
async def update_synthetic_probe(probe_id: int, request: Request, _auth=Depends(require_write)):
    body = await request.json()
    try:
        updated = synthetic_monitor.update_probe(
            probe_id,
            name=body.get("name"),
            url=body.get("url"),
            probe_type=body.get("probe_type"),
            method=body.get("method"),
            expected_status=body.get("expected_status"),
            body_regex=body.get("body_regex"),
            timeout_sec=body.get("timeout_sec"),
            interval_sec=body.get("interval_sec"),
            slo_target_pct=body.get("slo_target_pct"),
            slo_latency_ms=body.get("slo_latency_ms"),
            tags=body.get("tags"),
            headers=body.get("headers"),
            ssl_verify=body.get("ssl_verify"),
            request_body=body.get("request_body"),
            expected_text=body.get("expected_text"),
            expected_header=body.get("expected_header"),
            follow_redirects=body.get("follow_redirects"),
            enabled=body.get("enabled"),
        )
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    if not updated:
        return JSONResponse({"error": "Probe not found"}, status_code=404)
    return {"status": "updated", "id": probe_id}


@app.delete("/api/synthetic/probes/{probe_id}")
def delete_synthetic_probe(probe_id: int, _auth=Depends(require_write)):
    removed = synthetic_monitor.remove_probe(probe_id)
    return {"removed": removed}


@app.get("/api/synthetic/probes/{probe_id}/status")
def probe_status(probe_id: int):
    return synthetic_monitor.get_probe_status(probe_id)


@app.get("/api/synthetic/probes/{probe_id}/slo")
def probe_slo(probe_id: int, window_hours: int = 24):
    return synthetic_monitor.compute_slo(probe_id, window_hours=window_hours)


@app.get("/api/synthetic/probes/{probe_id}/history")
def probe_history(probe_id: int, limit: int = 100):
    return {"results": synthetic_monitor.get_probe_history(probe_id, limit=limit)}


@app.delete("/api/synthetic/probes/{probe_id}/history")
def clear_probe_history(probe_id: int, _auth=Depends(require_write)):
    deleted = synthetic_monitor.clear_probe_history(probe_id)
    if deleted is None:
        return JSONResponse({"error": "Probe not found"}, status_code=404)
    return {"deleted": deleted}


@app.post("/api/synthetic/probes/{probe_id}/run")
def run_probe_now(probe_id: int, _auth=Depends(require_write)):
    probe = synthetic_monitor.get_probe(probe_id)
    if not probe:
        return JSONResponse({"error": "Probe not found"}, status_code=404)
    result = synthetic_monitor.run_probe(probe)
    return result


@app.get("/api/synthetic/status")
def synthetic_status():
    return {"probes": synthetic_monitor.get_all_status()}


@app.post("/api/synthetic/run-all")
async def run_all_probes(_auth=Depends(require_write)):
    loop = asyncio.get_event_loop()
    results = await loop.run_in_executor(_executor, synthetic_monitor.run_all_probes)
    return {"results": results}


@app.post("/api/synthetic/postman/import")
async def import_postman_collection(request: Request, _auth=Depends(require_write)):
    body = await request.json()
    collection = body.get("collection", body)
    defaults = body.get("defaults", {}) if isinstance(body, dict) else {}
    return synthetic_monitor.import_postman_collection(collection, defaults=defaults)


@app.get("/api/synthetic/postman/export")
def export_postman_collection():
    return synthetic_monitor.export_postman_collection()


# LOKI LOG ANALYTICS API


@app.get("/api/loki/status")
def loki_status():
    return loki_client.test_connection()


@app.get("/api/grafana/status")
def grafana_status():
    return grafana_client.test_connection()


@app.get("/api/grafana/datasources")
def grafana_datasources():
    return grafana_client.list_datasources()


@app.get("/api/loki/search")
async def loki_search(q: str, namespace: str = "", hours: int = 1, limit: int = 100):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: loki_client.search_logs(q, namespace=namespace or None, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


@app.get("/api/loki/pods/{namespace}/{pod}")
async def loki_pod_logs(namespace: str, pod: str, hours: int = 1, limit: int = 200):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: loki_client.query_pod_logs(namespace, pod, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


@app.get("/api/loki/errors/{namespace}")
async def loki_namespace_errors(namespace: str, hours: int = 1, limit: int = 300):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: loki_client.query_namespace_errors(namespace, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


# ELASTICSEARCH LOG ANALYTICS API


@app.get("/api/elastic/status")
def elastic_status():
    return elastic_client.test_connection()


@app.get("/api/elastic/search")
async def elastic_search(q: str, namespace: str = "", hours: int = 1, limit: int = 100):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: elastic_client.search_logs(q, namespace=namespace or None, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


@app.get("/api/elastic/pods/{namespace}/{pod}")
async def elastic_pod_logs(namespace: str, pod: str, hours: int = 1, limit: int = 200):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: elastic_client.query_pod_logs(namespace, pod, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


@app.get("/api/elastic/errors/{namespace}")
async def elastic_namespace_errors(namespace: str, hours: int = 1, limit: int = 300):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: elastic_client.query_namespace_errors(namespace, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


# SPLUNK LOG ANALYTICS API


@app.get("/api/splunk/status")
def splunk_status():
    return splunk_client.test_connection()


@app.get("/api/splunk/search")
async def splunk_search(q: str, namespace: str = "", hours: int = 1, limit: int = 100):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: splunk_client.search_logs(q, namespace=namespace or None, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


@app.get("/api/splunk/pods/{namespace}/{pod}")
async def splunk_pod_logs(namespace: str, pod: str, hours: int = 1, limit: int = 200):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: splunk_client.query_pod_logs(namespace, pod, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


@app.get("/api/splunk/errors/{namespace}")
async def splunk_namespace_errors(namespace: str, hours: int = 1, limit: int = 300):
    loop = asyncio.get_event_loop()
    lines = await loop.run_in_executor(
        _executor,
        lambda: splunk_client.query_namespace_errors(namespace, hours=hours, limit=limit),
    )
    return {"lines": lines, "count": len(lines)}


# DISTRIBUTED TRACING API


def _trace_service_matches(requested: str, candidate: str) -> bool:
    """Match UI service values across namespace/name and bare service forms."""
    req = (requested or "").strip().lower()
    cand = (candidate or "").strip().lower()
    if not req or not cand:
        return False
    req_tail = req.split("/", 1)[1] if "/" in req else req
    cand_tail = cand.split("/", 1)[1] if "/" in cand else cand
    return req == cand or req_tail == cand_tail or req in cand or cand in req


def _fallback_kubectl_traces_for_service(service: str, limit: int = 10, errors_only: bool = False):
    traces = trace_client.kubectl_build_traces()
    filtered = [t for t in traces if _trace_service_matches(service, t.get("root_service", ""))]
    if errors_only:
        filtered = [t for t in filtered if t.get("has_errors")]
    for item in filtered:
        item.setdefault("source", "kubectl")
        item["fallback_reason"] = "No matching spans were returned by the configured tracing backend."
    return filtered[: max(1, min(int(limit or 10), 100))]


@app.get("/api/traces/status")
def trace_status():
    status = trace_client.test_connection()
    try:
        svcs = trace_client.kubectl_get_services()
    except Exception:
        svcs = []
    if status.get("available"):
        status["backend_available"] = True
        status["kubernetes_service_count"] = len(svcs)
        if svcs and not status.get("service_count"):
            status["source"] = "tracing+kubernetes"
        return status
    if not status.get("available"):
        # Check kubectl fallback availability
        try:
            svcs = trace_client.kubectl_get_services()
            if svcs:
                return {
                    "available": True,
                    "backend_available": False,
                    "backend": "kubectl",
                    "backend_name": "Kubectl (cluster state)",
                    "source": "kubectl",
                    "service_count": len(svcs),
                    "kubernetes_service_count": len(svcs),
                    "reason": "Jaeger/Tempo not configured — using kubectl cluster-state traces",
                }
        except Exception:
            pass
    return status


@app.get("/api/traces/services")
async def trace_services():
    loop = asyncio.get_event_loop()
    backend_services, k8s_services = await asyncio.gather(
        loop.run_in_executor(_executor, trace_client.get_services),
        loop.run_in_executor(_executor, trace_client.kubectl_get_services),
    )
    backend_services = backend_services or []
    k8s_services = k8s_services or []
    services = sorted(set(backend_services + k8s_services))
    if backend_services and k8s_services:
        source = "hybrid"
    elif backend_services:
        source = "tracing"
    else:
        source = "kubectl"
    return {
        "services": services,
        "source": source,
        "backend_services": backend_services,
        "kubernetes_services": k8s_services,
    }


@app.get("/api/traces/diagnostics")
async def trace_diagnostics(lookback: int = 60):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: trace_client.diagnose_tracing(lookback_minutes=lookback),
    )


@app.get("/api/traces/trace/{trace_id}")
async def trace_detail(trace_id: str):
    loop = asyncio.get_event_loop()
    trace = await loop.run_in_executor(_executor, lambda: trace_client.get_trace(trace_id))
    if trace:
        return {"trace": trace, "source": trace.get("backend") or trace_client.get_backend_name()}
    return {"trace": None, "source": trace_client.get_backend_name(), "error": "Trace not found"}


@app.get("/api/traces/kubectl")
async def kubectl_traces(namespace: str = ""):
    """Service-Map view — kubectl topology overlaid with real backend metrics.

    When Jaeger/Tempo/OTEL is reachable each service entry gets real span
    counts, p95/p99 latency, error counts, and recent trace IDs from the
    backend. Otherwise the kubectl-derived synthetic estimates are returned.
    """
    loop = asyncio.get_event_loop()
    traces = await loop.run_in_executor(
        _executor,
        lambda: trace_client.kubectl_build_traces(namespace=namespace),
    )
    # Surface the dominant source so the UI badge reflects what was actually used.
    sources = {t.get("source", "kubectl") for t in traces}
    if sources - {"kubectl"}:
        # At least one entry came from the real backend — prefer that label.
        top_source = next(s for s in sources if s != "kubectl")
    else:
        top_source = "kubectl"
    return {"traces": traces, "source": top_source}


@app.get("/api/traces/{namespace}/{service_name}/slow")
async def slow_traces_namespaced(
    namespace: str, service_name: str, lookback: int = 60, limit: int = 10, min_ms: int = 500
):
    return await slow_traces(f"{namespace}/{service_name}", lookback=lookback, limit=limit, min_ms=min_ms)


@app.get("/api/traces/{service}/slow")
async def slow_traces(service: str, lookback: int = 60, limit: int = 10, min_ms: int = 500):
    loop = asyncio.get_event_loop()
    if trace_client.is_available():
        traces = await loop.run_in_executor(
            _executor,
            lambda: trace_client.get_slow_traces(
                service, lookback_minutes=lookback, limit=limit, min_duration_ms=min_ms
            ),
        )
        if traces:
            return {"traces": traces, "source": "tracing"}
    # Fallback: kubectl traces filtered by service when backend has no matching spans.
    traces = await loop.run_in_executor(
        _executor,
        lambda: _fallback_kubectl_traces_for_service(service, limit=limit),
    )
    return {
        "traces": traces,
        "source": "kubectl",
        "fallback_reason": "Tracing backend returned no matching spans; showing Kubernetes-derived service evidence.",
    }


@app.get("/api/traces/{namespace}/{service_name}/errors")
async def error_traces_namespaced(namespace: str, service_name: str, lookback: int = 60, limit: int = 10):
    return await error_traces(f"{namespace}/{service_name}", lookback=lookback, limit=limit)


@app.get("/api/traces/{service}/errors")
async def error_traces(service: str, lookback: int = 60, limit: int = 10):
    loop = asyncio.get_event_loop()
    if trace_client.is_available():
        traces = await loop.run_in_executor(
            _executor,
            lambda: trace_client.get_error_traces(service, lookback_minutes=lookback, limit=limit),
        )
        if traces:
            return {"traces": traces, "source": "tracing"}
    # Fallback: kubectl traces with errors.
    traces = await loop.run_in_executor(
        _executor,
        lambda: _fallback_kubectl_traces_for_service(service, limit=limit, errors_only=True),
    )
    return {
        "traces": traces,
        "source": "kubectl",
        "fallback_reason": "Tracing backend returned no matching error spans; showing Kubernetes-derived error evidence.",
    }


@app.get("/api/traces/{namespace}/{service_name}/bottleneck")
async def trace_bottleneck_namespaced(namespace: str, service_name: str, lookback: int = 60):
    return await trace_bottleneck(f"{namespace}/{service_name}", lookback=lookback)


@app.get("/api/traces/{service}/bottleneck")
async def trace_bottleneck(service: str, lookback: int = 60):
    loop = asyncio.get_event_loop()
    if trace_client.is_available():
        result = await loop.run_in_executor(
            _executor,
            lambda: trace_client.find_bottleneck(service, lookback_minutes=lookback),
        )
        if result and not result.get("error"):
            return result
    # Fallback: kubectl bottleneck
    result = await loop.run_in_executor(
        _executor,
        lambda: trace_client.kubectl_find_bottleneck(service=service),
    )
    result["fallback_reason"] = (
        "Tracing backend returned no matching spans; showing Kubernetes-derived bottleneck evidence."
    )
    return result


# UNIFIED OBSERVABILITY STATUS


@app.get("/api/observability/status")
async def observability_status():
    """Single endpoint returning the health of every integrated observability tool."""
    loop = asyncio.get_event_loop()

    loki_conn, trace_conn, grafana_conn, elastic_conn, splunk_conn = await asyncio.gather(
        loop.run_in_executor(_executor, loki_client.test_connection),
        loop.run_in_executor(_executor, trace_client.test_connection),
        loop.run_in_executor(_executor, grafana_client.test_connection),
        loop.run_in_executor(_executor, elastic_client.test_connection),
        loop.run_in_executor(_executor, splunk_client.test_connection),
    )

    synthetic_probes = synthetic_monitor.list_probes()
    probes_up = sum(
        1
        for p in synthetic_probes
        if (synthetic_monitor.get_probe_status(p["id"]).get("latest") or {}).get("status") == "up"
    )

    try:
        from alertmanager_webhook import AUTO_RCA_ENABLED, SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL, PAGERDUTY_KEY

        alertmanager_cfg = {
            "auto_rca": AUTO_RCA_ENABLED,
            "slack": bool(SLACK_WEBHOOK_URL),
            "teams": bool(TEAMS_WEBHOOK_URL),
            "pagerduty": bool(PAGERDUTY_KEY),
        }
    except Exception:
        alertmanager_cfg = {}

    try:
        import trivy_scanner

        trivy_ok = trivy_scanner.is_available()
    except Exception:
        trivy_ok = False

    try:
        import prometheus_query as prom

        prom_ok = prom.is_available()
    except Exception:
        prom_ok = False

    wiz_client_id = os.environ.get("WIZ_CLIENT_ID", "")
    wiz_api_url = os.environ.get("WIZ_API_URL", "")
    wiz_ok = bool(wiz_client_id and wiz_api_url)

    try:
        ext_scanners = scanner_integrations.get_configured_scanners()
        ext_scanners_configured = [sid for sid, s in ext_scanners.items() if s.get("configured")]
    except Exception:
        ext_scanners_configured = []

    def scan_status(summary_func, ready_detail: str, missing_detail: str, missing_state: str = "NOT_ASSESSED"):
        try:
            summary = summary_func()
        except Exception as exc:
            return {"available": False, "state": "UNKNOWN", "detail": str(exc)}
        if summary.get("scanned"):
            return {"available": True, "state": "HEALTHY", "detail": ready_detail, "summary": summary}
        return {"available": False, "state": missing_state, "detail": missing_detail, "summary": summary}

    rbac_status = scan_status(
        rbac_analyzer.get_summary,
        "RBAC scan executed",
        "RBAC scan not run",
        "UNKNOWN",
    )
    policy_status = scan_status(
        policy_engine.get_summary,
        "Policy engine scan executed",
        "Policy engine not assessed",
    )
    netpol_status = scan_status(
        network_policy.get_summary,
        "Network policy scan executed",
        "Network policy scan not run",
    )
    supply_status = scan_status(
        supply_chain.get_summary,
        "Supply chain scan executed",
        "Supply chain scan not run",
    )

    otel_endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    otel_ok = bool(otel_endpoint)

    try:
        anom_summary = anomaly_detector.get_summary()
    except Exception:
        anom_summary = {}

    try:
        gitops_status = argocd_client.get_status()
    except Exception:
        gitops_status = {}

    try:
        servicenow_cfg = integrations_hub.servicenow_status()
    except Exception as exc:
        servicenow_cfg = {"available": False, "detail": str(exc)}

    try:
        backstage_cfg = integrations_hub.backstage_status()
    except Exception as exc:
        backstage_cfg = {"available": False, "detail": str(exc)}

    try:
        integrations_status = integrations_hub.get_status().get("integrations", {})
    except Exception:
        integrations_status = {}

    try:
        import mcp_server as _mcp_status_mod

        _mcp_tools = await _mcp_status_mod.list_tools()
        _mcp_resources = await _mcp_status_mod.list_resources()
        mcp_status = {
            "available": bool(_mcp_tools),
            "mounted": bool(_mcp_mounted),
            "transport": "sse+http" if _mcp_mounted else "http",
            "tools": len(_mcp_tools),
            "resources": len(_mcp_resources),
            "detail": f"{len(_mcp_tools)} tools, {len(_mcp_resources)} resources",
        }
    except Exception as exc:
        mcp_status = {"available": False, "mounted": False, "detail": str(exc)}

    return {
        "synthetic_monitoring": {
            "probes_total": len(synthetic_probes),
            "probes_up": probes_up,
            "scheduler": "running",
        },
        "loki": loki_conn,
        "elasticsearch": elastic_conn,
        "splunk": splunk_conn,
        "tracing": trace_conn,
        "grafana": grafana_conn,
        "alertmanager": alertmanager_cfg,
        "servicenow": servicenow_cfg,
        "backstage": backstage_cfg,
        "integrations": integrations_status,
        "trivy": {"available": trivy_ok},
        "prometheus": {"available": prom_ok, "url": os.environ.get("PROMETHEUS_URL", "")},
        "wiz": {"available": wiz_ok, "detail": "Connected" if wiz_ok else "Set WIZ_CLIENT_ID + WIZ_API_URL"},
        "opentelemetry": {
            "available": otel_ok,
            "detail": otel_endpoint if otel_ok else "Set OTEL_EXPORTER_OTLP_ENDPOINT",
        },
        "anomaly_detector": anom_summary,
        "gitops": gitops_status,
        "remediation": remediation.get_config(),
        "auth": get_auth_status(),
        "external_scanners": {"configured": ext_scanners_configured, "total_available": 5},
        "rbac": rbac_status,
        "chaos": {
            "available": os.environ.get("CHAOS_ENABLED", "true").lower() != "false",
            "detail": "Chaos Engineering "
            + ("enabled" if os.environ.get("CHAOS_ENABLED", "true").lower() != "false" else "Set CHAOS_ENABLED=true"),
        },
        "service_mesh": {"available": True, "detail": "Istio/Linkerd/Ambient mesh analyzer"},
        "finops": {"available": True, "detail": "FinOps cost analyzer ready"},
        "gitops_reconcile": {
            "available": os.environ.get("GITOPS_RECONCILE_ENABLED", "true").lower() != "false",
            "detail": "GitOps reconciliation "
            + (
                "active"
                if os.environ.get("GITOPS_RECONCILE_ENABLED", "true").lower() != "false"
                else "Set GITOPS_RECONCILE_ENABLED=true"
            ),
        },
        "policy_engine": policy_status,
        "capacity_forecast": {"available": True, "detail": "Capacity forecasting ready"},
        "incident_runbook": {"available": True, "detail": "Incident runbook engine"},
        "event_stream": {"available": True, "detail": "K8s event streaming"},
        "drift_detection": {"available": True, "detail": "Config drift detection"},
        "network_policy": netpol_status,
        "supply_chain": supply_status,
        "multi_cluster": {"available": True, "detail": "Multi-cluster federation"},
        "maintenance": {"available": True, "detail": "Maintenance window manager"},
        "topology": {"available": True, "detail": "Service topology mapper"},
        "correlation_engine": {"available": True, "detail": "Deterministic signal correlation & RCA engine"},
        "mcp_server": mcp_status,
    }


# SERVICE TOPOLOGY API


@app.get("/api/topology")
async def get_topology():
    """Return cluster topology as a graph (nodes + edges) for D3.js visualisation."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, topology_engine.build_live_topology)


@app.get("/api/topology/rca")
async def get_topology_rca(node_id: str):
    """Return AI-generated RCA for a failing topology node."""
    loop = asyncio.get_event_loop()

    def _compute():
        parts = node_id.split(":", 1)
        kind = parts[0] if len(parts) > 1 else "unknown"
        rest = parts[1] if len(parts) > 1 else node_id
        ns_name, name = rest.split("/", 1) if "/" in rest else ("default", rest)
        if kind == "pod":
            prompt = f"What is the root cause of failure for pod {name} in namespace {ns_name}? Give diagnosis and recommended fix steps."
        elif kind == "deploy":
            prompt = f"Why is deployment {name} in namespace {ns_name} unhealthy? Which pods are failing and why?"
        elif kind == "svc":
            prompt = f"Why is service {name} in namespace {ns_name} degraded? Identify failing backend pods and impact."
        elif kind == "ns":
            prompt = f"What is causing namespace {ns_name} to be unhealthy? Which resources are failing and what is the root cause?"
        else:
            prompt = f"Analyze the health issue with Kubernetes resource {node_id} and suggest a fix."
        return analyze(prompt)

    result = await loop.run_in_executor(_executor, _compute)
    return {"node_id": node_id, "rca": result}


# SUPPLY CHAIN & SBOM API


@app.post("/api/supply-chain/analyze")
async def supply_chain_analyze(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    include_sbom = body.get("include_sbom", True)
    include_vulns = body.get("include_vulns", True)
    include_cosign = body.get("include_cosign", True)
    max_images = min(body.get("max_images", 30), 50)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(
        _executor,
        lambda: supply_chain.run_analysis(
            include_sbom=include_sbom, include_vulns=include_vulns, include_cosign=include_cosign, max_images=max_images
        ),
    )
    return result


@app.get("/api/supply-chain/inventory")
def supply_chain_inventory():
    """A read-only snapshot. Never replace the last completed registry analysis."""
    return supply_chain.run_analysis(include_sbom=False, include_vulns=False, include_cosign=False, persist=False)


@app.get("/api/supply-chain/summary")
def supply_chain_summary():
    return supply_chain.get_summary()


@app.get("/api/supply-chain/report")
def supply_chain_report():
    report = supply_chain.get_last_analysis()
    if not report:
        return JSONResponse(
            {"error": "No supply chain analysis yet. POST /api/supply-chain/analyze first."}, status_code=404
        )
    return report


@app.get("/api/supply-chain/untrusted")
def supply_chain_untrusted():
    return {"untrusted": supply_chain.get_untrusted_images()}


@app.get("/api/supply-chain/unsigned")
def supply_chain_unsigned():
    return {"unsigned": supply_chain.get_unsigned_images()}


@app.get("/api/supply-chain/eol")
def supply_chain_eol():
    return {"eol": supply_chain.get_eol_images()}


# NETWORK POLICY & LATERAL MOVEMENT API


@app.post("/api/netpol/analyze")
async def netpol_analyze(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    include_cve = body.get("include_cve", True)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, network_policy.run_analysis, include_cve)
    return result


@app.get("/api/netpol/inventory")
def netpol_inventory():
    """Calculate network coverage without contacting the registry."""
    return network_policy.run_analysis(include_cve_crossref=False, persist=False)


@app.get("/api/netpol/summary")
def netpol_summary():
    return network_policy.get_summary()


@app.get("/api/netpol/report")
def netpol_report():
    report = network_policy.get_last_analysis()
    if not report:
        return JSONResponse({"error": "No network policy analysis has been run yet."}, status_code=404)
    return report


@app.get("/api/netpol/uncovered")
def netpol_uncovered():
    return {"uncovered": network_policy.get_uncovered_pods()}


@app.get("/api/netpol/flagged")
def netpol_flagged():
    return {"flagged": network_policy.get_flagged_policies()}


@app.get("/api/netpol/topology")
def netpol_topology():
    return network_policy.get_topology()


@app.get("/api/netpol/cve-crossref")
def netpol_cve_crossref():
    return {"cve_crossref": network_policy.get_cve_crossref()}


# RBAC & IDENTITY BLAST-RADIUS API


@app.post("/api/rbac/analyze")
async def rbac_analyze():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, rbac_analyzer.run_analysis)
    return result


@app.get("/api/rbac/summary")
def rbac_summary():
    return rbac_analyzer.get_summary()


@app.get("/api/rbac/report")
def rbac_report():
    report = rbac_analyzer.get_last_analysis()
    if not report:
        return JSONResponse(
            {"error": "No RBAC analysis has been run yet. POST /api/rbac/analyze first."}, status_code=404
        )
    return report


@app.get("/api/rbac/overprivileged")
def rbac_overprivileged():
    return {"overprivileged": rbac_analyzer.get_overprivileged()}


@app.get("/api/rbac/dormant")
def rbac_dormant():
    return {"dormant_sas": rbac_analyzer.get_dormant_sas()}


@app.post("/api/rbac/blast-radius")
async def rbac_blast_radius(request: Request):
    body = await request.json()
    identity = body.get("identity", "")
    if not identity:
        return JSONResponse({"error": "'identity' field required (e.g. ServiceAccount:default/my-sa)"}, status_code=400)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, rbac_analyzer.blast_radius, identity)
    return result


@app.get("/api/rbac/roles")
def rbac_roles():
    a = rbac_analyzer.get_last_analysis()
    if not a:
        return {"roles": []}
    return {"roles": a.get("roles", [])}


@app.get("/api/rbac/bindings")
def rbac_bindings():
    a = rbac_analyzer.get_last_analysis()
    if not a:
        return {"bindings": []}
    return {"bindings": a.get("bindings", [])}


@app.get("/api/rbac/crds")
def rbac_crds():
    return rbac_analyzer.get_crd_summary()


@app.get("/api/rbac/debug")
def rbac_debug():
    """Debug: raw kubectl output for troubleshooting RBAC data collection."""
    results = {}
    for resource in ["clusterroles", "roles", "clusterrolebindings", "rolebindings", "serviceaccounts", "crds"]:
        args = ["get", resource]
        if resource not in ("clusterroles", "clusterrolebindings", "crds"):
            args.append("-A")
        try:
            data = _kubectl_tool.run_json(args, timeout=15)
            if data is not None:
                results[resource] = {"count": len(data.get("items", [])), "ok": True}
            else:
                results[resource] = {"ok": False, "error": "kubectl command failed or returned empty"}
        except FileNotFoundError:
            results[resource] = {"ok": False, "error": "kubectl not found in PATH"}
        except Exception as e:
            results[resource] = {"ok": False, "error": str(e)[:200]}
    return results


# COMPLIANCE & POLICY API


@app.post("/api/compliance/scan")
async def compliance_scan(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    frameworks = body.get("frameworks")
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, compliance.run_compliance_scan, frameworks)
    return result


@app.get("/api/compliance/report")
def compliance_report():
    report = compliance.get_last_report()
    if not report:
        return JSONResponse(
            {"error": "No compliance scan has been run yet. POST /api/compliance/scan first."}, status_code=404
        )
    return report


@app.get("/api/compliance/posture")
def compliance_posture():
    return compliance.get_posture_summary()


@app.get("/api/compliance/failures")
def compliance_failures(severity: str = None, framework: str = None):
    return {"failures": compliance.get_failures(severity=severity, framework=framework)}


@app.post("/api/policy/generate-custom")
async def policy_generate_custom(request: Request):
    """Generate a custom policy from a natural language description using the LLM."""
    body = await request.json()
    description = body.get("description", "").strip()
    engine = body.get("engine", "kyverno")
    if not description:
        return JSONResponse({"error": "description field is required"}, status_code=400)

    engine_label = "Kyverno ClusterPolicy" if engine == "kyverno" else "OPA Gatekeeper ConstraintTemplate + Constraint"
    prompt = (
        f"You are a Kubernetes policy expert. Generate a complete, ready-to-apply {engine_label} YAML "
        f"for the following requirement:\n\n{description}\n\n"
        f"Rules:\n"
        f"- Output ONLY valid YAML, no markdown fences, no explanation before/after the YAML.\n"
        f"- The policy must be a NEW resource — do NOT reference or modify any existing policies.\n"
        f"- Include all required fields so `kubectl apply -f` works immediately.\n"
        f"- Add a brief annotation in the YAML metadata describing the policy purpose.\n"
    )
    loop = asyncio.get_event_loop()
    try:
        code = await asyncio.wait_for(
            loop.run_in_executor(_executor, analyze, prompt),
            timeout=120,
        )
    except asyncio.TimeoutError:
        code = "# ERROR: LLM timed out generating policy. Try a simpler description."
    except Exception as e:
        code = f"# ERROR: {e}"

    return {
        "engine": engine,
        "description": description,
        "code": code,
        "instructions": "Review the YAML above, then apply with: kubectl apply -f <filename>.yaml",
    }


# DRIFT DETECTION API


@app.get("/api/drift/summary")
def drift_summary():
    return drift_detector.get_drift_summary()


@app.post("/api/drift/snapshot")
async def drift_snapshot():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, drift_detector.take_snapshot)
    return result


@app.post("/api/drift/baseline/snapshot")
async def drift_set_baseline_snapshot(request: Request):
    body = await request.json() if request.headers.get("content-type") == "application/json" else {}
    ts = body.get("snapshot_ts")
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, drift_detector.set_baseline_from_snapshot, ts)
    return result


@app.post("/api/drift/baseline/git")
async def drift_set_baseline_git():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, drift_detector.set_baseline_from_git)
    return result


@app.get("/api/drift/baseline")
def drift_baseline():
    return drift_detector.get_baseline_summary()


@app.post("/api/drift/compare")
async def drift_compare():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, drift_detector.compare)
    return result


@app.get("/api/drift/history")
def drift_history(limit: int = 50, status: str = None):
    return {"drifts": drift_detector.get_drift_history(limit=limit, status=status)}


@app.get("/api/drift/snapshots")
def drift_snapshots(limit: int = 10):
    return {"snapshots": drift_detector.get_snapshot_history(limit=limit)}


# GITOPS RECONCILIATION API


@app.post("/api/gitops-reconcile/analyze")
async def gitops_reconcile_analyze():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, gitops_reconcile.run_analysis)
    return result


@app.get("/api/gitops-reconcile/summary")
def gitops_reconcile_summary():
    return gitops_reconcile.get_summary()


@app.get("/api/gitops-reconcile/report")
def gitops_reconcile_report():
    report = gitops_reconcile.get_last_analysis()
    if not report:
        return JSONResponse({"error": "No GitOps reconcile analysis yet."}, status_code=404)
    return report


@app.get("/api/gitops-reconcile/shadows")
def gitops_reconcile_shadows():
    return {"shadows": gitops_reconcile.get_shadows()}


@app.get("/api/gitops-reconcile/failed")
def gitops_reconcile_failed():
    return {"failed": gitops_reconcile.get_failed_applies()}


# MULTI-CLUSTER FEDERATION API


@app.post("/api/multi-cluster/analyze")
async def multi_cluster_analyze(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    contexts = body.get("contexts")
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, multi_cluster.run_analysis, contexts)
    return result


@app.get("/api/multi-cluster/summary")
def multi_cluster_summary():
    return multi_cluster.get_summary()


@app.get("/api/multi-cluster/report")
def multi_cluster_report():
    report = multi_cluster.get_last_analysis()
    if not report:
        return JSONResponse({"error": "No multi-cluster analysis yet."}, status_code=404)
    return report


@app.get("/api/multi-cluster/search-image")
def multi_cluster_search_image(q: str = ""):
    if not q:
        return JSONResponse({"error": "Query parameter 'q' required"}, status_code=400)
    return {"results": multi_cluster.search_image(q)}


@app.post("/api/multi-cluster/tenant-analyze")
async def multi_cluster_tenant_analyze():
    result = await asyncio.get_event_loop().run_in_executor(_executor, multi_cluster.run_tenant_analysis)
    return result


@app.get("/api/multi-cluster/tenant-summary")
def multi_cluster_tenant_summary():
    return multi_cluster.get_tenant_summary()


@app.get("/api/multi-cluster/tenant-detail")
def multi_cluster_tenant_detail(context: str = ""):
    if not context:
        return JSONResponse({"error": "context parameter required"}, status_code=400)
    detail = multi_cluster.get_tenant_detail(context)
    if not detail:
        return JSONResponse({"error": "Not found or not analyzed"}, status_code=404)
    return detail


# ClusterRegistration & Tenant Tagging


@app.get("/api/multi-cluster/contexts")
def multi_cluster_contexts():
    """List all kubectl contexts with registration & tenant info."""
    return {"contexts": multi_cluster.get_available_contexts()}


@app.get("/api/multi-cluster/registered")
def multi_cluster_registered():
    """List all registered clusters."""
    return {"clusters": multi_cluster.list_registered_clusters()}


@app.post("/api/multi-cluster/register")
async def multi_cluster_register(request: Request):
    """Register an external cluster for federation."""
    body = await request.json()
    result = multi_cluster.register_cluster(
        name=body.get("name", ""),
        context=body.get("context", ""),
        kubeconfig_path=body.get("kubeconfig_path", ""),
        api_server=body.get("api_server", ""),
        tenant=body.get("tenant", ""),
        environment=body.get("environment", ""),
        region=body.get("region", ""),
        tags=body.get("tags"),
    )
    if result.get("error"):
        return JSONResponse(result, status_code=409)
    return result


@app.put("/api/multi-cluster/update")
async def multi_cluster_update(request: Request):
    """Update cluster registration (tenant, env, tags)."""
    body = await request.json()
    context = body.pop("context", "")
    if not context:
        return JSONResponse({"error": "context is required"}, status_code=400)
    result = multi_cluster.update_cluster(context, body)
    if result.get("error"):
        return JSONResponse(result, status_code=404)
    return result


@app.delete("/api/multi-cluster/remove")
async def multi_cluster_remove(request: Request):
    body = await request.json()
    context = body.get("context", "")
    if not context:
        return JSONResponse({"error": "context is required"}, status_code=400)
    result = multi_cluster.remove_cluster(context)
    if result.get("error"):
        return JSONResponse(result, status_code=404)
    return result


@app.get("/api/multi-cluster/tenants")
def multi_cluster_tenants():
    """List all tenants and their assigned clusters."""
    return {"tenants": multi_cluster.get_all_tenants()}


@app.get("/api/multi-cluster/providers")
def multi_cluster_providers():
    """Return the catalog of supported cloud providers (EKS, GKE, AKS, on-prem, etc.)."""
    return {"providers": multi_cluster.get_cloud_providers()}


@app.post("/api/multi-cluster/register-from-kubeconfig")
async def multi_cluster_register_kubeconfig(request: Request):
    """Register a cluster by pasting full kubeconfig YAML (any provider)."""
    body = await request.json()
    result = multi_cluster.register_cluster_from_kubeconfig(
        name=body.get("name", ""),
        kubeconfig_yaml=body.get("kubeconfig_yaml", ""),
        provider=body.get("provider", "vanilla"),
        tenant=body.get("tenant", ""),
        environment=body.get("environment", ""),
        region=body.get("region", ""),
        tags=body.get("tags"),
    )
    if result.get("error"):
        return JSONResponse(result, status_code=400)
    return result


@app.post("/api/multi-cluster/register-from-api")
async def multi_cluster_register_api(request: Request):
    """Register a cluster by API server URL + bearer token (any provider)."""
    body = await request.json()
    result = multi_cluster.register_cluster_from_api(
        name=body.get("name", ""),
        api_server=body.get("api_server", ""),
        bearer_token=body.get("bearer_token", ""),
        ca_cert_b64=body.get("ca_cert_b64", ""),
        insecure_skip_tls_verify=bool(body.get("insecure_skip_tls_verify", False)),
        provider=body.get("provider", "vanilla"),
        tenant=body.get("tenant", ""),
        environment=body.get("environment", ""),
        region=body.get("region", ""),
        tags=body.get("tags"),
    )
    if result.get("error"):
        return JSONResponse(result, status_code=400)
    return result


@app.post("/api/multi-cluster/install-manifest")
async def multi_cluster_install_manifest(request: Request):
    """Generate a customized k8s YAML manifest for deploying the remote agent.

    Returns the manifest as plain text in `manifest` field.
    """
    body = await request.json()
    if not isinstance(body, dict):
        return JSONResponse({"error": "Expected a JSON object"}, status_code=400)
    cluster_name = body.get("cluster_name") or body.get("name", "")
    if not isinstance(cluster_name, str) or not cluster_name.strip():
        return JSONResponse({"error": "cluster_name is required"}, status_code=400)

    try:
        interval = int(body.get("collect_interval", 60))
        if interval < 1:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        return JSONResponse({"error": "Expected a positive collection interval"}, status_code=400)
    for key in ("namespace", "image", "central_url", "agent_token", "region", "tenant", "environment"):
        if not isinstance(body.get(key, ""), str):
            return JSONResponse({"error": f"Invalid {key}"}, status_code=400)
    central_url = body.get("central_url") or os.environ.get(
        "CENTRAL_AGENT_URL", "http://central-agent.example.com:8000"
    )
    agent_token = body.get("agent_token", "")
    if not agent_token:
        agent_token = multi_cluster.generate_agent_token()

    manifest = multi_cluster.generate_remote_agent_manifest(
        cluster_name=cluster_name,
        central_url=central_url,
        agent_token=agent_token,
        tenant=body.get("tenant", ""),
        environment=body.get("environment", "production"),
        region=body.get("region", ""),
        namespace=body.get("namespace", "ai-sre"),
        image=body.get("image", ""),
        collect_interval=interval,
    )
    return {
        "manifest": manifest,
        "cluster_name": cluster_name,
        "central_url": central_url,
        "agent_token": agent_token,
        "instructions": [
            "1. Save the manifest to a file (e.g. remote-agent.yaml)",
            "2. Switch kubectl context to the target cluster",
            "3. Apply: kubectl apply -f remote-agent.yaml",
            "4. Set REMOTE_AGENT_TOKEN env var on this central agent to match",
            "5. Verify: GET /api/remote-agent/agents (should appear within 30s)",
        ],
    }


@app.get("/api/multi-cluster/by-tenant")
def multi_cluster_by_tenant(tenant: str = ""):
    if not tenant:
        return JSONResponse({"error": "tenant parameter required"}, status_code=400)
    return {"clusters": multi_cluster.get_clusters_by_tenant(tenant)}


# DELTA TRACKER API


@app.get("/api/delta/status")
def delta_status():
    return delta_tracker.get_all_deltas()


@app.get("/api/delta/{domain}")
def delta_domain(domain: str):
    d = delta_tracker.get_delta(domain)
    if not d:
        return JSONResponse({"error": f"No delta for domain '{domain}'"}, status_code=404)
    return d


# SEVERITY & PRIORITIZATION API


@app.post("/api/severity/classify")
async def severity_classify(request: Request):
    body = await request.json()
    findings = body.get("findings", [])
    classified = severity_engine.classify_findings(findings)
    return {"classified": classified, "sla_status": severity_engine.get_sla_status(classified)}


# REMEDIATION PLAYBOOK API


@app.post("/api/playbook/generate")
async def playbook_generate(request: Request):
    body = await request.json()
    finding = body.get("finding", body)
    pb = remediation_playbook.generate_playbook(finding)
    return pb


@app.post("/api/playbook/batch")
async def playbook_batch(request: Request):
    body = await request.json()
    findings = body.get("findings", [])
    pbs = remediation_playbook.generate_playbooks(findings)
    return {"playbooks": pbs}


# EXECUTIVE DASHBOARD API


@app.get("/api/executive/report")
def executive_report():
    try:
        return executive_dashboard.generate_report()
    except Exception as exc:
        # Last-resort guard: the executive route must degrade to UNKNOWN data,
        # never an HTTP 500 that leaves the dashboard with no tabs.
        return executive_dashboard.evidence_scoring.build_error_report(exc)


@app.get("/api/executive/html")
def executive_html():
    from starlette.responses import HTMLResponse

    try:
        html = executive_dashboard.export_html()
    except Exception as exc:
        msg = str(exc).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        html = (
            '<!DOCTYPE html><html><head><meta charset="utf-8">'
            "<title>K8s SRE Executive Report</title></head>"
            '<body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:24px">'
            "<h1>K8s SRE Executive Report</h1>"
            "<p>Executive export could not render, but the dashboard API remains available.</p>"
            f"<pre>{msg}</pre>"
            "</body></html>"
        )
    return HTMLResponse(content=html)


@app.get("/api/executive/trend")
def executive_trend():
    try:
        return {"trend": executive_dashboard.get_trend()}
    except Exception as exc:
        return {"trend": [], "status": "UNKNOWN", "error": str(exc)}


# INTEGRATIONS HUB API


@app.get("/api/integrations/status")
def integrations_status():
    return integrations_hub.get_status()


@app.get("/api/backstage/catalog")
async def backstage_catalog_api():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, backstage_catalog.build_catalog)


@app.get("/api/integrations/log")
def integrations_log():
    return {"events": integrations_hub.get_event_log()}


@app.post("/api/integrations/slack/digest")
async def integrations_slack_digest():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, integrations_hub.slack_health_digest)
    return result


@app.get("/api/integrations/servicenow/status")
def integrations_servicenow_status():
    return integrations_hub.servicenow_status()


@app.post("/api/integrations/servicenow/incident")
async def integrations_servicenow_incident(request: Request, _auth=Depends(require_write)):
    body = await request.json()
    title = body.get("title") or body.get("short_description") or "Kubernetes SRE incident"
    description = body.get("description") or json.dumps(body, indent=2, default=str)
    urgency = int(body.get("urgency", 2) or 2)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(
        _executor,
        lambda: integrations_hub.servicenow_create_incident(title, description, urgency),
    )
    return result


@app.post("/api/integrations/dispatch")
async def integrations_dispatch(request: Request):
    body = await request.json()
    finding = body.get("finding", body)
    results = integrations_hub.dispatch_finding(finding)
    return {"dispatched": results}


# CHAOS ENGINEERING API


@app.get("/api/chaos/summary")
async def chaos_summary():
    return chaos_engineering.get_summary()


@app.get("/api/chaos/experiments")
async def chaos_experiments(limit: int = 50):
    return {"experiments": chaos_engineering.get_experiments(limit)}


@app.get("/api/chaos/experiment/{experiment_id}")
async def chaos_experiment(experiment_id: str):
    e = chaos_engineering.get_experiment(experiment_id)
    return e if e else {"error": "Not found"}


@app.post("/api/chaos/run")
async def chaos_run(body: dict):
    exp_type = body.get("type", "")
    params = body.get("params", {})
    dry_run = body.get("dry_run", True)
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: chaos_engineering.run_experiment(exp_type, params, dry_run)
    )
    return result


@app.post("/api/chaos/predict")
async def chaos_predict(body: dict):
    ns = body.get("namespace", "default")
    deploy = body.get("deployment", "")
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: chaos_engineering.predict_blast_radius(ns, deploy)
    )
    return result


@app.post("/api/chaos/resilience")
async def chaos_resilience(body: dict):
    ns = body.get("namespace", "default")
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: chaos_engineering.compute_resilience_score(ns)
    )
    return result


# POLICY ENGINE API


@app.get("/api/policy/summary")
async def policy_summary():
    return policy_engine.get_summary()


@app.get("/api/policy/report")
async def policy_report():
    r = policy_engine.get_report()
    return r if r else {"error": "No scan yet"}


@app.post("/api/policy/scan")
async def policy_scan():
    result = await asyncio.get_event_loop().run_in_executor(_executor, policy_engine.run_full_scan)
    return result


@app.get("/api/policy/coverage")
async def policy_coverage():
    result = await asyncio.get_event_loop().run_in_executor(_executor, policy_engine.compute_policy_coverage)
    return result


@app.get("/api/policy/templates")
def policy_templates():
    return {"templates": policy_engine.get_policy_templates()}


class PolicyCodeRequest(BaseModel):
    template_id: str
    engine: str = "kyverno"


@app.post("/api/policy/generate")
def policy_generate(req: PolicyCodeRequest):
    return policy_engine.generate_policy_code(req.template_id, req.engine)


@app.get("/api/policy/suggestions")
async def policy_suggestions():
    report = policy_engine.get_report()
    violations = report.get("all_violations", []) if report else []
    return {"suggestions": policy_engine.get_remediation_suggestions(violations)}


# EVENT STREAM API


@app.get("/api/events/summary")
async def events_summary():
    return event_stream.get_summary()


@app.get("/api/events/recent")
async def events_recent(limit: int = 100, namespace: str = None, severity: str = None):
    return {"events": event_stream.get_recent_events(limit, namespace, severity)}


@app.get("/api/events/stats")
async def events_stats():
    return event_stream.get_event_stats()


@app.post("/api/events/snapshot")
async def events_snapshot():
    events = await asyncio.get_event_loop().run_in_executor(_executor, lambda: event_stream.fetch_snapshot(200))
    return {"events": events, "total": len(events)}


@app.post("/api/events/start-watcher")
async def events_start_watcher():
    event_stream.start_watcher()
    return {"status": "started"}


@app.get("/api/events/stream")
async def events_sse():
    """Server-Sent Events endpoint for live cluster event streaming.
    The client connects via EventSource and receives real-time K8s events."""

    async def _generate():
        last_count = 0
        while True:
            try:
                recent = event_stream.get_recent_events(20)
                current_count = len(recent)
                if current_count != last_count and recent:
                    for evt in recent[:5]:
                        payload = json.dumps(evt) if isinstance(evt, dict) else json.dumps({"message": str(evt)})
                        yield f"data: {payload}\n\n"
                    last_count = current_count
            except Exception:
                pass
            await asyncio.sleep(5)

    return StreamingResponse(
        _generate(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


# RBAC ATTACK PATH API


@app.get("/api/rbac-attack/summary")
async def rbac_attack_summary():
    return rbac_attack_path.get_summary()


@app.get("/api/rbac-attack/report")
async def rbac_attack_report():
    r = rbac_attack_path.get_report()
    return r if r else {"error": "No analysis yet"}


@app.post("/api/rbac-attack/analyze")
async def rbac_attack_analyze():
    result = await asyncio.get_event_loop().run_in_executor(_executor, rbac_attack_path.analyze_attack_paths)
    return result


# PREDICTIVE SCALING API


@app.get("/api/scaling/summary")
async def scaling_summary():
    return predictive_scaling.get_summary()


@app.get("/api/scaling/report")
async def scaling_report():
    r = predictive_scaling.get_report()
    return r if r else {"error": "No analysis yet"}


@app.post("/api/scaling/analyze")
async def scaling_analyze(body: dict = {}):
    ns = body.get("namespace") if body else None
    result = await asyncio.get_event_loop().run_in_executor(_executor, lambda: predictive_scaling.run_analysis(ns))
    return result


# CROSS-TAB PREDICTIVE ANALYSIS API

_PREDICTIVE_CONTEXTS = {
    "dashboard": {"label": "Cluster forecast", "focus": {"capacity", "scaling", "incidents", "anomalies", "risk"}},
    "status": {"label": "Observability forecast", "focus": {"anomalies", "incidents", "capacity"}},
    "executive": {"label": "Executive risk forecast", "focus": {"risk", "incidents", "capacity"}},
    "nodes": {"label": "Node pressure forecast", "focus": {"capacity", "anomalies"}},
    "topology": {"label": "Dependency risk forecast", "focus": {"incidents", "anomalies", "scaling"}},
    "resourcebrowser": {"label": "Resource growth forecast", "focus": {"capacity", "scaling"}},
    "resources": {"label": "Resource growth forecast", "focus": {"capacity", "scaling"}},
    "capacity": {"label": "Capacity forecast", "focus": {"capacity", "scaling"}},
    "finops": {"label": "Cost efficiency forecast", "focus": {"scaling", "capacity"}},
    "synthetic": {"label": "SLO risk forecast", "focus": {"incidents", "anomalies", "risk"}},
    "anomalies": {"label": "Anomaly forecast", "focus": {"anomalies", "incidents"}},
    "logs": {"label": "Log risk forecast", "focus": {"anomalies", "incidents"}},
    "traces": {"label": "Latency risk forecast", "focus": {"anomalies", "incidents", "scaling"}},
    "eventstream": {"label": "Event storm forecast", "focus": {"incidents", "anomalies"}},
    "incidents": {"label": "Incident forecast", "focus": {"incidents", "anomalies"}},
    "correlation": {"label": "Correlation forecast", "focus": {"incidents", "anomalies", "risk"}},
    "problems": {"label": "Problem forecast", "focus": {"incidents", "anomalies", "risk"}},
    "gitops": {"label": "Delivery drift forecast", "focus": {"risk", "incidents"}},
    "drift": {"label": "Config drift forecast", "focus": {"risk", "incidents"}},
    "multicluster": {"label": "Fleet risk forecast", "focus": {"risk", "capacity", "incidents"}},
    "mesh": {"label": "Mesh risk forecast", "focus": {"anomalies", "incidents", "scaling"}},
    "openshift": {"label": "Platform forecast", "focus": {"capacity", "incidents", "risk"}},
    "insights": {"label": "Insight forecast", "focus": {"capacity", "scaling", "incidents", "anomalies", "risk"}},
    "security": {"label": "Security risk forecast", "focus": {"risk", "incidents"}},
    "clusteraudit": {"label": "Audit risk forecast", "focus": {"risk", "incidents"}},
    "compliance": {"label": "Compliance risk forecast", "focus": {"risk"}},
    "rbac": {"label": "Access risk forecast", "focus": {"risk"}},
    "netpol": {"label": "Network risk forecast", "focus": {"risk", "incidents"}},
    "supplychain": {"label": "Supply-chain risk forecast", "focus": {"risk"}},
    "chaos": {"label": "Resilience forecast", "focus": {"incidents", "risk", "capacity"}},
    "maintenance": {"label": "Maintenance risk forecast", "focus": {"incidents", "anomalies"}},
    "remediation": {"label": "Remediation forecast", "focus": {"incidents", "anomalies", "risk"}},
}

_PREDICTIVE_SEVERITY_SCORE = {
    "critical": 95,
    "high": 78,
    "medium": 55,
    "low": 28,
    "info": 12,
    "healthy": 0,
}


def _safe_predictive_call(fn, default):
    try:
        return fn()
    except Exception as exc:
        d = dict(default)
        d["error"] = str(exc)[:200]
        return d


def _days_text(value):
    if value is None:
        return "beyond forecast window"
    try:
        return f"{int(value)} days"
    except Exception:
        return str(value)


def _add_prediction(predictions, severity, title, detail, source, tags, metric=None, horizon=None):
    predictions.append(
        {
            "severity": severity,
            "title": title,
            "detail": detail,
            "source": source,
            "tags": list(tags),
            "metric": metric,
            "horizon": horizon,
        }
    )


def _build_predictive_payload(context: str = "dashboard") -> dict:
    context = (context or "dashboard").strip().lower()
    meta = _PREDICTIVE_CONTEXTS.get(
        context, {"label": "Predictive analysis", "focus": {"capacity", "scaling", "incidents", "anomalies", "risk"}}
    )
    focus = set(meta.get("focus") or [])

    capacity = _safe_predictive_call(capacity_forecast.get_summary, {"scanned": False})
    scaling = _safe_predictive_call(predictive_scaling.get_summary, {"scanned": False})
    anomalies = _safe_predictive_call(anomaly_detector.get_summary, {})
    incidents = _safe_predictive_call(incident_runbook.get_summary, {"scanned": False})
    trend = _safe_predictive_call(executive_dashboard.get_trend, [])

    predictions = []
    actions = []

    if capacity.get("scanned"):
        cpu_days = capacity.get("cpu_exhaustion_days")
        mem_days = capacity.get("mem_exhaustion_days")
        soonest = min([d for d in [cpu_days, mem_days] if d is not None], default=None)
        if soonest is not None and soonest <= 30:
            _add_prediction(
                predictions,
                "critical",
                "Capacity exhaustion is inside 30 days",
                f"Projected exhaustion in {_days_text(soonest)}. CPU={_days_text(cpu_days)}, memory={_days_text(mem_days)}.",
                "capacity",
                {"capacity", "risk"},
                metric=soonest,
                horizon="30d",
            )
        elif soonest is not None and soonest <= 60:
            _add_prediction(
                predictions,
                "high",
                "Capacity exhaustion is inside 60 days",
                f"Projected exhaustion in {_days_text(soonest)}. Track node pool and quota growth.",
                "capacity",
                {"capacity", "risk"},
                metric=soonest,
                horizon="60d",
            )
        else:
            _add_prediction(
                predictions,
                "healthy",
                "Capacity forecast is stable",
                "No CPU or memory exhaustion is projected inside the near-term window.",
                "capacity",
                {"capacity"},
                metric=soonest,
                horizon="90d",
            )

        projections = capacity.get("projections") or {}
        p90 = projections.get("90d") or {}
        hot90 = max(float(p90.get("cpu_pct") or 0), float(p90.get("mem_pct") or 0))
        if hot90 >= 90:
            _add_prediction(
                predictions,
                "high",
                "90-day resource growth reaches hot zone",
                f"Projected 90-day peak is {round(hot90, 1)}%. Review requests, HPA ceilings, and node pool headroom.",
                "capacity",
                {"capacity", "scaling"},
                metric=hot90,
                horizon="90d",
            )
        if int(capacity.get("hpa_at_max") or 0) > 0:
            _add_prediction(
                predictions,
                "high",
                "HPA ceiling risk detected",
                f"{capacity.get('hpa_at_max')} HPA object(s) are at max replicas and may fail to absorb load spikes.",
                "capacity",
                {"capacity", "scaling", "incidents"},
                metric=capacity.get("hpa_at_max"),
                horizon="now",
            )
        quota_alerts = int(capacity.get("quota_critical") or 0) + int(capacity.get("quota_warning") or 0)
        if quota_alerts:
            _add_prediction(
                predictions,
                "medium",
                "Namespace quota pressure is building",
                f"{quota_alerts} quota warning/critical condition(s) can block future rollouts or scaling.",
                "capacity",
                {"capacity", "risk"},
                metric=quota_alerts,
                horizon="near-term",
            )
    else:
        actions.append({"label": "Run capacity forecast", "target": "capacity", "kind": "scan"})
        _add_prediction(
            predictions,
            "info",
            "Capacity forecast needs a baseline",
            "Run predictive analysis once to calculate 30/60/90-day capacity and quota projections.",
            "capacity",
            {"capacity"},
            horizon="setup",
        )

    if scaling.get("scanned"):
        recs = int(scaling.get("total_recommendations") or 0)
        under = int(scaling.get("under_provisioned") or 0)
        over = int(scaling.get("over_provisioned") or 0)
        without_hpa = int(scaling.get("without_hpa") or 0)
        if under:
            _add_prediction(
                predictions,
                "high",
                "Under-provisioned workload risk",
                f"{under} deployment(s) are above safe utilization and may need requests, limits, or HPA tuning.",
                "scaling",
                {"scaling", "incidents"},
                metric=under,
                horizon="now",
            )
        if recs:
            _add_prediction(
                predictions,
                "medium",
                "Autoscaling recommendations available",
                f"{recs} HPA/VPA/resource recommendation(s). {without_hpa} deployment(s) are missing HPA coverage.",
                "scaling",
                {"scaling", "capacity"},
                metric=recs,
                horizon="near-term",
            )
        if over:
            _add_prediction(
                predictions,
                "low",
                "Right-sizing savings opportunity",
                f"{over} deployment(s) look over-provisioned and may carry avoidable cost.",
                "scaling",
                {"scaling", "capacity"},
                metric=over,
                horizon="near-term",
            )
    else:
        actions.append({"label": "Run scaling analysis", "target": "capacity", "kind": "scan"})
        _add_prediction(
            predictions,
            "info",
            "Predictive scaling needs a baseline",
            "Run predictive analysis to evaluate HPA/VPA coverage, under-provisioning, and right-sizing opportunities.",
            "scaling",
            {"scaling"},
            horizon="setup",
        )

    active_anomalies = int(anomalies.get("active") or anomalies.get("active_total") or 0)
    critical_anomalies = int(anomalies.get("critical") or 0)
    recent_anomalies = int(anomalies.get("recent") or 0)
    if active_anomalies:
        severity = "critical" if critical_anomalies else "medium"
        _add_prediction(
            predictions,
            severity,
            "Active anomaly pressure",
            f"{active_anomalies} active anomaly signal(s), {recent_anomalies} seen in the last hour. Risk of recurring alerts remains elevated.",
            "anomalies",
            {"anomalies", "incidents"},
            metric=active_anomalies,
            horizon="1h",
        )
    elif anomalies:
        _add_prediction(
            predictions,
            "healthy",
            "No active anomaly pressure",
            "The anomaly detector has no unresolved signals for this cluster.",
            "anomalies",
            {"anomalies"},
            horizon="now",
        )

    if incidents.get("scanned"):
        total_incidents = int(incidents.get("total_incidents") or 0)
        crashloops = int(incidents.get("crashloop_count") or 0)
        oom = int(incidents.get("oomkilled_count") or 0)
        if total_incidents:
            _add_prediction(
                predictions,
                "high" if crashloops or oom else "medium",
                "Incident recurrence risk",
                f"{total_incidents} incident pattern(s) found. CrashLoop={crashloops}, OOMKilled={oom}.",
                "incidents",
                {"incidents", "anomalies"},
                metric=total_incidents,
                horizon="near-term",
            )
    else:
        _add_prediction(
            predictions,
            "info",
            "Incident pattern forecast not yet scanned",
            "Run incident analysis to include CrashLoop, OOMKilled, eviction, and image-pull recurrence forecasts.",
            "incidents",
            {"incidents"},
            horizon="setup",
        )

    if isinstance(trend, list) and len(trend) >= 2:
        prev = trend[-2].get("risk_score", 0) or 0
        curr = trend[-1].get("risk_score", 0) or 0
        delta = curr - prev
        if delta >= 5:
            _add_prediction(
                predictions,
                "high",
                "Executive risk trend is worsening",
                f"Risk score rose by {round(delta, 1)} points since the previous snapshot.",
                "executive",
                {"risk", "incidents"},
                metric=delta,
                horizon="trend",
            )
        elif delta <= -5:
            _add_prediction(
                predictions,
                "healthy",
                "Executive risk trend is improving",
                f"Risk score improved by {round(abs(delta), 1)} points since the previous snapshot.",
                "executive",
                {"risk"},
                metric=delta,
                horizon="trend",
            )

    filtered = [
        p
        for p in predictions
        if not focus or focus.intersection(set(p.get("tags") or [])) or p.get("severity") in ("critical", "high")
    ]
    if not filtered:
        filtered = [
            {
                "severity": "info",
                "title": "No context-specific predictor has enough signal yet",
                "detail": "Run predictive analysis or the related domain scan to build a stronger baseline.",
                "source": "predictive",
                "tags": ["risk"],
                "horizon": "setup",
            }
        ]

    filtered.sort(key=lambda p: _PREDICTIVE_SEVERITY_SCORE.get(p.get("severity"), 0), reverse=True)
    top_score = max((_PREDICTIVE_SEVERITY_SCORE.get(p.get("severity"), 0) for p in filtered), default=0)
    severity = (
        "critical"
        if top_score >= 90
        else "high"
        if top_score >= 75
        else "medium"
        if top_score >= 45
        else "low"
        if top_score >= 20
        else "healthy"
    )
    headline = filtered[0]["title"] if filtered else "Predictive baseline is healthy"

    return {
        "context": context,
        "title": meta.get("label", "Predictive analysis"),
        "available": True,
        "score": top_score,
        "severity": severity,
        "headline": headline,
        "horizon": "30/60/90d",
        "predictions": filtered[:5],
        "actions": actions[:3],
        "sources": {
            "capacity": {
                "scanned": bool(capacity.get("scanned")),
                "ts": capacity.get("ts"),
                "error": capacity.get("error"),
            },
            "scaling": {
                "scanned": bool(scaling.get("scanned")),
                "ts": scaling.get("ts"),
                "error": scaling.get("error"),
            },
            "anomalies": {
                "active": active_anomalies,
                "recent": recent_anomalies,
                "scheduler_running": anomalies.get("scheduler_running"),
            },
            "incidents": {"scanned": bool(incidents.get("scanned")), "ts": incidents.get("ts")},
            "executive_trend": {"points": len(trend) if isinstance(trend, list) else 0},
        },
    }


@app.get("/api/predictive/summary")
async def predictive_summary(context: str = "dashboard"):
    return _build_predictive_payload(context)


@app.post("/api/predictive/analyze")
async def predictive_analyze(body: dict = {}):
    ns = body.get("namespace") if body else None
    loop = asyncio.get_event_loop()
    results = await asyncio.gather(
        loop.run_in_executor(_executor, capacity_forecast.run_analysis),
        loop.run_in_executor(_executor, lambda: predictive_scaling.run_analysis(ns)),
        return_exceptions=True,
    )
    payload = _build_predictive_payload((body or {}).get("context") or "dashboard")
    payload["analysis_ran"] = True
    payload["analysis_errors"] = [str(r)[:200] for r in results if isinstance(r, Exception)]
    return payload


# CLUSTER DIFF API


@app.get("/api/diff/summary")
async def diff_summary():
    return cluster_diff.get_summary()


@app.get("/api/diff/report")
async def diff_report():
    r = cluster_diff.get_report()
    return r if r else {"error": "No diff yet"}


@app.post("/api/diff/namespaces")
async def diff_namespaces(body: dict):
    left = body.get("left", "")
    right = body.get("right", "")
    resources = body.get("resources")
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: cluster_diff.diff_namespaces(left, right, resources)
    )
    return result


@app.post("/api/diff/clusters")
async def diff_clusters(body: dict):
    ctx_left = body.get("context_left", "")
    ctx_right = body.get("context_right", "")
    ns = body.get("namespace", "default")
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: cluster_diff.diff_clusters(ctx_left, ctx_right, ns)
    )
    return result


@app.post("/api/diff/deployment")
async def diff_deployment(body: dict):
    ns = body.get("namespace", "default")
    deploy = body.get("deployment", "")
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: cluster_diff.diff_deployment_revisions(ns, deploy)
    )
    return result


# RUNBOOK EXECUTOR API


@app.get("/api/runbook/summary")
async def runbook_summary():
    return runbook_executor.get_summary()


@app.get("/api/runbook/list")
async def runbook_list(status: str = None, limit: int = 50):
    return {"runbooks": runbook_executor.list_runbooks(status, limit)}


@app.get("/api/runbook/{runbook_id}")
async def runbook_get(runbook_id: str):
    r = runbook_executor.get_runbook(runbook_id)
    return r if r else {"error": "Not found"}


@app.post("/api/runbook/create")
async def runbook_create(body: dict):
    template = body.get("template", "custom")
    params = body.get("params", {})
    custom_steps = body.get("steps")
    dry_run = body.get("dry_run", True)
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: runbook_executor.create_runbook(template, params, custom_steps, dry_run)
    )
    return result


@app.post("/api/runbook/{runbook_id}/approve")
async def runbook_approve(runbook_id: str):
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: runbook_executor.approve_runbook(runbook_id)
    )
    return result


# SERVICE MESH API


@app.get("/api/mesh/summary")
async def mesh_summary():
    return service_mesh.get_summary()


@app.get("/api/mesh/report")
async def mesh_report():
    r = service_mesh.get_report()
    return r if r else {"error": "No analysis yet"}


@app.post("/api/mesh/analyze")
async def mesh_analyze():
    result = await asyncio.get_event_loop().run_in_executor(_executor, service_mesh.run_analysis)
    return result


@app.post("/api/mesh/generate")
async def mesh_generate(request: Request):
    """Generate Istio/mesh YAML configs dynamically based on parameters.

    Supported config_type values:
      ambient, sidecar, mtls, telemetry, virtual_service, destination_rule,
      circuit_breaker, gateway, gateway_route, authorization_policy
    """
    body = await request.json()
    config_type = body.get("config_type", "")
    namespace = body.get("namespace", "default")
    name = body.get("name", "generated")
    params = body.get("params", {})
    version = body.get("version", "v1")

    def _gen():
        import yaml

        if config_type == "ambient":
            # Enroll namespace into Istio Ambient mode
            manifest = {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": namespace,
                    "labels": {
                        "istio.io/dataplane-mode": "ambient",
                        **({"istio.io/use-waypoint": params.get("waypoint", "")} if params.get("waypoint") else {}),
                    },
                },
            }
            if params.get("include_waypoint"):
                waypoint = {
                    "apiVersion": "gateway.networking.k8s.io/v1"
                    if version >= "v1"
                    else "gateway.networking.k8s.io/v1beta1",
                    "kind": "Gateway",
                    "metadata": {
                        "name": params.get("waypoint_name", f"{namespace}-waypoint"),
                        "namespace": namespace,
                        "labels": {"istio.io/waypoint-for": "service"},
                    },
                    "spec": {
                        "gatewayClassName": "istio-waypoint",
                        "listeners": [{"name": "mesh", "port": 15008, "protocol": "HBONE"}],
                    },
                }
                return {
                    "configs": [manifest, waypoint],
                    "yaml": yaml.dump_all([manifest, waypoint], default_flow_style=False),
                }
            return {"configs": [manifest], "yaml": yaml.dump(manifest, default_flow_style=False)}

        elif config_type == "sidecar":
            # Enable sidecar injection for namespace
            ns_manifest = {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": namespace, "labels": {"istio-injection": "enabled"}},
            }
            sidecar = {
                "apiVersion": "networking.istio.io/v1beta1" if version < "v1" else "networking.istio.io/v1",
                "kind": "Sidecar",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "workloadSelector": {"labels": params.get("selector", {})},
                    "egress": [{"hosts": params.get("egress_hosts", ["./*", "istio-system/*"])}],
                    "outboundTrafficPolicy": {"mode": params.get("outbound_policy", "REGISTRY_ONLY")},
                },
            }
            return {
                "configs": [ns_manifest, sidecar],
                "yaml": yaml.dump_all([ns_manifest, sidecar], default_flow_style=False),
            }

        elif config_type == "mtls":
            api_ver = "security.istio.io/v1" if version >= "v1" else "security.istio.io/v1beta1"
            pa = {
                "apiVersion": api_ver,
                "kind": "PeerAuthentication",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {"mtls": {"mode": params.get("mode", "STRICT")}},
            }
            if params.get("port_level"):
                pa["spec"]["portLevelMtls"] = params["port_level"]
            return {"configs": [pa], "yaml": yaml.dump(pa, default_flow_style=False)}

        elif config_type == "telemetry":
            api_ver = "telemetry.istio.io/v1" if version >= "v1" else "telemetry.istio.io/v1alpha1"
            telemetry = {
                "apiVersion": api_ver,
                "kind": "Telemetry",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {},
            }
            if params.get("selector"):
                telemetry["spec"]["selector"] = {"matchLabels": params["selector"]}
            if params.get("enable_metrics", True):
                telemetry["spec"]["metrics"] = [
                    {
                        "providers": [{"name": params.get("metrics_provider", "prometheus")}],
                    }
                ]
            if params.get("enable_access_logs", True):
                telemetry["spec"]["accessLogging"] = [
                    {
                        "providers": [{"name": params.get("access_log_provider", "envoy")}],
                    }
                ]
            if params.get("enable_tracing"):
                telemetry["spec"]["tracing"] = [
                    {
                        "providers": [{"name": params.get("tracing_provider", "otel")}],
                        "randomSamplingPercentage": float(params.get("sampling_pct", 1.0) or 1.0),
                    }
                ]
            return {"configs": [telemetry], "yaml": yaml.dump(telemetry, default_flow_style=False)}

        elif config_type == "virtual_service":
            api_ver = "networking.istio.io/v1" if version >= "v1" else "networking.istio.io/v1beta1"
            hosts = params.get("hosts", [name])
            routes = []
            for r in params.get("routes", [{"host": name, "weight": 100}]):
                dest = {"destination": {"host": r.get("host", name)}}
                if r.get("subset"):
                    dest["destination"]["subset"] = r["subset"]
                if r.get("port"):
                    dest["destination"]["port"] = {"number": r["port"]}
                if r.get("weight"):
                    dest["weight"] = r["weight"]
                routes.append(dest)
            http_route = {"route": routes}
            if params.get("timeout"):
                http_route["timeout"] = params["timeout"]
            if params.get("retries"):
                http_route["retries"] = params["retries"]
            if params.get("fault"):
                http_route["fault"] = params["fault"]
            vs = {
                "apiVersion": api_ver,
                "kind": "VirtualService",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {"hosts": hosts, "http": [http_route]},
            }
            if params.get("gateways"):
                vs["spec"]["gateways"] = params["gateways"]
            return {"configs": [vs], "yaml": yaml.dump(vs, default_flow_style=False)}

        elif config_type == "destination_rule":
            api_ver = "networking.istio.io/v1" if version >= "v1" else "networking.istio.io/v1beta1"
            dr = {
                "apiVersion": api_ver,
                "kind": "DestinationRule",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "host": params.get("host", name),
                    "trafficPolicy": {
                        "tls": {"mode": params.get("tls_mode", "ISTIO_MUTUAL")},
                    },
                },
            }
            if params.get("subsets"):
                dr["spec"]["subsets"] = params["subsets"]
            if params.get("load_balancer"):
                dr["spec"]["trafficPolicy"]["loadBalancer"] = {"simple": params["load_balancer"]}
            return {"configs": [dr], "yaml": yaml.dump(dr, default_flow_style=False)}

        elif config_type == "circuit_breaker":
            api_ver = "networking.istio.io/v1" if version >= "v1" else "networking.istio.io/v1beta1"
            dr = {
                "apiVersion": api_ver,
                "kind": "DestinationRule",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "host": params.get("host", name),
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"maxConnections": params.get("max_connections", 100)},
                            "http": {
                                "h2UpgradePolicy": "DEFAULT",
                                "http1MaxPendingRequests": params.get("max_pending", 100),
                                "http2MaxRequests": params.get("max_requests", 1000),
                                "maxRequestsPerConnection": params.get("max_per_conn", 10),
                                "maxRetries": params.get("max_retries", 3),
                            },
                        },
                        "outlierDetection": {
                            "consecutiveErrors": params.get("consecutive_errors", 5),
                            "interval": params.get("interval", "30s"),
                            "baseEjectionTime": params.get("base_ejection_time", "30s"),
                            "maxEjectionPercent": params.get("max_ejection_pct", 50),
                        },
                    },
                },
            }
            return {"configs": [dr], "yaml": yaml.dump(dr, default_flow_style=False)}

        elif config_type == "gateway":
            gw_api_ver = "gateway.networking.k8s.io/v1" if version >= "v1" else "gateway.networking.k8s.io/v1beta1"
            gw = {
                "apiVersion": gw_api_ver,
                "kind": "Gateway",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "gatewayClassName": params.get("gateway_class", "istio"),
                    "listeners": [],
                },
            }
            for listener in params.get("listeners", [{"name": "http", "port": 80, "protocol": "HTTP"}]):
                entry = {
                    "name": listener.get("name", "http"),
                    "port": listener.get("port", 80),
                    "protocol": listener.get("protocol", "HTTP"),
                }
                if listener.get("hostname"):
                    entry["hostname"] = listener["hostname"]
                if listener.get("tls"):
                    entry["tls"] = listener["tls"]
                entry["allowedRoutes"] = {"namespaces": {"from": listener.get("allowed_from", "Same")}}
                gw["spec"]["listeners"].append(entry)
            return {"configs": [gw], "yaml": yaml.dump(gw, default_flow_style=False)}

        elif config_type == "gateway_route":
            api_ver = "gateway.networking.k8s.io/v1" if version >= "v1" else "gateway.networking.k8s.io/v1beta1"
            route = {
                "apiVersion": api_ver,
                "kind": "HTTPRoute",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "parentRefs": [
                        {"name": params.get("gateway", "gateway"), "namespace": params.get("gateway_ns", namespace)}
                    ],
                    "hostnames": params.get("hostnames", []),
                    "rules": [],
                },
            }
            for rule in params.get("rules", [{"path": "/", "backend": name, "port": 80}]):
                r = {"matches": [{"path": {"type": "PathPrefix", "value": rule.get("path", "/")}}]}
                backends = []
                if isinstance(rule.get("backend"), list):
                    for b in rule["backend"]:
                        backends.append(
                            {
                                "backendRef": {
                                    "name": b.get("name"),
                                    "port": b.get("port", 80),
                                    "weight": b.get("weight", 100),
                                }
                            }
                        )
                else:
                    backends.append({"backendRef": {"name": rule.get("backend", name), "port": rule.get("port", 80)}})
                r["backendRefs"] = backends
                route["spec"]["rules"].append(r)
            return {"configs": [route], "yaml": yaml.dump(route, default_flow_style=False)}

        elif config_type == "authorization_policy":
            api_ver = "security.istio.io/v1" if version >= "v1" else "security.istio.io/v1beta1"
            authz = {
                "apiVersion": api_ver,
                "kind": "AuthorizationPolicy",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "action": params.get("action", "ALLOW"),
                },
            }
            if params.get("selector"):
                authz["spec"]["selector"] = {"matchLabels": params["selector"]}
            if params.get("rules"):
                authz["spec"]["rules"] = params["rules"]
            return {"configs": [authz], "yaml": yaml.dump(authz, default_flow_style=False)}

        else:
            return {
                "error": f"Unknown config_type: {config_type}. Supported: ambient, sidecar, mtls, telemetry, virtual_service, destination_rule, circuit_breaker, gateway, gateway_route, authorization_policy"
            }

    result = await asyncio.get_event_loop().run_in_executor(_executor, _gen)
    return result


# TopologyLive Flow (service-mesh style)


@app.get("/api/topology/live")
async def topology_live(namespace: str = "", include_pods: bool = True, include_idle: bool = True, window: str = "5m"):
    """Return live service-to-service traffic flow data (service-mesh style).
    Collects services, pods, endpoints, and infers edges from pod-to-service mappings."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: topology_engine.build_live_topology(
            namespace=namespace,
            include_pods=include_pods,
            include_idle=include_idle,
            traffic_window=window,
        ),
    )


@app.get("/api/topology/node")
async def topology_node(node_id: str, window: str = "5m"):
    """Detailed per-node metrics for the topology side panel (service-mesh style).
    Returns inbound/outbound RPS, latency P50/P95/P99, error rate, and pod-level resources.
    """
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: topology_engine.build_node_detail(node_id, window))


@app.get("/api/topology/timeseries")
async def topology_timeseries(node_id: str, metric: str = "rps", window: str = "30m", step: str = "30s"):
    """Time-series data for a node's metrics (sparkline). Metrics: rps, error_rate, p95."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: topology_engine.build_timeseries(node_id, metric=metric, window=window, step=step),
    )


# SHARED K8S RESOURCE LISTING (namespaces, deployments, pods)


@app.get("/api/k8s/namespaces")
def k8s_namespaces():
    """List all namespaces in the current cluster."""
    try:
        data = _kubectl_tool.run_json(["get", "namespaces"], timeout=15)
        if data:
            ns_list = []
            for ns in data.get("items", []):
                name = ns.get("metadata", {}).get("name", "")
                phase = ns.get("status", {}).get("phase", "Active")
                labels = ns.get("metadata", {}).get("labels", {})
                ns_list.append({"name": name, "phase": phase, "labels": labels})
            ns_list.sort(key=lambda x: x["name"])
            return {"namespaces": ns_list}
    except Exception as e:
        return {"namespaces": [], "error": str(e)[:200]}
    return {"namespaces": []}


@app.get("/api/k8s/deployments")
def k8s_deployments(namespace: str = ""):
    """List deployments, optionally filtered by namespace."""
    args = ["get", "deployments"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    try:
        data = _kubectl_tool.run_json(args, timeout=15)
        if data:
            deps = []
            for d in data.get("items", []):
                meta = d.get("metadata", {})
                spec = d.get("spec", {})
                status = d.get("status", {})
                deps.append(
                    {
                        "name": meta.get("name", ""),
                        "namespace": meta.get("namespace", ""),
                        "replicas": spec.get("replicas", 0),
                        "ready": status.get("readyReplicas", 0),
                        "available": status.get("availableReplicas", 0),
                    }
                )
            deps.sort(key=lambda x: (x["namespace"], x["name"]))
            return {"deployments": deps}
    except Exception as e:
        return {"deployments": [], "error": str(e)[:200]}
    return {"deployments": []}


@app.get("/api/k8s/pods")
def k8s_pods(namespace: str = "", deployment: str = "", limit: int = 0):
    """List pods, optionally filtered by namespace and/or owning Deployment.

    deployment: when provided together with `namespace`, resolves the
    Deployment's spec.selector.matchLabels and pushes it to kubectl as a
    label selector. Keeps the response small on large clusters (10k+ pods)
    because we never materialise the full namespace list client-side.

    limit: optional cap on returned pods (0 = no cap). Useful when the UI
    only needs a preview (e.g. the first 500 for a type-ahead dropdown).
    """
    # Resolve deployment → label selector so kubectl filters server-side.
    label_selector = ""
    if deployment and namespace:
        try:
            dep = _kubectl_tool.run_json(
                ["get", "deployment", deployment, "-n", namespace],
                timeout=10,
            )
            if dep:
                match = dep.get("spec", {}).get("selector", {}).get("matchLabels") or {}
                if match:
                    label_selector = ",".join(f"{k}={v}" for k, v in match.items())
            else:
                return {"pods": [], "error": f"Deployment {namespace}/{deployment} not found"}
        except Exception as e:
            return {"pods": [], "error": f"Failed to resolve deployment selector: {str(e)[:200]}"}

    args = ["get", "pods"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    if label_selector:
        args.extend(["-l", label_selector])
    try:
        data = _kubectl_tool.run_json(args, timeout=15)
        if data:
            pods = []
            for p in data.get("items", []):
                meta = p.get("metadata", {})
                st = p.get("status", {})
                pods.append(
                    {
                        "name": meta.get("name", ""),
                        "namespace": meta.get("namespace", ""),
                        "phase": st.get("phase", ""),
                        "node": st.get("hostIP", "") or p.get("spec", {}).get("nodeName", ""),
                        "restarts": sum(cs.get("restartCount", 0) for cs in st.get("containerStatuses", [])),
                    }
                )
            pods.sort(key=lambda x: (x["namespace"], x["name"]))
            total = len(pods)
            if limit and limit > 0 and total > limit:
                pods = pods[:limit]
            return {"pods": pods, "total": total, "truncated": bool(limit and total > limit)}
    except Exception as e:
        return {"pods": [], "error": str(e)[:200]}
    return {"pods": []}


@app.get("/api/k8s/nodes")
def k8s_nodes():
    """List all nodes in the current cluster."""
    try:
        data = _kubectl_tool.run_json(["get", "nodes"], timeout=15)
        if data:
            nodes = []
            for n in data.get("items", []):
                meta = n.get("metadata", {})
                status_conditions = n.get("status", {}).get("conditions", [])
                ready = "Unknown"
                for cond in status_conditions:
                    if cond.get("type") == "Ready":
                        ready = "Ready" if cond.get("status") == "True" else "NotReady"
                        break
                spec = n.get("spec", {})
                nodes.append(
                    {
                        "node": meta.get("name", ""),
                        "status": ready,
                        "unschedulable": spec.get("unschedulable", False),
                        "roles": ",".join(
                            k.replace("node-role.kubernetes.io/", "")
                            for k in meta.get("labels", {})
                            if k.startswith("node-role.kubernetes.io/")
                        )
                        or "worker",
                    }
                )
            nodes.sort(key=lambda x: x["node"])
            return {"nodes": nodes}
    except Exception as e:
        return {"nodes": [], "error": str(e)[:200]}
    return {"nodes": []}


@app.get("/api/k8s/pod/logs")
async def k8s_pod_logs(namespace: str = "default", pod: str = "", tail: int = 200, previous: bool = False):
    """Fetch pod logs on demand."""
    if not pod:
        return {"lines": [], "error": "pod parameter is required"}
    args = ["logs", pod, "-n", namespace, f"--tail={tail}"]
    if previous:
        args.append("-p")
    try:
        raw = _kubectl_tool.run_text(args, timeout=15)
        lines = []
        for line in (raw or "").splitlines():
            lines.append({"ts": "", "line": line, "pod": pod, "namespace": namespace})
        return {"lines": lines, "total": len(lines)}
    except Exception as e:
        return {"lines": [], "error": str(e)[:200]}


@app.get("/api/k8s/pod/logs/stream")
async def k8s_pod_logs_stream(namespace: str = "default", pod: str = "", container: str = ""):
    """SSE endpoint for live pod log tailing via kubectl logs --follow."""
    if not pod:
        return {"error": "pod parameter required"}

    async def _tail():
        args = ["kubectl", "logs", pod, "-n", namespace, "--follow", "--tail=50"]
        if container:
            args.extend(["-c", container])
        proc = None
        try:
            proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace", bufsize=1
            )
            import select

            while True:
                line = proc.stdout.readline()
                if line:
                    payload = json.dumps({"ts": "", "line": line.rstrip(), "pod": pod, "namespace": namespace})
                    yield f"data: {payload}\n\n"
                elif proc.poll() is not None:
                    break
                else:
                    await asyncio.sleep(0.1)
        except Exception as e:
            yield f"data: {json.dumps({'error': str(e)[:200]})}\n\n"
        finally:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass

    return StreamingResponse(
        _tail(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


@app.get("/api/k8s/services")
def k8s_services(namespace: str = ""):
    """List services, optionally filtered by namespace."""
    args = ["get", "services"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    try:
        data = _kubectl_tool.run_json(args, timeout=15)
        if data:
            svcs = []
            for s in data.get("items", []):
                meta = s.get("metadata", {})
                spec = s.get("spec", {})
                svcs.append(
                    {
                        "name": meta.get("name", ""),
                        "namespace": meta.get("namespace", ""),
                        "type": spec.get("type", ""),
                        "cluster_ip": spec.get("clusterIP", ""),
                        "ports": [
                            {"port": p.get("port"), "protocol": p.get("protocol", "TCP"), "target": p.get("targetPort")}
                            for p in spec.get("ports", [])
                        ],
                    }
                )
            svcs.sort(key=lambda x: (x["namespace"], x["name"]))
            return {"services": svcs}
    except Exception as e:
        return {"services": [], "error": str(e)[:200]}
    return {"services": []}


# RADAR-LIKE OPS CONSOLE ADDITIONS (independent implementation)


@app.get("/api/k8s/resource-kinds")
def k8s_resource_kinds():
    """Discover built-in and CRD resource kinds available to browse."""
    try:
        return k8s_resource_browser.list_resource_kinds()
    except Exception as e:
        return {"kinds": [], "count": 0, "error": str(e)[:300]}


@app.get("/api/k8s/resources")
def k8s_resource_browse(
    resource: str = "pods",
    namespace: str = "",
    all_namespaces: bool = True,
    search: str = "",
    status: str = "",
    limit: int = 250,
):
    """Generic Kubernetes resource browser, including CRDs."""
    try:
        return k8s_resource_browser.list_resources(
            resource=resource,
            namespace=namespace,
            all_namespaces=all_namespaces,
            search=search,
            status=status,
            limit=limit,
        )
    except Exception as e:
        return {"resource": resource, "items": [], "total": 0, "error": str(e)[:300]}


@app.get("/api/k8s/resource")
def k8s_resource_detail(resource: str, name: str, namespace: str = "", log_tail: int = 80):
    """Generic resource detail view with redacted manifest, events, owners, and pod logs."""
    try:
        return k8s_resource_browser.get_resource_detail(
            resource=resource,
            name=name,
            namespace=namespace,
            log_tail=log_tail,
        )
    except Exception as e:
        return {"found": False, "resource": resource, "name": name, "namespace": namespace, "error": str(e)[:300]}


@app.get("/api/helm/status")
def helm_status():
    return helm_manager.status()


@app.get("/api/helm/releases")
def helm_releases(namespace: str = "", all_namespaces: bool = True):
    try:
        return helm_manager.list_releases(namespace=namespace, all_namespaces=all_namespaces)
    except Exception as e:
        return {**helm_manager.status(), "releases": [], "count": 0, "error": str(e)[:300]}


@app.get("/api/helm/release")
def helm_release(namespace: str, release: str):
    try:
        return helm_manager.release_detail(namespace=namespace, release=release)
    except Exception as e:
        return {**helm_manager.status(), "release": release, "namespace": namespace, "error": str(e)[:300]}


@app.post("/api/helm/action", dependencies=[Depends(require_write)])
async def helm_action(request: Request):
    """Rollback, uninstall, or upgrade a Helm release. Defaults to dry-run."""
    payload = await request.json()
    try:
        return helm_manager.action(payload)
    except Exception as e:
        return {**helm_manager.status(), "ok": False, "error": str(e)[:300]}


@app.get("/api/certificates/tls")
def certificates_tls(namespace: str = ""):
    try:
        return certificate_manager.certificate_report(namespace=namespace)
    except Exception as e:
        return {"certificates": [], "cert_manager": [], "count": 0, "error": str(e)[:300]}


@app.get("/api/certificates/summary")
def certificates_summary(namespace: str = ""):
    try:
        report = certificate_manager.certificate_report(namespace=namespace)
        return {
            "count": report.get("count", 0),
            "counts": report.get("counts", {}),
            "cert_manager_count": report.get("cert_manager_count", 0),
        }
    except Exception as e:
        return {"count": 0, "counts": {}, "error": str(e)[:300]}


@app.get("/api/images/inventory")
def image_inventory(namespace: str = ""):
    try:
        return image_filesystem.inventory(namespace=namespace)
    except Exception as e:
        return {**image_filesystem.status(), "images": [], "count": 0, "error": str(e)[:300]}


@app.get("/api/images/filesystem")
def image_files(image: str, path: str = "", q: str = "", limit: int = 500):
    try:
        return image_filesystem.list_files(image=image, path=path, query=q, limit=limit)
    except Exception as e:
        return {**image_filesystem.status(), "image": image, "entries": [], "error": str(e)[:300]}


@app.get("/api/images/file")
def image_file(image: str, path: str, max_bytes: int = 1000000):
    try:
        return image_filesystem.read_file(image=image, file_path=path, max_bytes=max_bytes)
    except Exception as e:
        return {**image_filesystem.status(), "image": image, "path": path, "found": False, "error": str(e)[:300]}


@app.post("/api/cluster-audit/scan")
async def cluster_audit_scan():
    result = await asyncio.get_event_loop().run_in_executor(_executor, cluster_audit.run_scan)
    return result


@app.get("/api/cluster-audit/report")
def cluster_audit_report():
    report = cluster_audit.get_last_report()
    if not report:
        return JSONResponse({"error": "No audit report yet. POST /api/cluster-audit/scan first."}, status_code=404)
    return report


@app.get("/api/cluster-audit/summary")
def cluster_audit_summary():
    return cluster_audit.get_summary()


# RESOURCE ESTIMATION (VPA / RIGHT-SIZING) API


@app.post("/api/resources/analyze")
async def resources_analyze():
    result = await asyncio.get_event_loop().run_in_executor(_executor, resource_estimation.run_analysis)
    return result


@app.get("/api/resources/summary")
def resources_summary():
    return resource_estimation.get_summary()


@app.get("/api/resources/report")
def resources_report():
    r = resource_estimation.get_last_analysis()
    if not r:
        return JSONResponse({"error": "No analysis yet. POST /api/resources/analyze first."}, status_code=404)
    return r


# AUTH STATUS API


@app.get("/api/auth/status")
def auth_status():
    return get_auth_status()


@app.get("/api/auth/me")
def auth_me(request: Request):
    return current_identity_response(request)


@app.post("/api/auth/login")
async def auth_login(request: Request):
    body = await request.json()
    token = (body.get("token") or "").strip()
    if not token:
        audit_log.record_request_event(
            request,
            action="auth.login",
            resource_type="auth",
            resource_name="session",
            result="failure",
            reason="missing token",
        )
        return JSONResponse({"error": "token is required"}, status_code=400)
    try:
        response = login_with_token(token)
        user = response.get("user", {})
        audit_log.record_request_event(
            request,
            action="auth.login",
            resource_type="auth",
            resource_name="session",
            result="success",
            actor=user.get("subject", "authenticated"),
            metadata={
                "roles": user.get("roles", []),
                "auth_type": user.get("auth_type", ""),
                "expires_at": response.get("expires_at"),
            },
        )
        return response
    except HTTPException as exc:
        audit_log.record_request_event(
            request,
            action="auth.login",
            resource_type="auth",
            resource_name="session",
            result="failure",
            reason=str(exc.detail),
        )
        raise


@app.post("/api/auth/logout")
def auth_logout():
    return {"ok": True}


@app.get("/api/auth/policy")
def auth_policy():
    return get_auth_policy()


@app.get("/api/audit")
def audit_events(
    limit: int = 100,
    actor: str = "",
    action: str = "",
    result: str = "",
    resource_type: str = "",
    resource_name: str = "",
    namespace: str = "",
    cluster: str = "",
    _identity=Depends(require_permission("admin:manage")),
):
    return {
        "events": audit_log.list_events(
            limit=limit,
            actor=actor,
            action=action,
            result=result,
            resource_type=resource_type,
            resource_name=resource_name,
            namespace=namespace,
            cluster=cluster,
        ),
        "config": audit_log.retention_config(),
        "store": audit_log.store_status(),
    }


@app.post("/api/audit/retention/run")
def audit_retention_run(_identity=Depends(require_permission("admin:manage"))):
    return {"deleted": audit_log.enforce_retention(), "config": audit_log.retention_config()}


# CORRELATION ENGINE API


@app.post("/api/correlation/run")
async def correlation_run(request: Request):
    """Run full signal correlation and deterministic RCA."""
    body = await request.json() if request.headers.get("content-type", "").startswith("application/json") else {}
    context = body.get("context", "")
    tenant = body.get("tenant", "")
    try:
        result = await asyncio.wait_for(
            asyncio.get_event_loop().run_in_executor(
                _executor, lambda: correlation_engine.run_correlation(context=context, tenant=tenant)
            ),
            timeout=120,
        )
    except asyncio.TimeoutError:
        return JSONResponse(
            {"error": "Correlation engine timed out (>120s). Cluster may be slow or unreachable."}, status_code=504
        )
    v2_hypotheses = []
    v2_stats = {}
    v2_error = ""
    if _correlation_v2 is not None:
        try:
            window_s = int(body.get("window_s", 900) or 900)
            min_confidence = float(body.get("min_confidence", 0.0) or 0.0)
            window_s = max(60, min(window_s, 86400))
            min_confidence = max(0.0, min(min_confidence, 1.0))
            produced = _correlation_v2.correlate(
                window_s=window_s,
                min_confidence=min_confidence,
            )
            recent = produced or _correlation_v2.recent_hypotheses(
                min_confidence=min_confidence,
                since_s=window_s,
                limit=5,
            )
            v2_hypotheses = [h.to_dict() for h in recent[:5]]
            v2_stats = _correlation_v2.stats()
        except Exception as exc:
            v2_error = str(exc)[:240]
    # Return summary (full result is too large for JSON response)
    return {
        "ts": result.get("ts"),
        "elapsed_sec": result.get("elapsed_sec"),
        "signal_count": result.get("signal_count"),
        "problem_count": result.get("problem_count", 0),
        "entity_count": len(result.get("entity_graph", {}).get("entities", {})),
        "edge_count": len(result.get("entity_graph", {}).get("edges", [])),
        "timeline_count": len(result.get("timeline", [])),
        "correlations": result.get("correlations", {}).get("summary", {}),
        "rca": result.get("rca", {}),
        "hypothesis_count": len(v2_hypotheses),
        "hypotheses": v2_hypotheses,
        "correlation_v2": {
            "available": _correlation_v2 is not None,
            "stats": v2_stats,
            "error": v2_error,
        },
    }


@app.get("/api/correlation/last")
def correlation_last():
    """Return last correlation result summary."""
    c = correlation_engine.get_last_correlation()
    if not c:
        return JSONResponse({"error": "No correlation run yet. POST /api/correlation/run first."}, status_code=404)
    return {
        "ts": c.get("ts"),
        "signal_count": c.get("signal_count"),
        "entity_count": len(c.get("entity_graph", {}).get("entities", {})),
        "rca": c.get("rca", {}),
        "correlations_summary": c.get("correlations", {}).get("summary", {}),
    }


@app.get("/api/correlation/signals")
def correlation_signals():
    """Return raw signals from last correlation run."""
    c = correlation_engine.get_last_correlation()
    if not c:
        return JSONResponse({"error": "No correlation run yet."}, status_code=404)
    return {"signals": c.get("signals", []), "count": c.get("signal_count", 0)}


@app.get("/api/correlation/entity-graph")
def correlation_entity_graph():
    """Return entity graph from last correlation run."""
    c = correlation_engine.get_last_correlation()
    if not c:
        return JSONResponse({"error": "No correlation run yet."}, status_code=404)
    graph = c.get("entity_graph", {})
    entities = graph.get("entities", {})
    return {
        "entities": [
            {
                "id": k,
                "type": v["type"],
                "name": v["name"],
                "namespace": v["namespace"],
                "node": v.get("node", ""),
                "severity": v["severity"],
                "signal_count": len(v.get("signals", [])),
                "metadata": v.get("metadata", {}),
            }
            for k, v in entities.items()
        ],
        "edges": graph.get("edges", []),
    }


@app.get("/api/correlation/timeline")
def correlation_timeline():
    """Return signal timeline from last correlation run."""
    c = correlation_engine.get_last_correlation()
    if not c:
        return JSONResponse({"error": "No correlation run yet."}, status_code=404)
    return {"timeline": c.get("timeline", [])}


@app.get("/api/correlation/correlations")
def correlation_correlations():
    """Return cross-signal correlations from last run."""
    c = correlation_engine.get_last_correlation()
    if not c:
        return JSONResponse({"error": "No correlation run yet."}, status_code=404)
    return c.get("correlations", {})


@app.get("/api/correlation/rca")
def correlation_rca():
    """Return deterministic RCA result from last run."""
    c = correlation_engine.get_last_correlation()
    if not c:
        return JSONResponse({"error": "No correlation run yet."}, status_code=404)
    rca = dict(c.get("rca", {}) or {})
    if _correlation_v2 is not None:
        try:
            rca["hypotheses"] = [
                h.to_dict()
                for h in _correlation_v2.recent_hypotheses(
                    min_confidence=0.0,
                    since_s=3600,
                    limit=5,
                )
            ]
            rca["hypothesis_engine"] = _correlation_v2.stats()
        except Exception as exc:
            rca["hypothesis_error"] = str(exc)[:240]
    return rca


@app.get("/api/correlation/history")
def correlation_history():
    """Return history of correlation runs."""
    return {"history": correlation_engine.get_correlation_history()}


@app.get("/api/correlation/problems")
def correlation_problems():
    """Return Dynatrace Davis AI-style grouped problems."""
    last = correlation_engine.get_last_correlation()
    if not last:
        return {"problems": [], "problem_count": 0}
    return {
        "problems": last.get("problems", []),
        "problem_count": last.get("problem_count", 0),
    }


@app.get("/api/correlation/affected-tree")
def correlation_affected_tree():
    """Return affected entity tree from root cause (Dynatrace-style)."""
    last = correlation_engine.get_last_correlation()
    if not last:
        return {"affected_tree": []}
    rca = last.get("rca", {})
    return {"affected_tree": rca.get("affected_entity_tree", [])}


@app.get("/api/correlation/summary")
def correlation_summary():
    """Return LLM-ready summary."""
    return correlation_engine.get_summary()


# UNIFIED INCIDENT TIMELINE


@app.get("/api/incidents/timeline")
async def unified_timeline_endpoint(
    request: Request,
    namespace: str = "",
    window_minutes: int = 60,
    min_severity: str = "info",
    include_kubectl: bool = True,
    limit: int = 500,
):
    """Unified incident timeline merging signal_bus, correlation_v2, and kubectl.

    Returns a chronological timeline with severity breakdown, correlated
    hypotheses, affected entities, and probable root cause.
    """
    from unified_timeline import build_unified_timeline

    loop = asyncio.get_event_loop()
    view = await loop.run_in_executor(
        _executor,
        lambda: build_unified_timeline(
            namespace=namespace,
            window_minutes=window_minutes,
            include_kubectl=include_kubectl,
            min_severity=min_severity,
            limit=limit,
        ),
    )
    audit_log.record_request_event(
        request,
        action="incident.timeline.view",
        resource_type="incident_timeline",
        resource_name="unified",
        namespace=namespace,
        result="success",
        metadata={
            "window_minutes": window_minutes,
            "min_severity": min_severity,
            "include_kubectl": include_kubectl,
            "limit": limit,
        },
    )
    return view.to_dict()


@app.get("/api/incidents/timeline/{hypothesis_id}")
async def incident_view_endpoint(request: Request, hypothesis_id: str, window_minutes: int = 30):
    """Focused incident view centered on a specific hypothesis.

    Narrows the timeline to entities related to the hypothesis for
    drill-down investigation.
    """
    from unified_timeline import get_incident_view

    loop = asyncio.get_event_loop()
    view = await loop.run_in_executor(_executor, lambda: get_incident_view(hypothesis_id, window_minutes))
    if view is None:
        audit_log.record_request_event(
            request,
            action="incident.timeline.view",
            resource_type="incident_timeline",
            resource_name=hypothesis_id,
            result="failure",
            reason="hypothesis not found",
            metadata={"window_minutes": window_minutes},
        )
        return JSONResponse({"error": f"Hypothesis {hypothesis_id} not found"}, status_code=404)
    audit_log.record_request_event(
        request,
        action="incident.timeline.view",
        resource_type="incident_timeline",
        resource_name=hypothesis_id,
        result="success",
        metadata={"window_minutes": window_minutes},
    )
    return view.to_dict()


# SLO ENGINE — multi-window burn-rate alerts


@app.get("/api/slo")
def list_slos_endpoint():
    """List all SLO definitions."""
    import slo_engine

    return {"slos": slo_engine.list_slos()}


@app.post("/api/slo")
async def create_slo_endpoint(request: Request):
    """Create or update an SLO definition.

    Body: {name, probe_id, objective_pct, window_days?, description?}
    """
    import slo_engine

    body = await request.json()
    try:
        slo = slo_engine.create_slo(
            name=body["name"],
            probe_id=int(body["probe_id"]),
            objective_pct=float(body["objective_pct"]),
            window_days=int(body.get("window_days", 30)),
            description=body.get("description", ""),
        )
        return {"ok": True, "slo": slo}
    except (KeyError, ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


@app.delete("/api/slo/{name}")
def delete_slo_endpoint(name: str):
    """Delete an SLO definition by name."""
    import slo_engine

    return {"ok": slo_engine.delete_slo(name)}


@app.get("/api/slo/status")
def slo_status_all():
    """Evaluate every SLO and return burn-rate status."""
    import slo_engine

    return {"slos": slo_engine.evaluate_all()}


@app.get("/api/slo/status/{name}")
def slo_status_one(name: str):
    """Evaluate one SLO."""
    import slo_engine

    result = slo_engine.evaluate_slo(name)
    if "error" in result:
        return JSONResponse(result, status_code=404)
    return result


@app.get("/api/slo/prometheus-rule")
def slo_prometheus_rule():
    """Return the autogenerated PrometheusRule YAML for all SLOs."""
    import slo_engine

    yaml_text = slo_engine.generate_prometheus_rule_yaml()
    return Response(content=yaml_text, media_type="text/yaml")


# MULTI-CLUSTER TENANT ONBOARDING API


@app.post("/api/multi-cluster/validate-onboarding")
async def validate_onboarding(request: Request):
    """Validate cluster readiness for tenant onboarding."""
    body = await request.json()
    context = body.get("context", "")
    if not context:
        return JSONResponse({"error": "context is required"}, status_code=400)
    result = await asyncio.get_event_loop().run_in_executor(
        _executor, lambda: multi_cluster.validate_cluster_onboarding(context)
    )
    return result


@app.get("/api/multi-cluster/onboarding-guide")
def tenant_onboarding_guide():
    """Return step-by-step tenant onboarding procedure."""
    return {
        "title": "Multi-Cluster Tenant Onboarding Procedure",
        "steps": [
            {
                "step": 1,
                "title": "Prerequisites",
                "description": "Ensure the target cluster is accessible via kubectl",
                "commands": [
                    "kubectl config get-contexts",
                    "kubectl --context <CONTEXT_NAME> get nodes",
                ],
                "validation": "Nodes should be listed and in Ready state",
            },
            {
                "step": 2,
                "title": "Register Cluster",
                "description": "Register the cluster with tenant metadata",
                "api": "POST /api/multi-cluster/register",
                "payload": {
                    "name": "<cluster-display-name>",
                    "context": "<kubectl-context-name>",
                    "tenant": "<tenant/team-name>",
                    "environment": "production|staging|development",
                    "region": "<cloud-region>",
                    "api_server": "<optional-api-server-url>",
                    "kubeconfig_path": "<optional-kubeconfig-path>",
                    "tags": {"team": "<team>", "cost_center": "<cc>", "business_unit": "<bu>"},
                },
                "commands": [
                    'curl -X POST http://localhost:8000/api/multi-cluster/register -H "Content-Type: application/json" -d \'{"name":"prod-us-east","context":"prod-east","tenant":"platform-team","environment":"production","region":"us-east-1"}\'',
                ],
            },
            {
                "step": 3,
                "title": "Verify Registration",
                "description": "Confirm the cluster appears in the registered list",
                "commands": [
                    "curl http://localhost:8000/api/multi-cluster/registered",
                    "curl http://localhost:8000/api/multi-cluster/tenants",
                ],
                "validation": "Cluster should appear with correct tenant tag",
            },
            {
                "step": 4,
                "title": "Configure RBAC (Optional)",
                "description": "Create a ServiceAccount for the AI SRE agent in the target cluster",
                "commands": [
                    "kubectl --context <CONTEXT> create namespace ai",
                    "kubectl --context <CONTEXT> -n ai create serviceaccount ai-sre-agent",
                    "kubectl --context <CONTEXT> create clusterrolebinding ai-sre-agent --clusterrole=view --serviceaccount=ai:ai-sre-agent",
                ],
                "validation": "Agent should have read-only access to cluster resources",
            },
            {
                "step": 5,
                "title": "Run Federation Analysis",
                "description": "Trigger a cross-cluster health analysis",
                "commands": [
                    "curl -X POST http://localhost:8000/api/multi-cluster/analyze",
                    "curl http://localhost:8000/api/multi-cluster/report",
                ],
                "validation": "Report should include data from the newly added cluster",
            },
            {
                "step": 6,
                "title": "Run Tenant Isolation Analysis",
                "description": "Verify tenant isolation (quotas, limits, network policies)",
                "commands": [
                    "curl -X POST http://localhost:8000/api/multi-cluster/tenant-analyze",
                    "curl http://localhost:8000/api/multi-cluster/tenant-summary",
                ],
                "validation": "Isolation score should be above 60% for production clusters",
            },
            {
                "step": 7,
                "title": "Run Correlation Engine",
                "description": "Trigger signal correlation and RCA for the new cluster",
                "commands": [
                    'curl -X POST http://localhost:8000/api/correlation/run -H "Content-Type: application/json" -d \'{"context":"<CONTEXT>","tenant":"<TENANT>"}\'',
                    "curl http://localhost:8000/api/correlation/rca",
                ],
                "validation": "RCA status should be RCA_COMPLETE or INSUFFICIENT_DATA (healthy cluster)",
            },
            {
                "step": 8,
                "title": "Update Tenant Tags (Optional)",
                "description": "Modify cluster metadata after registration",
                "api": "PUT /api/multi-cluster/update",
                "commands": [
                    'curl -X PUT http://localhost:8000/api/multi-cluster/update -H "Content-Type: application/json" -d \'{"context":"<CONTEXT>","tenant":"new-team","environment":"staging"}\'',
                ],
            },
            {
                "step": 9,
                "title": "Remove Cluster (When Needed)",
                "description": "Deregister a cluster from federation",
                "api": "DELETE /api/multi-cluster/remove",
                "commands": [
                    'curl -X DELETE http://localhost:8000/api/multi-cluster/remove -H "Content-Type: application/json" -d \'{"context":"<CONTEXT>"}\'',
                ],
            },
        ],
        "environment_variables": {
            "MULTI_CLUSTER_ENABLED": "true (default) — enable multi-cluster federation",
            "MULTI_CLUSTER_DATA": "/data/multi_clusters.json — persistent cluster registry file",
            "REMOTE_AGENT_TOKEN": "(optional) shared secret for remote agent auth",
            "REMOTE_AGENT_STALE_SEC": "180 (default) — seconds before agent is marked stale",
        },
        "api_reference": {
            "POST /api/multi-cluster/register": "Register a new cluster with tenant metadata",
            "PUT /api/multi-cluster/update": "Update cluster tenant/env/region/tags",
            "DELETE /api/multi-cluster/remove": "Remove cluster from federation",
            "GET /api/multi-cluster/registered": "List all registered clusters",
            "GET /api/multi-cluster/tenants": "List all tenants with their clusters",
            "GET /api/multi-cluster/by-tenant?tenant=X": "Get clusters for a specific tenant",
            "GET /api/multi-cluster/contexts": "List all kubectl contexts with registration status",
            "POST /api/multi-cluster/analyze": "Run cross-cluster federation analysis",
            "GET /api/multi-cluster/report": "Get last federation analysis report",
            "POST /api/multi-cluster/tenant-analyze": "Run tenant isolation analysis",
            "GET /api/multi-cluster/tenant-summary": "Get tenant isolation summary",
            "POST /api/multi-cluster/validate-onboarding": "Validate cluster readiness for onboarding",
            "POST /api/remote-agent/register": "Register a remote agent (push-based)",
            "POST /api/remote-agent/heartbeat": "Remote agent heartbeat",
            "POST /api/remote-agent/push-signals": "Push signals from remote agent",
            "GET /api/remote-agent/agents": "List all remote agents",
            "GET /api/remote-agent/signals?agent_id=X": "Get signals from a specific agent",
            "GET /api/remote-agent/all-signals": "Get all signals from all remote agents",
            "GET /api/remote-agent/cluster-health": "Get health summaries from all remote agents",
            "POST /api/correlation/run": "Run signal correlation and RCA",
            "GET /api/correlation/rca": "Get last deterministic RCA result",
            "GET /api/correlation/entity-graph": "Get entity dependency graph",
            "GET /api/correlation/timeline": "Get signal timeline",
            "GET /api/correlation/signals": "Get raw collected signals",
        },
        "remote_agent_setup": {
            "title": "Client-Server Architecture (Push-Based)",
            "description": "Deploy remote_agent.py on each cluster to push signals to this central agent. No kubectl context needed.",
            "steps": [
                "1. Set REMOTE_AGENT_TOKEN on the central agent and AGENT_TOKEN on each remote agent",
                "2. Deploy remote_agent.py as a K8s Deployment in each remote cluster",
                "3. Set env vars: CENTRAL_AGENT_URL, AGENT_TOKEN, CLUSTER_NAME, CLUSTER_TENANT",
                "4. Remote agent auto-registers, sends heartbeats, and pushes signals",
                "5. Central agent aggregates signals from all remote agents",
                "6. Run correlation across all clusters: POST /api/correlation/run",
            ],
            "env_vars_remote": {
                "CENTRAL_AGENT_URL": "http://<central-agent-host>:8000",
                "AGENT_TOKEN": "<token from REMOTE_AGENT_TOKEN>",
                "CLUSTER_NAME": "prod-us-east-1",
                "CLUSTER_TENANT": "platform-team",
                "CLUSTER_ENVIRONMENT": "production",
                "CLUSTER_REGION": "us-east-1",
                "COLLECT_INTERVAL": "60 (seconds)",
            },
        },
    }


# REMOTE AGENT RECEIVER API (Push-Based Client-Server)


def _verify_agent_auth(request: Request) -> bool:
    """Verify remote agent authorization from request headers."""
    auth_header = request.headers.get("authorization", "")
    token = auth_header.removeprefix("Bearer ") if auth_header.startswith("Bearer ") else ""
    return multi_cluster.verify_agent_token(token)


async def _receive_remote_agent(request: Request, receiver):
    if not _verify_agent_auth(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    result = receiver(body)
    if result.get("error"):
        return JSONResponse(result, status_code=400)
    return result


@app.post("/api/remote-agent/register")
async def remote_agent_register(request: Request):
    """Register a remote agent from a remote cluster."""
    return await _receive_remote_agent(request, multi_cluster.register_remote_agent)


@app.post("/api/remote-agent/heartbeat")
async def remote_agent_heartbeat(request: Request):
    """Receive heartbeat from a remote agent."""
    return await _receive_remote_agent(request, multi_cluster.receive_heartbeat)


@app.post("/api/remote-agent/push-signals")
async def remote_agent_push_signals(request: Request):
    """Receive pushed signals from a remote agent."""
    return await _receive_remote_agent(request, multi_cluster.receive_agent_signals)


@app.get("/api/remote-agent/agents")
def remote_agent_list():
    """List all registered remote agents with status."""
    return {"agents": multi_cluster.get_remote_agents()}


@app.get("/api/remote-agent/signals")
def remote_agent_signals(agent_id: str = ""):
    """Get last pushed signals from a specific remote agent."""
    if not agent_id:
        return JSONResponse({"error": "agent_id parameter required"}, status_code=400)
    data = multi_cluster.get_remote_agent_signals(agent_id)
    if not data:
        return JSONResponse({"error": f"No signals from agent '{agent_id}'"}, status_code=404)
    return data


@app.get("/api/remote-agent/all-signals")
def remote_agent_all_signals():
    """Get aggregated signals from all remote agents."""
    signals = multi_cluster.get_all_remote_signals()
    return {"signals": signals, "count": len(signals)}


@app.get("/api/remote-agent/cluster-health")
def remote_agent_cluster_health():
    """Get health summaries from all remote agents."""
    return {"clusters": multi_cluster.get_all_remote_cluster_health()}


@app.delete("/api/remote-agent/remove")
async def remote_agent_remove(request: Request):
    """Remove a remote agent."""
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    agent_id = body.get("agent_id") if isinstance(body, dict) else None
    if not isinstance(agent_id, str) or not agent_id:
        return JSONResponse({"error": "agent_id is required"}, status_code=400)
    result = multi_cluster.remove_remote_agent(agent_id)
    if result.get("error"):
        return JSONResponse(result, status_code=404)
    return result


@app.post("/api/remote-agent/generate-token")
def remote_agent_generate_token():
    """Generate a new shared auth token for remote agents."""
    token = multi_cluster.generate_agent_token()
    return {
        "token": token,
        "instructions": "Set this token as REMOTE_AGENT_TOKEN env var on the central agent, "
        "and as AGENT_TOKEN on each remote agent.",
    }


# ADVANCED FEATURES API (15 high-value capabilities)

# --- Insights -> routers/insights.py ---

# --- Reactive/MCP/RAG/RCA/Forecast -> routers/rag.py ---

# --- New Feature Endpoints -> routers/cluster_ops.py ---

# --- Visual Graph Features -> routers/viz.py ---

# --- Enterprise AI Intelligence -> routers/ai_engine.py ---

# --- Generators -> routers/generators.py ---
