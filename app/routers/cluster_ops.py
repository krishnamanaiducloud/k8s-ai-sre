"""Cluster operations endpoints — diagnostic and analysis modules.

Covers: secret scan, pod lifecycle, namespace quotas, cronjob health,
ingress analysis, storage health, DNS diagnostics, container profiling,
deployment history, PDB analysis, upgrade plan, webhook analysis,
config validation, resource leaks, scheduling, API deprecations,
backup status, cost attribution, workload health scores, incident timeline,
change risk, traffic analysis, sidecar overhead, job queue, governance,
image tags, endpoint health, priority classes, tenant isolation, on-call,
VirtualService viz, gateway analyzer, pod disruption sim, quota forecast,
etcd health, image pull, node kernel, event anomaly, rollback advisor,
multi-container debugger, cluster cost trend, admission webhook latency,
pod security admission, service dependency mapper, ephemeral storage,
custom metrics, blue-green tracker, lease monitor, container restart,
kube API audit, node drain planner, finalizer analyzer, HPA simulator,
resource version tracker, init container profiler, CRD health checker,
cluster networking diagnostics, runtime class analyzer, probes analyzer,
cluster events timeline, namespace lifecycle, secret rotation,
pod topology spread, storage class analyzer, service account auditor.
"""

import asyncio
from fastapi import APIRouter, Request, Depends
from fastapi.responses import JSONResponse

from executor import executor as _executor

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

router = APIRouter(tags=["cluster-ops"])


# --- NEW FEATURE ENDPOINTS (30 modules) ---


@router.get("/api/security/secrets")
async def api_secret_scan(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, secret_scanner.full_scan, namespace)
    return {"summary": secret_scanner.build_summary(result), "data": result}


@router.get("/api/pods/lifecycle")
async def api_pod_lifecycle(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, pod_lifecycle_tracker.full_lifecycle_report, namespace)
    return {"summary": pod_lifecycle_tracker.build_summary(result), "data": result}


@router.get("/api/namespaces/quotas")
async def api_namespace_quotas():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, namespace_quota_analyzer.full_analysis)
    return {"summary": namespace_quota_analyzer.build_summary(result), "data": result}


@router.get("/api/cronjobs/health")
async def api_cronjob_health(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, cronjob_monitor.full_report, namespace)
    return {"summary": cronjob_monitor.build_summary(result), "data": result}


@router.get("/api/ingress/analysis")
async def api_ingress_analysis(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, ingress_analyzer.full_analysis, namespace)
    return {"summary": ingress_analyzer.build_summary(result), "data": result}


@router.get("/api/storage/health")
async def api_storage_health(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, pv_monitor.full_report, namespace)
    return {"summary": pv_monitor.build_summary(result), "data": result}


@router.get("/api/dns/diagnostics")
async def api_dns_diagnostics():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, dns_diagnostics.full_diagnostics)
    return {"summary": dns_diagnostics.build_summary(result), "data": result}


@router.get("/api/containers/profiling")
async def api_container_profiling(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, container_profiler.full_report, namespace)
    return {"summary": container_profiler.build_summary(result), "data": result}


@router.get("/api/deployments/history")
async def api_deployment_history(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, deployment_history.full_report, namespace)
    return {"summary": deployment_history.build_summary(result), "data": result}


@router.get("/api/pdb/analysis")
async def api_pdb_analysis(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, pdb_analyzer.full_analysis, namespace)
    return {"summary": pdb_analyzer.build_summary(result), "data": result}


@router.get("/api/cluster/upgrade-plan")
async def api_upgrade_plan(target_version: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, cluster_upgrade_planner.full_report, target_version)
    return {"summary": cluster_upgrade_planner.build_summary(result), "data": result}


@router.get("/api/webhooks/analysis")
async def api_webhook_analysis():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, webhook_analyzer.full_analysis)
    return {"summary": webhook_analyzer.build_summary(result), "data": result}


@router.get("/api/config/validation")
async def api_config_validation(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, config_validator.full_analysis, namespace)
    return {"summary": config_validator.build_summary(result), "data": result}


@router.get("/api/resources/leaks")
async def api_resource_leaks(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, resource_leak_detector.full_scan, namespace)
    return {"summary": resource_leak_detector.build_summary(result), "data": result}


@router.get("/api/scheduling/analysis")
async def api_scheduling_analysis(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, node_affinity_analyzer.full_analysis, namespace)
    return {"summary": node_affinity_analyzer.build_summary(result), "data": result}


@router.get("/api/api-deprecations")
async def api_deprecation_scan():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, api_deprecation_scanner.full_scan)
    return {"summary": api_deprecation_scanner.build_summary(result), "data": result}


@router.get("/api/backup/status")
async def api_backup_status():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, backup_verifier.full_report)
    return {"summary": backup_verifier.build_summary(result), "data": result}


@router.get("/api/costs/attribution")
async def api_cost_attribution():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, cost_attribution.full_report)
    return {"summary": cost_attribution.build_summary(result), "data": result}


@router.get("/api/workloads/health-scores")
async def api_workload_health_scores(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, workload_health_score.full_report, namespace)
    return {"summary": workload_health_score.build_summary(result), "data": result}


@router.get("/api/incidents/timeline")
async def api_incident_timeline(namespace: str = "", lookback_minutes: int = 60):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, incident_timeline.build_timeline, namespace, lookback_minutes)
    return {"summary": incident_timeline.build_summary(result), "data": result}


@router.get("/api/deployments/risk-score")
async def api_change_risk(name: str = "", namespace: str = "default"):
    if not name:
        return JSONResponse(status_code=400, content={"error": "name parameter is required"})
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, change_risk_scorer.score_change_risk, name, namespace)
    return {"summary": change_risk_scorer.build_summary(result), "data": result}


@router.get("/api/traffic/analysis")
async def api_traffic_analysis(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, traffic_analyzer.full_analysis, namespace)
    return {"summary": traffic_analyzer.build_summary(result), "data": result}


@router.get("/api/sidecars/overhead")
async def api_sidecar_overhead(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, sidecar_analyzer.full_report, namespace)
    return {"summary": sidecar_analyzer.build_summary(result), "data": result}


@router.get("/api/jobs/queue")
async def api_job_queue(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, job_queue_monitor.full_report, namespace)
    return {"summary": job_queue_monitor.build_summary(result), "data": result}


@router.get("/api/governance/labels")
async def api_label_governance(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, label_governance.full_audit, namespace)
    return {"summary": label_governance.build_summary(result), "data": result}


@router.get("/api/governance/image-tags")
async def api_image_tag_policy(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, image_tag_policy.full_audit, namespace)
    return {"summary": image_tag_policy.build_summary(result), "data": result}


@router.get("/api/endpoints/health")
async def api_endpoint_health(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, endpoint_health.full_analysis, namespace)
    return {"summary": endpoint_health.build_summary(result), "data": result}


@router.get("/api/priority-classes/analysis")
async def api_priority_class_analysis(namespace: str = ""):
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, priority_class_analyzer.full_analysis, namespace)
    return {"summary": priority_class_analyzer.build_summary(result), "data": result}


@router.get("/api/tenant/isolation")
async def api_tenant_isolation():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, tenant_isolation.full_audit)
    return {"summary": tenant_isolation.build_summary(result), "data": result}


@router.get("/api/oncall/status")
async def api_oncall_status():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, on_call_router.full_report)
    return {"summary": on_call_router.build_summary(result), "data": result}


@router.post("/api/oncall/route")
async def api_oncall_route(request: Request):
    body = await request.json()
    namespace = body.get("namespace", "default")
    severity = body.get("severity", "MEDIUM")
    service = body.get("service", "")
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, on_call_router.route_alert, namespace, severity, service)
    return result


# --- VirtualService visualization ---


@router.post("/api/vs/analyze")
async def api_vs_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, virtual_service_viz.analyze)


@router.get("/api/vs/summary")
async def api_vs_summary():
    return virtual_service_viz.get_summary()


@router.get("/api/vs/traffic-graph")
async def api_vs_traffic_graph():
    return virtual_service_viz.get_traffic_graph()


@router.get("/api/vs/orphans")
async def api_vs_orphans():
    return {"orphans": virtual_service_viz.get_orphans()}


@router.get("/api/vs/canary")
async def api_vs_canary():
    return {"canary_deployments": virtual_service_viz.get_canary_status()}


@router.get("/api/vs/report")
async def api_vs_report():
    return virtual_service_viz.get_report()


# --- Gateway analyzer ---


@router.post("/api/gateway/analyze")
async def api_gateway_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, gateway_analyzer.analyze)


@router.get("/api/gateway/summary")
async def api_gateway_summary():
    return gateway_analyzer.get_summary()


@router.get("/api/gateway/report")
async def api_gateway_report():
    return gateway_analyzer.get_report()


# --- Pod disruption simulator ---


@router.post("/api/disruption/simulate")
async def api_disruption_simulate(request: Request):
    body = await request.json()
    node = body.get("node", "")
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_disruption_sim.simulate_node_failure, node)


@router.post("/api/disruption/zone")
async def api_disruption_zone(request: Request):
    body = await request.json()
    zone = body.get("zone", "")
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_disruption_sim.simulate_zone_failure, zone)


@router.get("/api/disruption/report")
async def api_disruption_report():
    return pod_disruption_sim.get_report()


# --- Resource quota forecast ---


@router.get("/api/quota-forecast/analyze")
async def api_quota_forecast():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, resource_quota_forecast.analyze)


@router.get("/api/quota-forecast/warnings")
async def api_quota_warnings():
    return {"warnings": resource_quota_forecast.get_warnings()}


@router.get("/api/quota-forecast/summary")
async def api_quota_summary():
    return resource_quota_forecast.get_summary()


# --- etcd health ---


@router.get("/api/etcd/health")
async def api_etcd_health():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, etcd_health.analyze)


@router.get("/api/etcd/summary")
async def api_etcd_summary():
    return etcd_health.get_summary()


# --- Image pull analyzer ---


@router.post("/api/image-pull/analyze")
async def api_image_pull_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, image_pull_analyzer.analyze)


@router.get("/api/image-pull/summary")
async def api_image_pull_summary():
    return image_pull_analyzer.get_summary()


@router.get("/api/image-pull/failures")
async def api_image_pull_failures():
    return {"failures": image_pull_analyzer.get_failures()}


# --- Node kernel params ---


@router.get("/api/node-kernel/analyze")
async def api_node_kernel():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, node_kernel_params.analyze)


@router.get("/api/node-kernel/report")
async def api_node_kernel_report():
    return node_kernel_params.get_report()


# --- Event anomaly detector ---


@router.post("/api/event-anomaly/analyze")
async def api_event_anomaly_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, event_anomaly_detector.analyze)


@router.get("/api/event-anomaly/summary")
async def api_event_anomaly_summary():
    return event_anomaly_detector.get_summary()


@router.get("/api/event-anomaly/anomalies")
async def api_event_anomaly_list():
    return {"anomalies": event_anomaly_detector.get_anomalies()}


# --- Rollback advisor ---


@router.post("/api/rollback/analyze")
async def api_rollback_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, rollback_advisor.analyze)


@router.get("/api/rollback/recommendations")
async def api_rollback_recommendations():
    return {"recommendations": rollback_advisor.get_recommendations()}


@router.get("/api/rollback/summary")
async def api_rollback_summary():
    return rollback_advisor.get_summary()


# --- Multi-container debugger ---


@router.post("/api/multi-container/analyze")
async def api_multi_container_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, multi_container_debugger.analyze)


@router.get("/api/multi-container/summary")
async def api_multi_container_summary():
    return multi_container_debugger.get_summary()


@router.get("/api/multi-container/init-stuck")
async def api_multi_container_init_stuck():
    return {"init_stuck": multi_container_debugger.get_init_stuck()}


# --- Cluster cost trend ---


@router.post("/api/cost-trend/snapshot")
async def api_cost_snapshot():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, cluster_cost_trend.snapshot)


@router.get("/api/cost-trend/trend")
async def api_cost_trend(days: int = 30):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, cluster_cost_trend.get_trend, days)


@router.get("/api/cost-trend/summary")
async def api_cost_trend_summary():
    return cluster_cost_trend.get_summary()


# --- Admission webhook latency ---


@router.post("/api/admission-webhooks/analyze")
async def api_admission_webhooks():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, admission_webhook_latency.analyze)


@router.get("/api/admission-webhooks/summary")
async def api_admission_webhooks_summary():
    return admission_webhook_latency.get_summary()


@router.get("/api/admission-webhooks/report")
async def api_admission_webhooks_report():
    return admission_webhook_latency.get_report()


# --- Pod security admission ---


@router.post("/api/psa/analyze")
async def api_psa_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_security_admission.analyze)


@router.get("/api/psa/summary")
async def api_psa_summary():
    return pod_security_admission.get_summary()


# --- Service dependency mapper ---


@router.post("/api/service-deps/analyze")
async def api_service_deps_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, service_dependency_mapper.analyze)


@router.get("/api/service-deps/graph")
async def api_service_deps_graph():
    return service_dependency_mapper.get_graph()


@router.get("/api/service-deps/summary")
async def api_service_deps_summary():
    return service_dependency_mapper.get_summary()


# --- Ephemeral storage monitor ---


@router.get("/api/ephemeral-storage/analyze")
async def api_ephemeral_storage():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, ephemeral_storage_monitor.analyze)


@router.get("/api/ephemeral-storage/summary")
async def api_ephemeral_storage_summary():
    return ephemeral_storage_monitor.get_summary()


# --- Custom metrics collector ---


@router.post("/api/custom-metrics/analyze")
async def api_custom_metrics():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, custom_metrics_collector.analyze)


@router.get("/api/custom-metrics/summary")
async def api_custom_metrics_summary():
    return custom_metrics_collector.get_summary()


# --- Blue/green tracker ---


@router.post("/api/blue-green/analyze")
async def api_blue_green_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, blue_green_tracker.analyze)


@router.get("/api/blue-green/summary")
async def api_blue_green_summary():
    return blue_green_tracker.get_summary()


# --- Lease monitor ---


@router.post("/api/leases/analyze")
async def api_lease_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lease_monitor.analyze)


@router.get("/api/leases/summary")
async def api_lease_summary():
    return lease_monitor.get_summary()


@router.get("/api/leases/stale")
async def api_lease_stale():
    return {"stale_leases": lease_monitor.get_stale()}


# --- Container restart analyzer ---


@router.post("/api/restarts/analyze")
async def api_restarts_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, container_restart_analyzer.analyze)


@router.get("/api/restarts/summary")
async def api_restarts_summary():
    return container_restart_analyzer.get_summary()


@router.get("/api/restarts/oom")
async def api_restarts_oom():
    return {"oom_pods": container_restart_analyzer.get_oom_pods()}


# --- Kube API audit ---


@router.post("/api/api-audit/analyze")
async def api_kube_audit():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, kube_api_audit.analyze)


@router.get("/api/api-audit/summary")
async def api_kube_audit_summary():
    return kube_api_audit.get_summary()


@router.get("/api/api-audit/findings")
async def api_kube_audit_findings():
    return {"findings": kube_api_audit.get_findings()}


# --- Node drain planner ---


@router.post("/api/drain-plan")
async def api_drain_plan(request: Request):
    body = await request.json()
    node = body.get("node", "")
    if not node:
        return JSONResponse({"error": "node name required"}, status_code=400)
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, node_drain_planner.plan_drain, node)


@router.get("/api/drain-plan/report")
async def api_drain_report():
    return node_drain_planner.get_report()


# --- Finalizer analyzer ---


@router.post("/api/finalizers/analyze")
async def api_finalizers_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, finalizer_analyzer.analyze)


@router.get("/api/finalizers/summary")
async def api_finalizers_summary():
    return finalizer_analyzer.get_summary()


@router.get("/api/finalizers/stuck")
async def api_finalizers_stuck():
    return {"stuck": finalizer_analyzer.get_stuck()}


# --- HPA simulator ---


@router.post("/api/hpa-sim/analyze")
async def api_hpa_sim():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, horizontal_scaling_sim.analyze)


@router.get("/api/hpa-sim/summary")
async def api_hpa_sim_summary():
    return horizontal_scaling_sim.get_summary()


# --- Resource version tracker ---


@router.post("/api/resource-churn/snapshot")
async def api_resource_churn_snapshot():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, resource_version_tracker.snapshot)


@router.get("/api/resource-churn/summary")
async def api_resource_churn_summary():
    return resource_version_tracker.get_summary()


@router.get("/api/resource-churn/churning")
async def api_resource_churn_list():
    return {"churning": resource_version_tracker.get_churning()}


# --- Init container profiler ---


@router.post("/api/init-containers/analyze")
async def api_init_containers():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, init_container_profiler.analyze)


@router.get("/api/init-containers/summary")
async def api_init_containers_summary():
    return init_container_profiler.get_summary()


# --- CRD health checker ---


@router.post("/api/crds/analyze")
async def api_crds_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, crd_health_checker.analyze)


@router.get("/api/crds/summary")
async def api_crds_summary():
    return crd_health_checker.get_summary()


# --- Cluster networking diagnostics ---


@router.post("/api/networking/diagnose")
async def api_networking_diag():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, cluster_networking_diag.analyze)


@router.get("/api/networking/summary")
async def api_networking_summary():
    return cluster_networking_diag.get_summary()


# --- Runtime class analyzer ---


@router.post("/api/runtime-classes/analyze")
async def api_runtime_classes():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, runtime_class_analyzer.analyze)


@router.get("/api/runtime-classes/summary")
async def api_runtime_classes_summary():
    return runtime_class_analyzer.get_summary()


# --- Probes analyzer ---


@router.post("/api/probes/analyze")
async def api_probes_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, probes_analyzer.analyze)


@router.get("/api/probes/summary")
async def api_probes_summary():
    return probes_analyzer.get_summary()


@router.get("/api/probes/missing")
async def api_probes_missing():
    return {"missing": probes_analyzer.get_missing()}


# --- Cluster events timeline ---


@router.get("/api/events-timeline")
async def api_events_timeline(
    namespace: str = "", entity: str = "", severity: str = "", minutes: int = 60, limit: int = 200
):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor, cluster_events_timeline.query, namespace, entity, severity, minutes, limit
    )


@router.get("/api/events-timeline/summary")
async def api_events_timeline_summary():
    return cluster_events_timeline.get_summary()


# --- Namespace lifecycle auditor ---


@router.post("/api/ns-lifecycle/analyze")
async def api_ns_lifecycle_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, namespace_lifecycle_auditor.analyze)


@router.get("/api/ns-lifecycle/summary")
async def api_ns_lifecycle_summary():
    return namespace_lifecycle_auditor.get_summary()


@router.get("/api/ns-lifecycle/stale")
async def api_ns_lifecycle_stale():
    return {"stale": namespace_lifecycle_auditor.get_stale()}


# --- Secret rotation tracker ---


@router.post("/api/secret-rotation/analyze")
async def api_secret_rotation_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, secret_rotation_tracker.analyze)


@router.get("/api/secret-rotation/summary")
async def api_secret_rotation_summary():
    return secret_rotation_tracker.get_summary()


@router.get("/api/secret-rotation/overdue")
async def api_secret_rotation_overdue():
    return {"overdue": secret_rotation_tracker.get_overdue()}


@router.get("/api/secret-rotation/expiring-certs")
async def api_secret_rotation_expiring():
    return {"expiring_certs": secret_rotation_tracker.get_expiring_certs()}


# --- Pod topology spread ---


@router.post("/api/topology-spread/analyze")
async def api_topology_spread_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_topology_spread.analyze)


@router.get("/api/topology-spread/summary")
async def api_topology_spread_summary():
    return pod_topology_spread.get_summary()


@router.get("/api/topology-spread/imbalanced")
async def api_topology_spread_imbalanced():
    return {"imbalanced": pod_topology_spread.get_imbalanced()}


# --- Storage class analyzer ---


@router.post("/api/storage-classes/analyze")
async def api_storage_classes_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, storage_class_analyzer.analyze)


@router.get("/api/storage-classes/summary")
async def api_storage_classes_summary():
    return storage_class_analyzer.get_summary()


@router.get("/api/storage-classes/issues")
async def api_storage_classes_issues():
    return {"issues": storage_class_analyzer.get_issues()}


# --- Service account auditor ---


@router.post("/api/sa-audit/analyze")
async def api_sa_audit_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, service_account_auditor.analyze)


@router.get("/api/sa-audit/summary")
async def api_sa_audit_summary():
    return service_account_auditor.get_summary()


@router.get("/api/sa-audit/unused")
async def api_sa_audit_unused():
    return {"unused": service_account_auditor.get_unused()}


@router.get("/api/sa-audit/high-privilege")
async def api_sa_audit_high_priv():
    return {"high_privilege": service_account_auditor.get_high_privilege()}
