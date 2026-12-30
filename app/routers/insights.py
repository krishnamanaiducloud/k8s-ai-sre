"""Insights and debugging endpoints — /api/insights/* routes.

Covers features 1-31 (insights_features) and 32-46 (insights_debug).
"""

import asyncio
from fastapi import APIRouter, Request

from executor import executor as _executor

import insights_features
import insights_debug

router = APIRouter(tags=["insights"])


# Features 1-16


@router.post("/api/insights/postmortem")
async def insights_postmortem(request: Request):
    """1. AI Postmortem Generator — auto-generate from incident timeline."""
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.generate_postmortem(
            incident_id=body.get("incident_id", ""),
            lookback_minutes=int(body.get("lookback_minutes", 60)),
        ),
    )


@router.post("/api/insights/nl-query")
async def insights_nl_query(request: Request):
    """2. NL → PromQL/LogQL translator."""
    body = await request.json()
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.nl_to_query(
            question=body.get("question", ""),
            target=body.get("target", "promql"),
        ),
    )


@router.get("/api/insights/upgrade-advisor")
async def insights_upgrade_advisor():
    """3. Kubernetes upgrade advisor."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.upgrade_advisor)


@router.get("/api/insights/operator-health")
async def insights_operator_health():
    """4. CRD/Operator health dashboard."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.operator_health)


@router.get("/api/insights/compare-workload")
async def insights_compare_workload(
    ns_a: str,
    deploy_a: str,
    ns_b: str = "",
    deploy_b: str = "",
    context_b: str = "",
):
    """5. Workload comparison across namespaces/clusters."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.compare_workload(ns_a, deploy_a, ns_b, deploy_b, context_b),
    )


@router.get("/api/insights/burn-rate")
async def insights_burn_rate(slo_id: str = "", target_pct: float = 99.9):
    """6. Multi-window multi-burn-rate SLO alerting."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.multi_burn_rate(slo_id=slo_id, target_pct=target_pct),
    )


@router.get("/api/insights/cost-anomalies")
async def insights_cost_anomalies(threshold_sigma: float = 2.0):
    """7. Cost anomaly detection."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.detect_cost_anomalies(threshold_sigma),
    )


@router.get("/api/insights/cve-drift")
async def insights_cve_drift():
    """8. Image vulnerability drift tracker."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.cve_drift)


@router.get("/api/insights/sdhi")
async def insights_sdhi(namespace: str = ""):
    """9. Service Dependency Health Index."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.compute_sdhi(namespace),
    )


@router.get("/api/insights/quota-planner")
async def insights_quota_planner(safety_margin_pct: int = 30):
    """10. ResourceQuota planner."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.quota_planner(safety_margin_pct),
    )


@router.get("/api/insights/image-promotion")
async def insights_image_promotion():
    """11. Image promotion pipeline tracker."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.image_promotion_tracker)


@router.get("/api/insights/network-talkers")
async def insights_network_talkers():
    """12. Network top talkers."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.network_top_talkers)


@router.get("/api/insights/runbooks")
async def insights_runbooks(symptom: str = ""):
    """13. Auto-runbook library."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.runbook_library(symptom),
    )


@router.post("/api/insights/auto-patch")
async def insights_auto_patch(request: Request):
    """14. GitOps auto-patch generator."""
    body = await request.json()
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.gitops_auto_patch(
            namespace=body.get("namespace", ""),
            kind=body.get("kind", "deployment"),
            name=body.get("name", ""),
            desired_yaml=body.get("desired_yaml", ""),
        ),
    )


@router.get("/api/insights/risk-heatmap")
async def insights_risk_heatmap():
    """15. Workload risk heatmap."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.risk_heatmap)


@router.post("/api/insights/ask")
async def insights_ask(request: Request):
    """16. AI Insight Chat — ask questions about cluster state."""
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    question = (body.get("question") or "").strip()
    context = body.get("context") or {}
    if not question:
        return {"error": "question is required"}
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: insights_features.ask_insights(question, context))


# Features 17-31


@router.get("/api/insights/capacity-forecast")
async def insights_capacity_forecast():
    """17. Capacity forecast — days to CPU/mem exhaustion."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.capacity_forecast)


@router.get("/api/insights/log-patterns")
async def insights_log_patterns(min_occurrences: int = 2):
    """18. Log pattern miner — group recurring warnings."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: insights_features.log_pattern_miner(min_occurrences))


@router.get("/api/insights/alert-noise")
async def insights_alert_noise():
    """19. Alert noise analyzer — flappers and correlation."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.alert_noise_analyzer)


@router.get("/api/insights/pdb-audit")
async def insights_pdb_audit():
    """20. PodDisruptionBudget audit."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.pdb_audit)


@router.get("/api/insights/probe-audit")
async def insights_probe_audit():
    """21. Probe configuration audit."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.probe_audit)


@router.get("/api/insights/hpa-effectiveness")
async def insights_hpa_effectiveness():
    """22. HPA effectiveness analysis."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.hpa_effectiveness)


@router.get("/api/insights/rbac-audit")
async def insights_rbac_audit():
    """23. RBAC risk auditor."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.rbac_audit)


@router.get("/api/insights/privileged-scan")
async def insights_privileged_scan():
    """24. Privileged workload scan."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.privileged_scan)


@router.get("/api/insights/image-provenance")
async def insights_image_provenance(allowed_registries: str = ""):
    """25. Image provenance check."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: insights_features.image_provenance(allowed_registries))


@router.get("/api/insights/idle-workloads")
async def insights_idle_workloads(cpu_threshold_pct: int = 5, mem_threshold_pct: int = 10):
    """26. Idle workload detector."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_features.idle_workloads(cpu_threshold_pct, mem_threshold_pct),
    )


@router.get("/api/insights/right-sizing")
async def insights_right_sizing():
    """27. Right-sizing recommender."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.right_sizing)


@router.get("/api/insights/node-scorecard")
async def insights_node_scorecard():
    """28. Node health scorecard."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.node_scorecard)


@router.get("/api/insights/pvc-audit")
async def insights_pvc_audit():
    """29. PVC / storage audit."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.pvc_audit)


@router.get("/api/insights/daemonset-coverage")
async def insights_daemonset_coverage():
    """30. DaemonSet coverage."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.daemonset_coverage)


@router.get("/api/insights/webhook-audit")
async def insights_webhook_audit():
    """31. Admission webhook audit."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_features.webhook_audit)


# ═════════════════════════════════════════════════════════════════════════════
# CORRELATION & DEBUGGING ENDPOINTS (32-46)
# ═════════════════════════════════════════════════════════════════════════════


@router.get("/api/insights/crash-loops")
async def insights_crash_loops():
    """32. Crash Loop Analyzer — pods with restart bursts grouped by exit code."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.crash_loop_analyzer)


@router.get("/api/insights/pending-pods")
async def insights_pending_pods():
    """33. Pending Pod Inspector — bucketed scheduler reasons."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.pending_pod_inspector)


@router.get("/api/insights/endpoint-health")
async def insights_endpoint_health():
    """34. Service Endpoint Health — selector mismatches and not-ready endpoints."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.endpoint_health)


@router.get("/api/insights/ingress-trace")
async def insights_ingress_trace():
    """35. Ingress Path Trace — Ingress→Service→Pod chain validation + TLS."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.ingress_path_trace)


@router.get("/api/insights/config-usage")
async def insights_config_usage():
    """36. ConfigMap/Secret usage map — orphans + missing references."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.config_usage_map)


@router.get("/api/insights/rollout-status")
async def insights_rollout_status():
    """37. Rollout Diagnostics — non-progressing Deployments / STS / DS."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.rollout_diagnostics)


@router.get("/api/insights/node-pressure")
async def insights_node_pressure():
    """38. Node Pressure Correlator — pressure conditions × evicted pods."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.node_pressure_correlator)


@router.get("/api/insights/resource-throttling")
async def insights_resource_throttling():
    """39. Resource Throttling Detector — OOMKilled, evicted, CPU-throttled."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.resource_throttling_detector)


@router.get("/api/insights/pvc-mount-issues")
async def insights_pvc_mount_issues():
    """40. PVC Mount Diagnostics — failed mounts + stuck PVCs."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.pvc_mount_diagnostics)


@router.get("/api/insights/dns-health")
async def insights_dns_health():
    """41. DNS Health Check — CoreDNS status + NXDOMAIN spikes."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.dns_health_check)


@router.get("/api/insights/event-timeline")
async def insights_event_timeline(kind: str = "", name: str = "", namespace: str = "", limit: int = 200):
    """42. Event Timeline — chronological story for an entity (or cluster-wide)."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_debug.event_timeline(kind=kind, name=name, namespace=namespace, limit=limit),
    )


@router.get("/api/insights/noisy-neighbors")
async def insights_noisy_neighbors():
    """43. Noisy Neighbor Detector — per-node hot-pod analysis."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.noisy_neighbor_detector)


@router.get("/api/insights/taint-mismatch")
async def insights_taint_mismatch():
    """44. Taint/Toleration Mismatch — predict scheduling failures."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.taint_toleration_mismatch)


@router.get("/api/insights/owner-chain")
async def insights_owner_chain(kind: str = "", name: str = "", namespace: str = ""):
    """45. Owner Chain Walker — ancestors + descendants of an entity."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: insights_debug.owner_chain_walker(kind=kind, name=name, namespace=namespace),
    )


@router.get("/api/insights/terminating-resources")
async def insights_terminating_resources():
    """46. Terminating Resource Hunter — pods/ns/PVs stuck Terminating."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, insights_debug.terminating_resource_hunter)
