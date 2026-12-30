"""Local Backstage-style catalog for the K8s AI SRE UI.

This module does not require an external Backstage instance. It builds a small
software-catalog view from live Kubernetes inventory when kubectl is available,
and always exposes the SRE operations prompt pack as operational templates.
"""

from __future__ import annotations

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import integrations_hub


KUBECTL_TIMEOUT_SECONDS = 8
# Bound Kubernetes discovery across concurrent page loads, including refreshes.
_INVENTORY_POOL = ThreadPoolExecutor(max_workers=3, thread_name_prefix="catalog")


PROMPT_PACK: tuple[dict[str, Any], ...] = (
    {
        "id": "core-system",
        "title": "Core System Prompt",
        "category": "runtime",
        "purpose": "Operate as an enterprise AI SRE platform using deterministic evidence before LLM reasoning.",
        "outputs": [
            "Summary",
            "Evidence",
            "Findings",
            "Patterns",
            "Predictions",
            "Recommendations",
            "Confidence",
            "Validation",
            "Rollback",
        ],
    },
    {
        "id": "evidence-collection",
        "title": "Evidence Collection",
        "category": "reactive",
        "purpose": "Identify confirmed abnormalities, correlated findings, possible causes, and missing evidence.",
        "outputs": ["Confirmed facts", "Correlated findings", "Possible causes", "Missing evidence", "Confidence"],
    },
    {
        "id": "reactive-rca",
        "title": "Reactive RCA",
        "category": "reactive",
        "purpose": "Determine what failed, when it started, affected services, trigger, root cause, and impact.",
        "outputs": [
            "Summary",
            "Timeline",
            "Evidence",
            "Root cause",
            "Contributing factors",
            "Impact",
            "Immediate actions",
            "Validation commands",
            "Rollback",
            "Confidence",
        ],
    },
    {
        "id": "historical-pattern-detection",
        "title": "Historical Pattern Detection",
        "category": "intelligence",
        "purpose": "Detect repeated incidents, periodic failures, drift, restart trends, and common failure sequences.",
        "outputs": [
            "Pattern description",
            "Supporting observations",
            "Frequency",
            "First and latest occurrence",
            "Affected resources",
            "Likely trigger",
            "Operational impact",
            "Confidence",
        ],
    },
    {
        "id": "predictive-analysis",
        "title": "Predictive Analysis",
        "category": "proactive",
        "purpose": "Predict capacity, reliability, cost, security, and recurring incident risks from evidence.",
        "outputs": [
            "Predicted event",
            "Affected resource",
            "Estimated time window",
            "Supporting trend",
            "Probability",
            "Confidence",
            "Expected impact",
            "Preventive action",
        ],
    },
    {
        "id": "proactive-recommendation",
        "title": "Proactive Recommendation",
        "category": "proactive",
        "purpose": "Generate preventive and optimization recommendations from findings, patterns, and predictions.",
        "outputs": [
            "Action",
            "Reason",
            "Priority",
            "Expected impact",
            "Risk",
            "Confidence",
            "Validation",
            "Rollback",
            "Approval requirement",
            "Suggested completion window",
        ],
    },
    {
        "id": "capacity-forecast",
        "title": "Capacity Forecast",
        "category": "capacity",
        "purpose": "Forecast CPU, memory, storage, network, pod count, request rate, and database growth.",
        "outputs": [
            "Current utilization",
            "Growth rate",
            "Forecast horizon",
            "Estimated threshold date",
            "Capacity risk",
            "Recommended capacity",
            "Scaling recommendation",
            "Confidence",
        ],
    },
    {
        "id": "deployment-risk",
        "title": "Deployment Risk",
        "category": "change",
        "purpose": "Assess rollout risk using previous deployments, resource changes, dependencies, and rollback history.",
        "outputs": [
            "Risk score",
            "Risk level",
            "Main risk factors",
            "Similar historical incidents",
            "Predicted failure modes",
            "Required prechecks",
            "Recommended rollout strategy",
            "Validation metrics",
            "Rollback conditions",
            "Confidence",
        ],
    },
    {
        "id": "anomaly-analysis",
        "title": "Anomaly Analysis",
        "category": "intelligence",
        "purpose": "Assess whether an anomaly is statistically and operationally meaningful.",
        "outputs": [
            "Anomaly summary",
            "Evidence",
            "Affected resources",
            "Likely causes",
            "Potential impact",
            "Prediction",
            "Recommended action",
            "Confidence",
        ],
    },
    {
        "id": "incident-similarity",
        "title": "Incident Similarity",
        "category": "history",
        "purpose": "Compare the current incident with previous incidents by symptoms, evidence, cause, and resolution.",
        "outputs": [
            "Similarity score",
            "Shared evidence",
            "Important differences",
            "Previous root cause",
            "Previous resolution",
            "Applicability",
        ],
    },
    {
        "id": "daily-proactive-operations",
        "title": "Daily Proactive Operations",
        "category": "reporting",
        "purpose": "Generate a daily operations report with current health, anomalies, risks, and recommended actions.",
        "outputs": [
            "Current platform health",
            "New anomalies",
            "Recurring patterns",
            "Predicted risks",
            "Capacity concerns",
            "Security concerns",
            "Deployment risks",
            "Cost opportunities",
            "Recommended actions for today",
            "Items requiring approval",
        ],
    },
    {
        "id": "weekly-intelligence",
        "title": "Weekly Intelligence",
        "category": "reporting",
        "purpose": "Compare the current week with the previous week across reliability, operations, cost, and risk.",
        "outputs": [
            "Executive summary",
            "Reliability changes",
            "Major incidents",
            "Recurring patterns",
            "Predicted risks",
            "Top recommendations",
            "Expected business impact",
            "Next-week priorities",
        ],
    },
    {
        "id": "change-correlation",
        "title": "Change Correlation",
        "category": "change",
        "purpose": "Correlate degradation with deployments, configs, GitOps syncs, policy changes, and dependencies.",
        "outputs": [
            "Degradation start time",
            "Candidate changes",
            "Temporal correlation",
            "Technical correlation",
            "Most likely change",
            "Alternative causes",
            "Validation steps",
            "Rollback candidate",
            "Confidence",
        ],
    },
    {
        "id": "kubernetes-recommendation",
        "title": "Kubernetes Recommendation",
        "category": "kubernetes",
        "purpose": "Recommend evidence-based workload changes for resources, probes, scheduling, storage, and security.",
        "outputs": [
            "Current issue",
            "Proposed change",
            "Expected benefit",
            "Risk",
            "YAML patch or example",
            "Validation",
            "Rollback",
            "Confidence",
        ],
    },
    {
        "id": "safe-execution-decision",
        "title": "Safe Execution Decision",
        "category": "safety",
        "purpose": "Evaluate whether a proposed action should be blocked, recommended, approved, or executed.",
        "outputs": ["Decision", "Reason", "Risk level", "Prechecks", "Action", "Post-checks", "Rollback"],
    },
    {
        "id": "multi-llm-routing",
        "title": "Multi-LLM Routing",
        "category": "llm",
        "purpose": "Select the best enabled provider by task, sensitivity, context size, latency, cost, and policy.",
        "outputs": ["provider", "model", "reason", "fallback_provider", "fallback_model"],
    },
    {
        "id": "compact-runtime",
        "title": "Compact Combined Runtime",
        "category": "runtime",
        "purpose": "Run health analysis, RCA, historical comparison, pattern detection, prediction, and recommendations.",
        "outputs": [
            "Summary",
            "Evidence",
            "Root cause",
            "Patterns",
            "Predictions",
            "Recommendations",
            "Validation",
            "Rollback",
            "Confidence",
        ],
    },
    {
        "id": "structured-json-output",
        "title": "Structured JSON Output",
        "category": "contract",
        "purpose": "Return a valid JSON response contract for health, evidence, root causes, patterns, and predictions.",
        "outputs": [
            "summary",
            "health",
            "evidence",
            "findings",
            "root_causes",
            "patterns",
            "predictions",
            "recommendations",
            "missing_evidence",
            "overall_confidence",
        ],
    },
)


def build_catalog() -> dict[str, Any]:
    """Build a Backstage-like local catalog payload."""

    def read(resource: str):
        failures: list[str] = []
        items = _kubectl_items(
            resource,
            namespaced=resource != "namespaces",
            errors=failures,
            optional=resource == "routes.route.openshift.io",
        )
        return items, failures

    resources = (
        "namespaces",
        "deployments",
        "statefulsets",
        "daemonsets",
        "services",
        "ingresses",
        "routes.route.openshift.io",
    )
    # Each reader owns its errors. Preserve the original inventory and diagnostic
    # order even when a slower resource finishes last.
    inventory = {}
    errors: list[str] = []
    for resource, (items, failures) in zip(resources, _INVENTORY_POOL.map(read, resources), strict=True):
        inventory[resource] = items
        errors.extend(failures)
    workloads = inventory["deployments"] + inventory["statefulsets"] + inventory["daemonsets"]

    entities = _namespace_entities(inventory["namespaces"])
    component_entities, component_labels = _workload_entities(workloads)
    service_entities, selector_mismatches = _service_entities(inventory["services"], component_labels)
    endpoint_entities = _endpoint_entities(inventory["ingresses"], inventory["routes.route.openshift.io"])
    entities.extend(component_entities)
    entities.extend(service_entities)
    entities.extend(endpoint_entities)
    entities.sort(key=lambda item: (item.get("kind", ""), item.get("namespace", ""), item.get("name", "")))

    missing_owner = [e["id"] for e in entities if e.get("kind") in {"Component", "Resource", "API"} and not e.get("owner")]
    missing_system = [e["id"] for e in entities if e.get("kind") in {"Component", "Resource", "API"} and not e.get("system")]
    stats = {
        "entities_total": len(entities),
        "components": sum(1 for e in entities if e.get("kind") == "Component"),
        "resources": sum(1 for e in entities if e.get("kind") == "Resource"),
        "apis": sum(1 for e in entities if e.get("kind") == "API"),
        "namespaces": sum(1 for e in entities if e.get("kind") == "Group"),
        "prompt_templates": len(PROMPT_PACK),
        "service_selector_mismatches": len(selector_mismatches),
        "missing_owner": len(missing_owner),
        "missing_system": len(missing_system),
    }
    return {
        "schema": "backstage-local-catalog.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "external+local" if integrations_hub.backstage_status().get("available") else "local",
        "source": {
            "external_backstage": integrations_hub.backstage_status(),
            "local_kubernetes": True,
            "prompt_pack": "AI SRE Operations Platform Prompt Pack",
        },
        "stats": stats,
        "entities": entities,
        "prompt_pack": list(PROMPT_PACK),
        "quality": {
            "missing_owner": missing_owner[:50],
            "missing_system": missing_system[:50],
            "service_selector_mismatches": selector_mismatches[:50],
        },
        "recommendations": _recommendations(stats),
        "errors": errors[:20],
    }


def _kubectl_items(resource: str, *, namespaced: bool, errors: list[str], optional: bool = False) -> list[dict[str, Any]]:
    cmd = ["kubectl", "get", resource, "-o", "json"]
    if namespaced:
        cmd.insert(3, "-A")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=KUBECTL_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        if not optional:
            errors.append("kubectl not found; local Kubernetes catalog is unavailable")
        return []
    except subprocess.TimeoutExpired:
        if not optional:
            errors.append(f"kubectl timed out while reading {resource}")
        return []
    if proc.returncode != 0:
        if not optional:
            errors.append(f"kubectl get {resource} failed: {(proc.stderr or proc.stdout).strip()[:240]}")
        return []
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        errors.append(f"kubectl get {resource} returned invalid JSON")
        return []
    return payload.get("items", []) if isinstance(payload, dict) else []


def _namespace_entities(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entities = []
    for item in items:
        meta = item.get("metadata", {})
        name = meta.get("name", "")
        if not name:
            continue
        entities.append(
            {
                "id": f"namespace/{name}",
                "kind": "Group",
                "type": "namespace",
                "name": name,
                "namespace": name,
                "title": name,
                "owner": _owner(meta),
                "system": name,
                "lifecycle": _lifecycle(meta),
                "tags": _tags(meta),
            }
        )
    return entities


def _workload_entities(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    entities = []
    label_index = []
    for item in items:
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        status = item.get("status", {})
        namespace = meta.get("namespace", "default")
        name = meta.get("name", "")
        if not name:
            continue
        labels = meta.get("labels") or {}
        resource_kind = item.get("kind", "Workload")
        system = _system(meta)
        entity = {
            "id": f"{namespace}/{name}",
            "kind": "Component",
            "type": resource_kind.lower(),
            "name": name,
            "namespace": namespace,
            "title": labels.get("app.kubernetes.io/name") or labels.get("app") or name,
            "owner": _owner(meta),
            "system": system,
            "lifecycle": _lifecycle(meta),
            "managed_by": labels.get("app.kubernetes.io/managed-by", ""),
            "release": meta.get("annotations", {}).get("meta.helm.sh/release-name", ""),
            "health": {
                "desired": spec.get("replicas", status.get("desiredNumberScheduled", 1)),
                "ready": status.get("readyReplicas", status.get("numberReady", 0)),
                "available": status.get("availableReplicas", status.get("numberAvailable", 0)),
            },
            "tags": _tags(meta),
            "links": _links(meta),
        }
        entities.append(entity)
        label_index.append({"id": entity["id"], "namespace": namespace, "labels": labels, "system": system})
    return entities, label_index


def _service_entities(
    items: list[dict[str, Any]], component_labels: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    entities = []
    mismatches = []
    for item in items:
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        namespace = meta.get("namespace", "default")
        name = meta.get("name", "")
        if not name:
            continue
        selector = spec.get("selector") or {}
        matched = _selector_matches(namespace, selector, component_labels) if selector else []
        if selector and not matched:
            mismatches.append({"service": f"{namespace}/{name}", "selector": selector})
        entities.append(
            {
                "id": f"{namespace}/{name}",
                "kind": "Resource",
                "type": "service",
                "name": name,
                "namespace": namespace,
                "title": name,
                "owner": _owner(meta),
                "system": _system(meta) or _system_from_matches(matched, component_labels),
                "lifecycle": _lifecycle(meta),
                "selector": selector,
                "relations": {"serves": matched},
                "ports": [
                    {
                        "name": p.get("name", ""),
                        "port": p.get("port"),
                        "targetPort": p.get("targetPort"),
                        "protocol": p.get("protocol", "TCP"),
                    }
                    for p in spec.get("ports", [])
                ],
                "tags": _tags(meta),
            }
        )
    return entities, mismatches


def _endpoint_entities(ingresses: list[dict[str, Any]], routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entities = []
    for item in ingresses + routes:
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        namespace = meta.get("namespace", "default")
        name = meta.get("name", "")
        if not name:
            continue
        hosts = _hosts(spec)
        entities.append(
            {
                "id": f"{namespace}/{name}",
                "kind": "API",
                "type": item.get("kind", "endpoint").lower(),
                "name": name,
                "namespace": namespace,
                "title": name,
                "owner": _owner(meta),
                "system": _system(meta),
                "lifecycle": _lifecycle(meta),
                "hosts": hosts,
                "tags": _tags(meta),
            }
        )
    return entities


def _selector_matches(
    namespace: str, selector: dict[str, str], component_labels: list[dict[str, Any]]
) -> list[str]:
    if not selector:
        return []
    matches = []
    for component in component_labels:
        if component.get("namespace") != namespace:
            continue
        labels = component.get("labels") or {}
        if all(str(labels.get(k, "")) == str(v) for k, v in selector.items()):
            matches.append(component["id"])
    return matches


def _system_from_matches(matches: list[str], component_labels: list[dict[str, Any]]) -> str:
    for match in matches:
        for component in component_labels:
            if component.get("id") == match and component.get("system"):
                return str(component["system"])
    return ""


def _owner(meta: dict[str, Any]) -> str:
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    return _first(
        annotations.get("backstage.io/owner"),
        annotations.get("k8s-ai-sre.io/owner"),
        labels.get("backstage.io/owner"),
        labels.get("app.kubernetes.io/owner"),
        labels.get("team"),
        labels.get("owner"),
    )


def _system(meta: dict[str, Any]) -> str:
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    return _first(
        annotations.get("backstage.io/system"),
        labels.get("backstage.io/system"),
        labels.get("app.kubernetes.io/part-of"),
        labels.get("app.kubernetes.io/name"),
        labels.get("app"),
    )


def _lifecycle(meta: dict[str, Any]) -> str:
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    return _first(
        annotations.get("backstage.io/lifecycle"),
        labels.get("backstage.io/lifecycle"),
        labels.get("app.kubernetes.io/environment"),
        labels.get("environment"),
        "unknown",
    )


def _tags(meta: dict[str, Any]) -> list[str]:
    labels = meta.get("labels") or {}
    tags = [
        labels.get("app.kubernetes.io/name", ""),
        labels.get("app.kubernetes.io/component", ""),
        labels.get("app.kubernetes.io/managed-by", ""),
        labels.get("app.kubernetes.io/part-of", ""),
    ]
    return sorted({tag for tag in tags if tag})


def _links(meta: dict[str, Any]) -> dict[str, str]:
    annotations = meta.get("annotations") or {}
    return {
        key: value
        for key, value in {
            "source": annotations.get("backstage.io/source-location", ""),
            "techdocs": annotations.get("backstage.io/techdocs-ref", ""),
            "kubernetes_id": annotations.get("backstage.io/kubernetes-id", ""),
        }.items()
        if value
    }


def _hosts(spec: dict[str, Any]) -> list[str]:
    hosts = []
    if spec.get("host"):
        hosts.append(spec["host"])
    for rule in spec.get("rules", []) or []:
        if rule.get("host"):
            hosts.append(rule["host"])
    return sorted(set(hosts))


def _first(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _recommendations(stats: dict[str, int]) -> list[dict[str, str]]:
    recommendations = []
    if stats.get("missing_owner", 0):
        recommendations.append(
            {
                "priority": "medium",
                "action": "Add Backstage owner metadata to Kubernetes workloads and services.",
                "reason": f"{stats['missing_owner']} catalog entities do not expose ownership.",
            }
        )
    if stats.get("service_selector_mismatches", 0):
        recommendations.append(
            {
                "priority": "high",
                "action": "Review Services whose selectors do not match any discovered workload.",
                "reason": f"{stats['service_selector_mismatches']} selector mismatches were found.",
            }
        )
    if not recommendations:
        recommendations.append(
            {
                "priority": "low",
                "action": "Keep Backstage metadata aligned with Helm and GitOps ownership labels.",
                "reason": "Local catalog data is available and no immediate metadata gaps were detected.",
            }
        )
    return recommendations
