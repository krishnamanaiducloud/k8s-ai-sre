"""Feature visibility metadata for product organization.

This module does not remove routes or disable backend capabilities. It gives
the UI and API clients a stable Main/Advanced/Labs map so pilot deployments can
show a focused product surface while keeping existing features available.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class FeatureDefinition:
    id: str
    label: str
    group: str
    description: str
    routes: tuple[str, ...] = field(default_factory=tuple)
    default_visible: bool = True
    demo_visible: bool = True
    production_visible: bool = True


GROUPS = {
    "main": {
        "label": "Main",
        "description": "Core pilot workflow and day-to-day SRE operations.",
        "env": ("FEATURE_MAIN_ENABLED", "FEATURE_GROUP_MAIN_ENABLED"),
    },
    "advanced": {
        "label": "Advanced",
        "description": "Specialized capabilities that may need extra integrations or validation.",
        "env": ("FEATURE_ADVANCED_ENABLED", "FEATURE_GROUP_ADVANCED_ENABLED"),
    },
    "labs": {
        "label": "Labs",
        "description": "Experimental or builder-oriented capabilities kept out of the default pilot path.",
        "env": ("FEATURE_LABS_ENABLED", "FEATURE_GROUP_LABS_ENABLED"),
    },
}


FEATURES: tuple[FeatureDefinition, ...] = (
    FeatureDefinition(
        id="dashboard",
        label="Dashboard",
        group="main",
        description="Primary health, incident, and operational summary.",
        routes=("/ui#dashboard", "/api/health"),
    ),
    FeatureDefinition(
        id="incidents",
        label="Incidents",
        group="main",
        description="Incident views, event context, and related RCA state.",
        routes=("/api/incidents/timeline", "/api/correlation/hypotheses"),
    ),
    FeatureDefinition(
        id="rca",
        label="RCA",
        group="main",
        description="Evidence-based Kubernetes root cause analysis.",
        routes=("/analyze", "/api/analyze", "/rca/analyze"),
    ),
    FeatureDefinition(
        id="timeline",
        label="Timeline",
        group="main",
        description="Unified incident timeline and signal chronology.",
        routes=("/api/incidents/timeline",),
    ),
    FeatureDefinition(
        id="kubernetes_health",
        label="Kubernetes Health",
        group="main",
        description="Cluster, node, pod, workload, and endpoint diagnostics.",
        routes=("/api/k8s/resources", "/api/topology"),
    ),
    FeatureDefinition(
        id="correlation",
        label="Logs/Events/Metrics Correlation",
        group="main",
        description="Signal correlation across events, logs, metrics, and topology.",
        routes=("/api/correlation/hypotheses", "/api/signals/recent"),
    ),
    FeatureDefinition(
        id="gitops_status",
        label="GitOps Status",
        group="main",
        description="ArgoCD, Flux, Helm, and deployment drift visibility.",
        routes=("/api/gitops/status", "/api/gitops/reconcile"),
    ),
    FeatureDefinition(
        id="remediation_recommendations",
        label="Remediation Recommendations",
        group="main",
        description="Safe remediation recommendations and dry-run action planning.",
        routes=("/api/decisions/pending", "/api/remediation/history"),
    ),
    FeatureDefinition(
        id="openshift_diagnostics",
        label="OpenShift/Kubernetes Diagnostics",
        group="main",
        description="Portable diagnostics for Kubernetes and OpenShift pilots.",
        routes=("/api/cluster/diagnostics",),
    ),
    FeatureDefinition(
        id="security_scanning",
        label="Security Scanning",
        group="advanced",
        description="Image, secret, RBAC, network policy, and supply-chain scanning.",
        routes=("/api/security", "/api/trivy/scan"),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="compliance",
        label="Compliance",
        group="advanced",
        description="Compliance posture and policy checks.",
        routes=("/api/compliance",),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="finops",
        label="FinOps",
        group="advanced",
        description="Cost attribution, right-sizing, and capacity economics.",
        routes=("/api/finops", "/api/cost-attribution"),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="capacity",
        label="Capacity",
        group="advanced",
        description="Capacity forecast, scaling simulation, and resource planning.",
        routes=("/api/capacity", "/api/right-sizing"),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="rag",
        label="RAG",
        group="advanced",
        description="Private runbook knowledge retrieval and grounding.",
        routes=("/api/rag/status",),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="multi_cluster",
        label="Multi-Cluster",
        group="advanced",
        description="Multi-cluster inventory, comparison, and federation diagnostics.",
        routes=("/api/multi-cluster",),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="backstage",
        label="Backstage",
        group="advanced",
        description="Developer portal and service catalog integration status.",
        routes=("/ui#backstage", "/api/backstage/catalog", "/api/integrations/status"),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="synthetic_monitoring",
        label="Synthetic Monitoring",
        group="advanced",
        description="Synthetic probes and endpoint availability monitoring.",
        routes=("/api/reactive/status",),
        default_visible=False,
        demo_visible=True,
        production_visible=False,
    ),
    FeatureDefinition(
        id="terraform_factory",
        label="Terraform Factory",
        group="labs",
        description="Experimental Terraform module generation workflows.",
        routes=("/ui#terraform_factory", "/api/terraform_factory/providers", "/api/terraform_factory/generate"),
        default_visible=False,
        demo_visible=False,
        production_visible=False,
    ),
    FeatureDefinition(
        id="pipeline_factory",
        label="Pipeline Factory",
        group="labs",
        description="Experimental CI/CD pipeline generation workflows.",
        routes=("/ui#pipeline_factory", "/api/pipeline_factory/providers", "/api/pipeline_factory/generate"),
        default_visible=False,
        demo_visible=False,
        production_visible=False,
    ),
    FeatureDefinition(
        id="platform_blueprint_studio",
        label="Platform Blueprint Studio",
        group="labs",
        description="Experimental platform architecture studio.",
        routes=("/ui#blueprint/designer", "/api/platform-blueprint/catalog", "/api/platform-blueprint/generate"),
        default_visible=False,
        demo_visible=False,
        production_visible=False,
    ),
    FeatureDefinition(
        id="chaos_engineering",
        label="Chaos Engineering",
        group="labs",
        description="Experimental chaos and disruption simulation workflows.",
        routes=("/api/chaos",),
        default_visible=False,
        demo_visible=False,
        production_visible=False,
    ),
    FeatureDefinition(
        id="experimental_ai_engines",
        label="Experimental AI Engines",
        group="labs",
        description="Experimental model engines and AI routing surfaces.",
        routes=("/api/ai-engine",),
        default_visible=False,
        demo_visible=False,
        production_visible=False,
    ),
    FeatureDefinition(
        id="experimental_visualizations",
        label="Experimental Visualizations",
        group="labs",
        description="Experimental graph and visualization builders.",
        routes=("/api/viz/templates", "/api/visualizations"),
        default_visible=False,
        demo_visible=False,
        production_visible=False,
    ),
)


def visibility_payload() -> dict[str, Any]:
    """Return feature visibility metadata for the current environment."""
    profile = _profile()
    overrides = _json_overrides()
    features = []

    for definition in FEATURES:
        group_visible = _group_visible(definition.group, profile, overrides)
        visible = (
            _feature_default(definition, profile) or _group_forced_visible(definition.group, overrides)
        ) and group_visible
        visible = _feature_visible(definition.id, visible, overrides)
        features.append(
            {
                **asdict(definition),
                "visible": visible,
                "backend_route_state": "registered",
            }
        )

    groups = []
    for group_id, group in GROUPS.items():
        group_features = [item for item in features if item["group"] == group_id]
        groups.append(
            {
                "id": group_id,
                "label": group["label"],
                "description": group["description"],
                "visible": _group_visible(group_id, profile, overrides),
                "feature_count": len(group_features),
                "visible_count": sum(1 for item in group_features if item["visible"]),
            }
        )

    return {
        "schema": "feature-visibility.v1",
        "profile": profile,
        "route_enforcement": "none",
        "routes_removed": False,
        "groups": groups,
        "features": features,
    }


def is_visible(feature_id: str) -> bool:
    """Convenience helper for UI/API tests."""
    return any(feature["id"] == feature_id and feature["visible"] for feature in visibility_payload()["features"])


def _profile() -> str:
    return (os.environ.get("FEATURE_PROFILE") or os.environ.get("INSTALL_PROFILE") or "local").strip().lower()


def _feature_default(definition: FeatureDefinition, profile: str) -> bool:
    if profile in {"local", "dev", "demo", "kind", "minikube"}:
        return definition.demo_visible
    if profile in {"prod", "production", "pilot", "ha", "openshift"}:
        return definition.production_visible
    return definition.default_visible


def _group_visible(group_id: str, profile: str, overrides: dict[str, Any]) -> bool:
    if group_id in overrides:
        return _coerce_bool(overrides[group_id], True)

    default = True
    if group_id == "labs":
        default = False
    elif group_id == "advanced":
        default = profile in {"local", "dev", "demo", "kind", "minikube"}

    for env_name in GROUPS[group_id]["env"]:
        value = os.environ.get(env_name)
        if value is not None:
            return _coerce_bool(value, default)
    return default


def _group_forced_visible(group_id: str, overrides: dict[str, Any]) -> bool:
    if group_id in overrides:
        return _coerce_bool(overrides[group_id], False)
    for env_name in GROUPS[group_id]["env"]:
        value = os.environ.get(env_name)
        if value is not None:
            return _coerce_bool(value, False)
    return False


def _feature_visible(feature_id: str, default: bool, overrides: dict[str, Any]) -> bool:
    if feature_id in overrides:
        return _coerce_bool(overrides[feature_id], default)

    env_base = f"FEATURE_{feature_id.upper()}".replace("-", "_")
    for suffix in ("_VISIBLE", "_ENABLED"):
        value = os.environ.get(f"{env_base}{suffix}")
        if value is not None:
            return _coerce_bool(value, default)
    return default


def _json_overrides() -> dict[str, Any]:
    raw = os.environ.get("FEATURE_FLAGS_JSON", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _coerce_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    normalized = str(value).strip().lower()
    if normalized in {"1", "true", "yes", "y", "on", "enabled"}:
        return True
    if normalized in {"0", "false", "no", "n", "off", "disabled"}:
        return False
    return default
