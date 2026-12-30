"""Commercial packaging helpers for the K8s AI SRE enterprise agent.

The functions in this module are intentionally deterministic and offline-safe.
They generate purchasable product metadata, quote estimates, and onboarding
plans without calling external payment, CRM, or telemetry systems.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any


PRODUCT = {
    "name": "K8s AI SRE Enterprise Agent",
    "short_name": "K8s AI SRE",
    "version": os.getenv("APP_VERSION") or "3.1.10",
    "positioning": "On-prem AI operations agent for Kubernetes RCA, observability, remediation, and compliance.",
    "privacy_model": "Runs inside the customer cluster with local Ollama support and no required SaaS telemetry.",
    "license_model": "MIT core with commercial support, enterprise packaging, and optional white-label/OEM terms.",
}


CAPABILITIES = [
    {
        "id": "local_ai_rca",
        "label": "Local AI RCA",
        "route": "#chat",
        "value": "On-prem LLM analysis with deterministic evidence extraction and markdown incident narratives.",
    },
    {
        "id": "deterministic_correlation",
        "label": "Deterministic correlation",
        "route": "#correlation",
        "value": "Rules-based hypotheses, signal timelines, and remediation candidates before LLM narration.",
    },
    {
        "id": "fleet_operations",
        "label": "Fleet operations",
        "route": "#multicluster",
        "value": "Central view for multi-cluster health, tenant isolation, remote agent bootstrap, and drift.",
    },
    {
        "id": "security_compliance",
        "label": "Security and compliance",
        "route": "#compliance",
        "value": "RBAC, image, network policy, supply-chain, audit, and compliance evidence workflows.",
    },
    {
        "id": "executive_finops",
        "label": "Executive and FinOps",
        "route": "#dashboard",
        "value": "Operational scoring, cost views, right-sizing, SLO risk, and customer-ready reports.",
    },
    {
        "id": "automation_factories",
        "label": "Automation factories",
        "route": "#pipeline_factory",
        "value": "Pipeline, Dockerfile, Terraform, and platform blueprint generation for production adoption.",
    },
]


PLANS: dict[str, dict[str, Any]] = {
    "community": {
        "sku": "KAI-COMMUNITY",
        "name": "Community",
        "target": "Small teams and pilots",
        "purchasable": False,
        "monthly_base_usd": 0,
        "included_clusters": 1,
        "extra_cluster_usd": 0,
        "minimum_term_months": 1,
        "annual_discount_pct": 0,
        "features": [
            "Single cluster monitoring",
            "Basic AI analysis",
            "Health, topology, and recent signal correlation",
            "Community support",
        ],
    },
    "professional": {
        "sku": "KAI-PRO",
        "name": "Professional",
        "target": "Platform teams standardizing Kubernetes operations",
        "purchasable": True,
        "monthly_base_usd": 1800,
        "included_clusters": 3,
        "extra_cluster_usd": 450,
        "minimum_term_months": 1,
        "annual_discount_pct": 8,
        "features": [
            "Up to 10 clusters recommended",
            "SSO/OIDC ready deployment",
            "PDF/HTML executive reports",
            "SLO, FinOps, and right-sizing dashboards",
            "Email support",
        ],
    },
    "enterprise": {
        "sku": "KAI-ENT",
        "name": "Enterprise",
        "target": "Regulated and large-scale organizations",
        "purchasable": True,
        "monthly_base_usd": 7600,
        "included_clusters": 25,
        "extra_cluster_usd": 220,
        "minimum_term_months": 12,
        "annual_discount_pct": 12,
        "features": [
            "High availability deployment pattern",
            "Audit logging and compliance evidence pack",
            "Unlimited users",
            "Custom branding controls",
            "PagerDuty, Slack, Jira, ServiceNow integration path",
            "Dedicated onboarding plan",
        ],
    },
    "oem_msp": {
        "sku": "KAI-OEM",
        "name": "OEM/MSP",
        "target": "Managed service providers and partners",
        "purchasable": True,
        "monthly_base_usd": 12000,
        "included_clusters": 100,
        "extra_cluster_usd": 110,
        "minimum_term_months": 12,
        "annual_discount_pct": 15,
        "features": [
            "White-label UI packaging",
            "Multi-tenant fleet posture",
            "API-first partner workflows",
            "Revenue-share or private marketplace terms",
            "Partner enablement runbooks",
        ],
    },
}


SUPPORT_LEVELS = {
    "standard": {
        "label": "Standard",
        "monthly_usd": 0,
        "response": "Next business day",
        "best_for": "Professional subscriptions and pilots",
    },
    "premium": {
        "label": "Premium",
        "monthly_usd": 900,
        "response": "4 business hours",
        "best_for": "Production platform teams",
    },
    "dedicated": {
        "label": "Dedicated",
        "monthly_usd": 2800,
        "response": "Named support engineer and quarterly architecture reviews",
        "best_for": "Enterprise and regulated workloads",
    },
}


ADD_ONS = {
    "ha": {
        "label": "High availability pack",
        "monthly_usd": 1500,
        "one_time_usd": 0,
        "description": "Multi-replica agent topology, external Redis/PostgreSQL guidance, and PDB defaults.",
    },
    "compliance": {
        "label": "Compliance evidence pack",
        "monthly_usd": 1250,
        "one_time_usd": 0,
        "description": "SOC 2, HIPAA, PCI-DSS, and ISO 27001 control mapping templates.",
    },
    "air_gapped": {
        "label": "Air-gapped install kit",
        "monthly_usd": 0,
        "one_time_usd": 6500,
        "description": "Offline registry bundle, model preload checklist, and private artifact handoff.",
    },
    "white_label": {
        "label": "White-label brand kit",
        "monthly_usd": 700,
        "one_time_usd": 4500,
        "description": "Customer logo/colors, OEM-ready labeling, and purchase-facing documentation updates.",
    },
    "marketplace": {
        "label": "Private marketplace listing",
        "monthly_usd": 0,
        "one_time_usd": 3500,
        "description": "AWS/Azure/GCP private offer packet and marketplace procurement checklist.",
    },
}


DEPLOYMENT_MODELS = [
    {
        "id": "single_cluster",
        "label": "Single cluster",
        "summary": "One Helm release with agent, Ollama, optional PostgreSQL, and optional Redis.",
    },
    {
        "id": "hub_spoke",
        "label": "Hub-spoke fleet",
        "summary": "Central control plane with lightweight remote agents for managed clusters.",
    },
    {
        "id": "air_gapped",
        "label": "Air-gapped",
        "summary": "Private registry, preloaded models, offline chart bundle, and no internet dependency.",
    },
    {
        "id": "ha_enterprise",
        "label": "High availability",
        "summary": "Multi-replica API, external Redis/PostgreSQL, leader election, PDBs, and backup plan.",
    },
]


SECURITY_PACKET = [
    "No required data exfiltration; analysis runs in the customer's Kubernetes boundary.",
    "Local Ollama backend by default, with optional model backend abstraction.",
    "RBAC, OIDC/JWT, and auth-proxy compatible deployment modes.",
    "Helm-based install with NetworkPolicy, PodSecurity, resource limits, and read-only filesystem controls.",
    "SBOM/license audit and vulnerability scan hooks are available in the validation scripts.",
    "Compliance evidence can be mapped to SOC 2, HIPAA, PCI-DSS, ISO 27001, and FedRAMP-style controls.",
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _as_int(value: Any, default: int, minimum: int) -> int:
    try:
        parsed = int(value)
    except Exception:
        parsed = default
    return max(minimum, parsed)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _normalize_plan(plan_id: Any) -> str:
    raw = str(plan_id or "enterprise").strip().lower().replace("-", "_")
    aliases = {"pro": "professional", "ent": "enterprise", "oem": "oem_msp", "msp": "oem_msp"}
    plan = aliases.get(raw, raw)
    return plan if plan in PLANS else "enterprise"


def _normalize_support(level: Any, plan_id: str) -> str:
    raw = str(level or "").strip().lower()
    if raw in SUPPORT_LEVELS:
        return raw
    if plan_id in {"enterprise", "oem_msp"}:
        return "premium"
    return "standard"


def _selected_addons(payload: dict[str, Any], plan_id: str, deployment_model: str) -> list[dict[str, Any]]:
    requested = payload.get("addons")
    addon_flags = requested if isinstance(requested, dict) else {}
    selected_ids = {key for key, value in addon_flags.items() if value}

    if deployment_model in {"air_gapped", "air-gapped"}:
        selected_ids.add("air_gapped")
    if deployment_model in {"ha_enterprise", "high_availability", "high-availability"} or plan_id == "enterprise":
        selected_ids.add("ha")
    if plan_id in {"enterprise", "oem_msp"} and _as_list(payload.get("compliance_frameworks")):
        selected_ids.add("compliance")
    if plan_id == "oem_msp":
        selected_ids.add("white_label")

    selected = []
    for addon_id in sorted(selected_ids):
        if addon_id in ADD_ONS:
            selected.append({"id": addon_id, **ADD_ONS[addon_id]})
    return selected


def get_catalog() -> dict[str, Any]:
    """Return customer-facing product metadata for UI and procurement flows."""
    return {
        "product": PRODUCT,
        "generated_at": _now_iso(),
        "capabilities": CAPABILITIES,
        "plans": [{"id": plan_id, **plan} for plan_id, plan in PLANS.items()],
        "support_levels": [{"id": support_id, **support} for support_id, support in SUPPORT_LEVELS.items()],
        "addons": [{"id": addon_id, **addon} for addon_id, addon in ADD_ONS.items()],
        "deployment_models": DEPLOYMENT_MODELS,
        "security_packet": SECURITY_PACKET,
        "purchase_modes": [
            "Direct annual contract",
            "Private marketplace offer",
            "Partner/OEM agreement",
            "Professional pilot converted to enterprise subscription",
        ],
    }


def estimate_quote(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a transparent quote estimate for a customer purchase request."""
    payload = payload or {}
    plan_id = _normalize_plan(payload.get("plan_id"))
    plan = PLANS[plan_id]
    support_id = _normalize_support(payload.get("support_level"), plan_id)
    support = SUPPORT_LEVELS[support_id]
    deployment_model = str(payload.get("deployment_model") or "hub_spoke").strip().lower().replace("-", "_")

    clusters = _as_int(payload.get("clusters"), default=plan.get("included_clusters") or 1, minimum=1)
    seats = _as_int(payload.get("seats"), default=50, minimum=1)
    term_months = _as_int(payload.get("term_months"), default=plan["minimum_term_months"], minimum=1)
    term_months = max(term_months, int(plan["minimum_term_months"]))

    included_clusters = int(plan.get("included_clusters") or 0)
    extra_clusters = max(0, clusters - included_clusters)
    extra_cluster_monthly = extra_clusters * int(plan.get("extra_cluster_usd") or 0)
    selected_addons = _selected_addons(payload, plan_id, deployment_model)
    addons_monthly = sum(int(addon["monthly_usd"]) for addon in selected_addons)
    addons_one_time = sum(int(addon["one_time_usd"]) for addon in selected_addons)

    monthly_before_discount = (
        int(plan["monthly_base_usd"]) + extra_cluster_monthly + int(support["monthly_usd"]) + addons_monthly
    )
    discount_pct = int(plan.get("annual_discount_pct") or 0) if term_months >= 12 else 0
    discount_usd = round(monthly_before_discount * term_months * discount_pct / 100)
    subscription_total = monthly_before_discount * term_months - discount_usd
    estimated_total = subscription_total + addons_one_time

    digest_input = {
        "company": payload.get("company_name") or "",
        "plan": plan_id,
        "clusters": clusters,
        "seats": seats,
        "support": support_id,
        "term": term_months,
        "deployment_model": deployment_model,
        "addons": [addon["id"] for addon in selected_addons],
    }
    digest = sha256(json.dumps(digest_input, sort_keys=True).encode("utf-8")).hexdigest()[:10].upper()

    return {
        "quote_id": f"KAI-{digest}",
        "status": "purchase_request_ready" if plan["purchasable"] else "community_plan",
        "created_at": _now_iso(),
        "valid_for_days": 30,
        "company_name": payload.get("company_name") or "Prospective Customer",
        "buyer_email": payload.get("buyer_email") or "",
        "plan": {"id": plan_id, **plan},
        "support": {"id": support_id, **support},
        "deployment_model": deployment_model,
        "sizing": {
            "clusters": clusters,
            "included_clusters": included_clusters,
            "extra_clusters": extra_clusters,
            "seats": seats,
            "term_months": term_months,
        },
        "line_items": [
            {
                "label": f"{plan['name']} subscription",
                "monthly_usd": int(plan["monthly_base_usd"]),
                "quantity": 1,
                "notes": f"Includes {included_clusters} cluster(s)",
            },
            {
                "label": "Additional clusters",
                "monthly_usd": int(plan.get("extra_cluster_usd") or 0),
                "quantity": extra_clusters,
                "notes": "Billed only above included cluster count",
            },
            {
                "label": f"{support['label']} support",
                "monthly_usd": int(support["monthly_usd"]),
                "quantity": 1,
                "notes": support["response"],
            },
            *[
                {
                    "label": addon["label"],
                    "monthly_usd": int(addon["monthly_usd"]),
                    "one_time_usd": int(addon["one_time_usd"]),
                    "quantity": 1,
                    "notes": addon["description"],
                }
                for addon in selected_addons
            ],
        ],
        "totals": {
            "monthly_before_discount_usd": monthly_before_discount,
            "discount_pct": discount_pct,
            "term_discount_usd": discount_usd,
            "one_time_usd": addons_one_time,
            "subscription_term_usd": subscription_total,
            "estimated_total_usd": estimated_total,
            "first_invoice_estimate_usd": monthly_before_discount + addons_one_time,
        },
        "compliance_frameworks": _as_list(payload.get("compliance_frameworks")),
        "next_steps": [
            "Confirm deployment model and cluster count with the platform owner.",
            "Attach the security packet to procurement and vendor-risk review.",
            "Run a 14-day pilot using the Helm chart in a non-production cluster.",
            "Convert the quote into an order form or private marketplace offer.",
        ],
        "purchase_guardrails": [
            "This estimate does not collect payment details.",
            "Final terms should be captured in a signed order form, MSA, or marketplace private offer.",
            "No telemetry is enabled unless the customer explicitly opts in.",
        ],
    }


def onboarding_plan(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return an activation plan aligned to the selected quote/deployment model."""
    payload = payload or {}
    quote = payload.get("quote") if isinstance(payload.get("quote"), dict) else estimate_quote(payload)
    plan_id = quote.get("plan", {}).get("id") or _normalize_plan(payload.get("plan_id"))
    deployment_model = quote.get("deployment_model") or str(payload.get("deployment_model") or "hub_spoke")
    compliance = quote.get("compliance_frameworks") or _as_list(payload.get("compliance_frameworks"))
    readiness_score = 62
    if plan_id in {"enterprise", "oem_msp"}:
        readiness_score += 14
    if deployment_model in {"ha_enterprise", "air_gapped", "hub_spoke"}:
        readiness_score += 8
    if compliance:
        readiness_score += 8
    if quote.get("buyer_email"):
        readiness_score += 4
    readiness_score = min(96, readiness_score)

    phases = [
        {
            "id": "procurement",
            "name": "Procurement and security review",
            "duration_days": 3,
            "owner": "Buyer + Platform Lead",
            "outcomes": [
                "Quote and plan selected",
                "Security packet attached to vendor review",
                "Commercial terms routed through direct contract or private marketplace",
            ],
        },
        {
            "id": "pilot",
            "name": "Pilot install",
            "duration_days": 5,
            "owner": "Platform Engineering",
            "outcomes": [
                "Install Helm chart in a sandbox namespace",
                "Connect Ollama or preferred local model backend",
                "Validate /api/health, RCA Engine, Dashboard, and Correlation RCA",
            ],
        },
        {
            "id": "production_hardening",
            "name": "Production hardening",
            "duration_days": 7,
            "owner": "SRE + Security",
            "outcomes": [
                "Configure OIDC/JWT or trusted auth proxy",
                "Apply NetworkPolicy, resource limits, backups, and HA dependencies",
                "Review RBAC, audit logging, and remediation approval posture",
            ],
        },
        {
            "id": "fleet_rollout",
            "name": "Fleet rollout",
            "duration_days": 10,
            "owner": "Platform Engineering",
            "outcomes": [
                "Register target clusters or remote agents",
                "Enable executive reports, SLO views, FinOps, and compliance dashboards",
                "Integrate Slack, PagerDuty, Jira, or ServiceNow where approved",
            ],
        },
        {
            "id": "success_review",
            "name": "Success review",
            "duration_days": 2,
            "owner": "Customer Success + SRE Lead",
            "outcomes": [
                "Measure MTTR, noise reduction, and toil reduction baseline",
                "Finalize runbooks and escalation paths",
                "Schedule quarterly architecture and value reviews",
            ],
        },
    ]

    if deployment_model in {"air_gapped", "air-gapped"}:
        phases.insert(
            1,
            {
                "id": "offline_bundle",
                "name": "Air-gapped bundle handoff",
                "duration_days": 4,
                "owner": "Security + Platform Engineering",
                "outcomes": [
                    "Mirror images into private registry",
                    "Preload Ollama model artifacts",
                    "Verify install without external network access",
                ],
            },
        )

    return {
        "quote_id": quote.get("quote_id"),
        "plan_id": plan_id,
        "deployment_model": deployment_model,
        "readiness_score": readiness_score,
        "status": "ready_for_pilot" if readiness_score >= 75 else "needs_scoping",
        "phases": phases,
        "success_metrics": [
            "RCA response generated in under 2 minutes for seeded incidents",
            "Executive dashboard renders current risk and trend data",
            "At least one remediation workflow is approved in dry-run mode",
            "Security/compliance stakeholders approve data-boundary controls",
        ],
        "artifacts": [
            "Quote estimate",
            "Security packet",
            "Helm values overlay",
            "Pilot acceptance checklist",
            "Production readiness checklist",
        ],
    }


def readiness_summary() -> dict[str, Any]:
    """Summarize what makes the app commercially purchasable today."""
    return {
        "status": "commercial_ready",
        "generated_at": _now_iso(),
        "product": PRODUCT,
        "ready_capabilities": [
            "Plan catalog and SKU metadata",
            "Quote estimator with transparent line items",
            "Procurement and security review packet",
            "Onboarding phases for pilot through fleet rollout",
            "Existing Helm, API, and static UI delivery path",
        ],
        "requires_external_process": [
            "Signed order form, reseller agreement, or marketplace private offer",
            "Payment collection and tax handling",
            "Customer-specific legal terms and support SLA document",
        ],
        "recommended_entry_route": "#enterprise",
    }
