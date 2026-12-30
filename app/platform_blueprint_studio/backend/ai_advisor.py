"""Optional Ollama architecture advisor.

The advisor is deliberately narrow: it can interpret intent and suggest
patterns, but the architecture JSON and diagrams remain deterministic.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List

import requests

from .catalog import CLOUD_PROVIDERS, COMPONENT_DEFINITIONS, DIAGRAM_TYPES, PLATFORMS


def _contains(text: str, *terms: str) -> bool:
    return any(term in text for term in terms)


def deterministic_interpret(prompt: str, defaults: Dict[str, Any] | None = None) -> Dict[str, Any]:
    defaults = defaults or {}
    text = (prompt or "").lower()
    provider = str(defaults.get("cloud_provider") or "").lower()
    platform = str(defaults.get("platform") or "").lower()
    diagram_type = str(defaults.get("diagram_type") or "").lower()

    explicit_provider = False
    if not provider:
        if _contains(text, "eks", "aws", "rds", "s3", "alb", "nlb", "lambda", "msk"):
            provider = "aws"
            explicit_provider = True
        elif _contains(text, "aks", "azure", "blob", "application gateway", "event hub"):
            provider = "azure"
            explicit_provider = True
        elif _contains(text, "gke", "gcp", "google", "cloud sql", "pub/sub", "pubsub"):
            provider = "gcp"
            explicit_provider = True
        elif _contains(text, "hybrid"):
            provider = "hybrid"
            explicit_provider = True
        elif _contains(text, "on-prem", "on prem", "bare metal", "bare-metal"):
            provider = "onprem"
            explicit_provider = True
        else:
            provider = "aws"
    else:
        explicit_provider = True

    if not platform:
        if "openshift" in text or "ocp" in text:
            platform = "openshift"
        elif "eks" in text:
            platform = "eks"
        elif "aks" in text:
            platform = "aks"
        elif "gke" in text:
            platform = "gke"
        elif "rke2" in text:
            platform = "rke2"
        elif "rke" in text:
            platform = "rke"
        elif "k3s" in text:
            platform = "k3s"
        elif "kind" in text:
            platform = "kind"
        elif "rancher" in text:
            platform = "rancher"
        elif _contains(text, "bare metal", "bare-metal"):
            platform = "bare-metal"
        else:
            platform = {"aws": "eks", "azure": "aks", "gcp": "gke"}.get(provider, "generic")
    if platform == "openshift" and not explicit_provider:
        provider = "onprem"

    if not diagram_type:
        if _contains(text, "dockerfile", "docker image", "container image", "build stage"):
            diagram_type = "docker"
        elif _contains(text, "pipeline", "cicd", "ci/cd", "jenkins", "tekton", "argocd", "flux"):
            diagram_type = "cicd"
        elif _contains(text, "observability", "opentelemetry", "prometheus", "grafana", "dynatrace", "jaeger", "loki"):
            diagram_type = "observability"
        elif _contains(text, "security", "iam", "rbac", "vault", "certificate", "trust boundary"):
            diagram_type = "security"
        elif _contains(text, "vpc", "subnet", "nat", "rds", "s3", "networking", "infrastructure"):
            diagram_type = "infrastructure"
        elif _contains(text, "kubernetes", "k8s", "deployment", "statefulset", "service", "ingress", "route"):
            diagram_type = "kubernetes"
        else:
            diagram_type = "full"

    components: List[str] = []
    for key, definition in COMPONENT_DEFINITIONS.items():
        aliases = definition.get("aliases") or []
        if any(alias in text for alias in aliases):
            components.append(key)
    if "microservices" in text and "microservices" not in components:
        components.append("microservices")
    if not components:
        components.extend(["microservices", "postgres", "redis", "opentelemetry", "prometheus", "argocd"])

    requirements = []
    if _contains(text, "ha", "high availability", "production"):
        requirements.append("high-availability")
    if _contains(text, "dr", "disaster recovery", "backup"):
        requirements.append("disaster-recovery")
    if _contains(text, "secure", "security", "zero trust", "compliance"):
        requirements.append("security-hardening")
    if _contains(text, "cost", "finops", "cheap", "optimize"):
        requirements.append("cost-optimization")

    suggestions = [
        "Model stateful services with backups, disruption budgets, and storage classes.",
        "Keep cloud-provider assumptions in metadata and generate portable Kubernetes resources where possible.",
    ]
    if platform == "openshift":
        suggestions.append("Use Routes, Operators, restricted SCC compatibility, UBI images, and cluster monitoring.")
    if "kafka" in components:
        suggestions.append(
            "Kafka should span zones and include broker storage, schema governance, and consumer lag monitoring."
        )
    if "airflow" in components:
        suggestions.append(
            "Airflow should separate webserver, scheduler, workers, metadata DB, broker, DAG storage, and observability."
        )

    return {
        "source": "deterministic",
        "provider": provider if provider in CLOUD_PROVIDERS else "aws",
        "platform": platform if platform in PLATFORMS else "generic",
        "diagram_type": diagram_type if diagram_type in DIAGRAM_TYPES else "full",
        "components": components,
        "requirements": requirements,
        "suggestions": suggestions,
    }


def _extract_json(text: str) -> Dict[str, Any]:
    match = re.search(r"\{.*\}", text or "", re.S)
    if not match:
        return {}
    try:
        payload = json.loads(match.group(0))
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


def _call_ollama(prompt: str, deterministic: Dict[str, Any]) -> Dict[str, Any]:
    base = os.getenv("OLLAMA_BASE_URL")
    if not base:
        url = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
        base = url.rsplit("/api/", 1)[0]
    base = base.rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    system_prompt = (
        "You are an architecture advisor. Return JSON only with keys "
        "components, requirements, suggestions, explanation. Do not generate diagrams. "
        "Do not invent final architecture JSON. Deterministic baseline: "
        + json.dumps(deterministic, sort_keys=True)
        + "\nUser prompt: "
        + prompt[:3000]
    )
    resp = requests.post(
        f"{base}/api/generate",
        json={"model": model, "prompt": system_prompt, "stream": False, "options": {"temperature": 0}},
        timeout=5,
    )
    resp.raise_for_status()
    return _extract_json(str(resp.json().get("response") or ""))


def advise(prompt: str, defaults: Dict[str, Any] | None = None, use_ai: bool = True) -> Dict[str, Any]:
    deterministic = deterministic_interpret(prompt, defaults)
    result = dict(deterministic)
    result["ai_available"] = False
    result["explanation"] = "Deterministic architecture interpretation was used."
    if not use_ai or not prompt:
        return result
    try:
        ai = _call_ollama(prompt, deterministic)
    except Exception as exc:
        result["ai_error"] = f"Ollama unavailable or timed out: {exc.__class__.__name__}"
        return result

    known_components = set(COMPONENT_DEFINITIONS)
    merged_components = list(result.get("components") or [])
    for item in ai.get("components") or []:
        key = str(item).lower().strip().replace(" ", "-")
        if key in known_components and key not in merged_components:
            merged_components.append(key)
    result["components"] = merged_components
    for item in ai.get("requirements") or []:
        text = str(item).strip()
        if text and text not in result["requirements"]:
            result["requirements"].append(text)
    for item in ai.get("suggestions") or []:
        text = str(item).strip()
        if text and text not in result["suggestions"]:
            result["suggestions"].append(text)
    explanation = str(ai.get("explanation") or "").strip()
    if explanation:
        result["explanation"] = explanation[:1600]
    result["source"] = "ollama+deterministic"
    result["ai_available"] = True
    return result
