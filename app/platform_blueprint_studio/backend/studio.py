"""Public orchestration API for Platform Blueprint Studio."""

from __future__ import annotations

import json
from copy import deepcopy
from typing import Any, Dict

from .architecture_engine import generate_architecture
from .catalog import catalog
from .cost_engine import estimate
from .diagram_engine import export_bundle, render_all
from .diff_engine import compare
from .models import canonicalize, empty_graph
from .reverse_engineering import reverse_engineer as reverse_input
from .validator import validate


def tool_info() -> Dict[str, str]:
    return {
        "name": "platform_blueprint_studio",
        "category": "Architecture",
        "description": "Designs, validates, visualizes, and reverse engineers infrastructure and Kubernetes architectures.",
    }


def get_catalog() -> Dict[str, Any]:
    data = catalog()
    data["tool"] = tool_info()
    data["flow"] = [
        "Prompt",
        "AI interpretation",
        "Deterministic architecture JSON",
        "Validation",
        "Diagram rendering",
    ]
    return data


def _as_payload(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    if isinstance(payload, dict):
        result.update(payload)
    result.update({k: v for k, v in kwargs.items() if v is not None})
    return result


def _loads(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except Exception:
            return {}
    return value


def _graph_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    candidate = (
        payload.get("architecture_json") or payload.get("graph") or payload.get("architecture") or payload.get("target")
    )
    candidate = _loads(candidate)
    if isinstance(candidate, dict) and ("nodes" in candidate or "edges" in candidate):
        return canonicalize(candidate)
    if "nodes" in payload or "edges" in payload:
        return canonicalize(payload)
    return empty_graph(title="Empty Platform Blueprint")


def _security_review(graph: Dict[str, Any], validation: Dict[str, Any]) -> Dict[str, Any]:
    nodes = graph.get("nodes") or []
    security_nodes = [n for n in nodes if n.get("category") == "security"]
    network_nodes = [n for n in nodes if n.get("category") == "network"]
    trust_boundaries = graph.get("groups") or []
    return {
        "security_nodes": security_nodes,
        "network_controls": network_nodes,
        "trust_boundaries": trust_boundaries,
        "findings": [f for f in validation.get("findings", []) if f.get("category") in ("security", "openshift")],
        "recommendations": [
            "Use least-privilege IAM/RBAC boundaries for platform automation and workloads.",
            "Keep secrets out of image layers and model Vault, cloud KMS, or sealed-secret flows for production.",
            "Use NetworkPolicies, service mesh mTLS, and certificate lifecycle automation for east-west control.",
        ],
    }


def render_architecture(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    payload = _as_payload(payload, **kwargs)
    graph = _graph_from_payload(payload)
    validation = validate(graph)
    cost = estimate(graph, payload.get("cloud_provider") or "", payload.get("assumptions") or {})
    rendered = render_all(graph)
    return _response(graph, validation, cost, rendered)


def _response(
    graph: Dict[str, Any],
    validation: Dict[str, Any] | None = None,
    cost: Dict[str, Any] | None = None,
    rendered: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    graph = canonicalize(graph)
    validation = validation or validate(graph)
    cost = cost or estimate(graph)
    rendered = rendered or render_all(graph)
    exports = export_bundle(graph)
    advisor = (graph.get("metadata") or {}).get("advisor") or {}
    explanation = (
        advisor.get("explanation")
        or "Generated from deterministic architecture templates and validated before rendering."
    )
    response = {
        "ok": True,
        "tool": tool_info(),
        "architecture_json": rendered.get("architecture_json") or graph,
        "graph": rendered.get("architecture_json") or graph,
        "validation": validation,
        "cost": cost,
        "security_review": _security_review(graph, validation),
        "recommendations": validation.get("recommendations", []),
        "advisor": advisor,
        "explanation": explanation,
        "renderers": {
            "svg": rendered.get("svg", ""),
            "png": rendered.get("png", ""),
            "pdf": rendered.get("pdf", ""),
            "mermaid": rendered.get("mermaid", ""),
            "plantuml": rendered.get("plantuml", ""),
            "drawio": rendered.get("drawio", ""),
            "react_flow": rendered.get("react_flow", {}),
        },
        "exports": exports,
    }
    response.update(response["renderers"])
    response["json"] = exports.get("json", json.dumps(response["architecture_json"], indent=2))
    return response


def generate_blueprint(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    payload = _as_payload(payload, **kwargs)
    components = payload.get("components")
    if isinstance(components, str):
        components = [c.strip().lower() for c in components.replace("\n", ",").split(",") if c.strip()]
    graph = generate_architecture(
        prompt=str(payload.get("prompt") or payload.get("description") or ""),
        cloud_provider=str(payload.get("cloud_provider") or payload.get("provider") or ""),
        platform=str(payload.get("platform") or payload.get("kubernetes_platform") or ""),
        diagram_type=str(payload.get("diagram_type") or ""),
        components=components if isinstance(components, list) else None,
        use_ai=bool(payload.get("use_ai", True)),
    )
    validation = validate(graph)
    cost = estimate(
        graph, payload.get("cloud_provider") or payload.get("provider") or "", payload.get("assumptions") or {}
    )
    rendered = render_all(deepcopy(graph))
    return _response(graph, validation, cost, rendered)


def reverse_engineer(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    payload = _as_payload(payload, **kwargs)
    graph = reverse_input(
        str(payload.get("source_text") or payload.get("text") or payload.get("content") or ""),
        str(payload.get("source_type") or "auto"),
    )
    validation = validate(graph)
    cost = estimate(graph, payload.get("cloud_provider") or "", payload.get("assumptions") or {})
    rendered = render_all(deepcopy(graph))
    return _response(graph, validation, cost, rendered)


def validate_architecture(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    payload = _as_payload(payload, **kwargs)
    graph = _graph_from_payload(payload)
    validation = validate(graph)
    return {
        "ok": True,
        "architecture_json": graph,
        "validation": validation,
        "security_review": _security_review(graph, validation),
        "recommendations": validation.get("recommendations", []),
    }


def estimate_cost(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    payload = _as_payload(payload, **kwargs)
    graph = _graph_from_payload(payload)
    return {
        "ok": True,
        "architecture_json": graph,
        "cost": estimate(
            graph, payload.get("cloud_provider") or payload.get("provider") or "", payload.get("assumptions") or {}
        ),
    }


def compare_architectures(payload: Dict[str, Any] | None = None, **kwargs: Any) -> Dict[str, Any]:
    payload = _as_payload(payload, **kwargs)
    current = _loads(payload.get("current_architecture") or payload.get("current") or {})
    target = _loads(payload.get("target_architecture") or payload.get("target") or {})
    current_graph = canonicalize(current if isinstance(current, dict) else {})
    target_graph = canonicalize(target if isinstance(target, dict) else {})
    diff = compare(current_graph, target_graph)
    return {
        "ok": True,
        "current_architecture": current_graph,
        "target_architecture": target_graph,
        "diff": diff,
        "visual_diff": diff.get("visual_diff", {}),
        "migration_plan": diff.get("migration_plan", []),
        "risk_report": diff.get("risk_report", {}),
        "effort_estimate": diff.get("effort_estimate", {}),
    }
