"""Structured AI response envelope.

Wraps the raw markdown output from agent.analyze() with structured metadata
so the UI can render richer experiences (action buttons, evidence panels,
timing indicators, confidence badges) without parsing markdown.

Backward compatible: existing consumers can still use `response.content` as
the plain markdown string.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import List, Optional, Dict, Any


class ResponseType(str, Enum):
    """Classification of the AI response."""

    RCA = "rca"  # Root cause analysis with causal chain
    DIAGNOSTIC = "diagnostic"  # Pod/node/cluster diagnostics
    INFORMATIONAL = "informational"  # General knowledge, definitions
    OPERATIONAL = "operational"  # Observability, GitOps, security reports
    ACTIONABLE = "actionable"  # Remediation, runbook, auto-patch
    ERROR = "error"  # Error or insufficient data
    GREETING = "greeting"  # Hello/help responses
    STUDIO = "studio"  # Blueprint/Visualization Studio output


class EvidenceSource(str, Enum):
    """Data source that contributed to the response."""

    KUBECTL = "kubectl"
    PROMETHEUS = "prometheus"
    LOKI = "loki"
    ELASTICSEARCH = "elasticsearch"
    SPLUNK = "splunk"
    JAEGER = "jaeger"
    TRIVY = "trivy"
    ARGOCD = "argocd"
    RAG = "rag"
    LLM = "llm"
    DETERMINISTIC = "deterministic"
    KNOWLEDGE_BASE = "knowledge_base"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ActionItem:
    """An extracted actionable command or recommendation."""

    command: str
    description: str = ""
    type: str = "kubectl"  # kubectl, helm, argocd, manual, link
    risk: str = "low"  # low, medium, high
    namespace: str = ""
    dry_run_safe: bool = True


@dataclass
class EvidenceRef:
    """Reference to a piece of evidence used in the response."""

    source: str  # EvidenceSource value
    description: str
    freshness_seconds: float = 0.0  # how old the data is
    confidence: float = 1.0


@dataclass
class CausalStep:
    """A step in a causal chain (for RCA responses)."""

    order: int
    event: str
    timestamp: str = ""
    component: str = ""
    severity: str = "info"


@dataclass
class IncidentRCA:
    """Consistent incident RCA payload for UI/API consumers."""

    summary: str
    severity: str
    root_cause: str
    confidence_score: float
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    blast_radius: Dict[str, Any] = field(default_factory=dict)
    recommended_fix: str = ""
    validation_commands: List[str] = field(default_factory=list)
    rollback_plan: str = ""
    prevention_recommendation: str = ""


@dataclass
class AIResponse:
    """Structured envelope for all AI assistant responses.

    The `content` field contains the full markdown response (backward compat).
    All other fields provide structured metadata for richer UI rendering.
    """

    # Core content
    content: str  # Full markdown response (always present)

    # Classification
    response_type: str = "informational"  # ResponseType value
    intent: str = "generic"  # Detected intent from intent_router
    confidence: float = 0.0  # Intent detection confidence
    severity: str = "info"  # Overall severity of findings

    # Timing
    duration_ms: int = 0  # Total processing time
    llm_duration_ms: int = 0  # Time spent in LLM calls
    data_collection_ms: int = 0  # Time spent collecting cluster data

    # Structured extractions
    actions: List[Dict[str, Any]] = field(default_factory=list)  # ActionItem dicts
    evidence: List[Dict[str, Any]] = field(default_factory=list)  # EvidenceRef dicts
    causal_chain: List[Dict[str, Any]] = field(default_factory=list)  # CausalStep dicts
    rca: Dict[str, Any] = field(default_factory=dict)  # IncidentRCA dict

    # Summary fields (for UI cards/badges)
    title: str = ""  # Short title for the response
    summary: str = ""  # 1-2 line summary
    affected_entities: List[str] = field(default_factory=list)  # ns/pod, node names

    # Data quality
    data_sources_used: List[str] = field(default_factory=list)  # EvidenceSource values
    llm_used: bool = False  # Whether LLM was called
    deterministic: bool = False  # Pure deterministic (no LLM)
    data_fresh: bool = True  # Whether data is from live scan

    # Error state
    error: str = ""  # Error message if response_type == error

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to JSON-safe dict."""
        return asdict(self)


# ═══════════════════════════════════════════════════════════════════════════════
# Response builders
# ═══════════════════════════════════════════════════════════════════════════════


def build_response(
    content: str,
    *,
    intent: str = "generic",
    intent_meta: Optional[Dict] = None,
    duration_ms: int = 0,
    facts: Optional[Dict] = None,
) -> AIResponse:
    """Build a structured AIResponse from raw content and context.

    This is the main entry point — call it after analyze() returns.
    It extracts structured metadata from the markdown content.
    """
    intent_meta = intent_meta or {}
    facts = facts or {}
    confidence = intent_meta.get("confidence", 0.0)

    # Classify response type
    response_type = _classify_response(content, intent)

    # Extract severity
    severity = _extract_severity(content, facts)

    # Extract action items (kubectl commands, etc.)
    actions = _extract_actions(content)

    # Extract evidence sources
    evidence = _extract_evidence(content, intent, facts)

    # Extract causal chain (for RCA)
    causal_chain = _extract_causal_chain(content) if response_type == ResponseType.RCA else []

    # Build title and summary
    title = _build_title(content, intent, response_type)
    summary = _build_summary(content, response_type)

    # Detect data sources
    data_sources = _detect_data_sources(content, intent, facts)

    # Detect affected entities
    affected = _extract_affected_entities(content, facts)

    # Normalize incident/RCA answers into a stable structure for the UI.
    incident_rca = _build_incident_rca(
        content=content,
        intent=intent,
        response_type=response_type,
        severity=severity,
        confidence=confidence,
        summary=summary,
        actions=actions,
        evidence=evidence,
        causal_chain=causal_chain,
        affected_entities=affected,
        facts=facts,
    )

    # LLM usage detection
    llm_used = (
        not content.startswith("ERROR:")
        and response_type not in (ResponseType.GREETING, ResponseType.ERROR)
        and "deterministic" not in content.lower()[:200]
    )

    deterministic = (
        "deterministic" in content.lower()[:300]
        or "Data mode: GENERATED" in content
        or response_type == ResponseType.GREETING
    )

    return AIResponse(
        content=content,
        response_type=response_type,
        intent=intent,
        confidence=confidence,
        severity=severity,
        duration_ms=duration_ms,
        actions=[asdict(a) for a in actions],
        evidence=[asdict(e) for e in evidence],
        causal_chain=[asdict(c) for c in causal_chain],
        rca=asdict(incident_rca) if incident_rca else {},
        title=title,
        summary=summary,
        affected_entities=affected,
        data_sources_used=data_sources,
        llm_used=llm_used,
        deterministic=deterministic,
        data_fresh=True,
        error="" if response_type != ResponseType.ERROR else _extract_error(content),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# Classification
# ═══════════════════════════════════════════════════════════════════════════════


def _classify_response(content: str, intent: str) -> str:
    """Classify the response type based on content and intent."""
    if not content or content.startswith("ERROR:"):
        return ResponseType.ERROR

    lower = content[:500].lower()

    if intent == "greeting":
        return ResponseType.GREETING

    if intent in ("platform_blueprint", "visualization_studio"):
        return ResponseType.STUDIO

    # RCA markers
    if any(marker in lower for marker in ("root cause", "causal chain", "🔍 root cause", "rca", "5-whys")):
        return ResponseType.RCA

    # Diagnostic markers
    if intent in ("pod", "node", "cluster", "cluster_deep"):
        return ResponseType.DIAGNOSTIC

    # Actionable markers
    if intent in ("remediation", "runbook_executor") or "### fix" in lower or "### remediation" in lower:
        return ResponseType.ACTIONABLE

    # Operational/observability
    if intent in (
        "synthetic",
        "loki",
        "elastic",
        "splunk",
        "trace",
        "finops",
        "anomaly",
        "gitops_reconcile",
        "multi_cluster",
        "executive_dashboard",
        "capacity_forecast",
        "incident_runbook",
        "supply_chain",
        "netpol",
        "rbac",
        "compliance",
        "drift",
        "gitops",
        "chaos_engineering",
        "policy_engine",
        "event_stream",
        "rbac_attack_path",
        "predictive_scaling",
        "cluster_diff",
        "service_mesh",
        "correlation",
    ):
        return ResponseType.OPERATIONAL

    # Feature module intents
    if intent in (
        "secret_scanner",
        "pod_lifecycle",
        "namespace_quota",
        "cronjob_monitor",
        "ingress_analyzer",
        "pv_monitor",
        "dns_diagnostics",
        "container_profiler",
        "deployment_history",
        "pdb_analyzer",
        "cluster_upgrade",
        "webhook_analyzer",
        "config_validator",
        "resource_leak",
        "node_affinity",
        "api_deprecation",
        "backup_verifier",
        "cost_attribution",
        "workload_health_score",
        "incident_timeline",
        "change_risk",
        "traffic_analyzer",
        "sidecar_analyzer",
        "job_queue",
        "label_governance",
        "image_tag_policy",
        "endpoint_health",
        "priority_class",
        "tenant_isolation",
        "oncall_router",
    ):
        return ResponseType.OPERATIONAL

    return ResponseType.INFORMATIONAL


def _extract_severity(content: str, facts: Dict) -> str:
    """Extract overall severity from content or facts."""
    if facts.get("severity"):
        return facts["severity"].lower()

    lower = content[:1000].lower()
    if "critical" in lower or "🚨" in content[:200]:
        return Severity.CRITICAL
    if "high" in lower and ("risk" in lower or "severity" in lower):
        return Severity.HIGH
    if "medium" in lower and "severity" in lower:
        return Severity.MEDIUM
    if "low" in lower and "severity" in lower:
        return Severity.LOW
    return Severity.INFO


# ═══════════════════════════════════════════════════════════════════════════════
# Extraction helpers
# ═══════════════════════════════════════════════════════════════════════════════

_KUBECTL_PATTERN = re.compile(
    r"`(kubectl\s[^`]+)`|```[^\n]*\n(kubectl\s[^\n]+)\n```|^(kubectl\s.+)$",
    re.MULTILINE,
)
_HELM_PATTERN = re.compile(r"`(helm\s[^`]+)`|```[^\n]*\n(helm\s[^\n]+)\n```", re.MULTILINE)
_ARGOCD_PATTERN = re.compile(r"`(argocd\s[^`]+)`|```[^\n]*\n(argocd\s[^\n]+)\n```", re.MULTILINE)


def _extract_actions(content: str) -> List[ActionItem]:
    """Extract actionable commands from the response content."""
    actions: List[ActionItem] = []
    seen: set = set()

    for pattern, cmd_type in [
        (_KUBECTL_PATTERN, "kubectl"),
        (_HELM_PATTERN, "helm"),
        (_ARGOCD_PATTERN, "argocd"),
    ]:
        for match in pattern.finditer(content):
            cmd = next((g for g in match.groups() if g), None)
            if not cmd or cmd in seen:
                continue
            seen.add(cmd)

            # Determine risk level
            risk = "low"
            cmd_lower = cmd.lower()
            if any(w in cmd_lower for w in ("delete", "drain", "cordon", "taint")):
                risk = "high"
            elif any(w in cmd_lower for w in ("patch", "set", "scale", "rollout undo", "apply")):
                risk = "medium"

            # Extract namespace
            ns = ""
            ns_match = re.search(r"-n\s+(\S+)", cmd)
            if ns_match:
                ns = ns_match.group(1)

            # Determine description from surrounding context
            line_idx = content.find(cmd)
            context_start = max(0, line_idx - 100)
            context = content[context_start:line_idx].strip().split("\n")
            desc = context[-1] if context else ""
            desc = re.sub(r"^[-*•#\d.]+\s*", "", desc).strip()

            actions.append(
                ActionItem(
                    command=cmd,
                    description=desc[:200],
                    type=cmd_type,
                    risk=risk,
                    namespace=ns,
                    dry_run_safe="--dry-run" in cmd
                    or "get " in cmd_lower
                    or "describe " in cmd_lower
                    or "logs " in cmd_lower,
                )
            )

    return actions[:20]  # Cap at 20 actions


def _extract_evidence(content: str, intent: str, facts: Dict) -> List[EvidenceRef]:
    """Extract evidence source references."""
    evidence: List[EvidenceRef] = []

    if "kubectl" in content.lower() or intent in ("pod", "node", "cluster", "cluster_deep"):
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.KUBECTL,
                description="Live cluster scan via kubectl",
                confidence=0.95,
            )
        )

    if "prometheus" in content.lower() or facts.get("prometheus_node_metrics"):
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.PROMETHEUS,
                description="Prometheus metric queries",
                confidence=0.9,
            )
        )

    if intent == "loki" or "loki" in content.lower()[:300]:
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.LOKI,
                description="Loki log aggregation",
                confidence=0.85,
            )
        )

    if intent == "elastic" or "elasticsearch" in content.lower()[:300]:
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.ELASTICSEARCH,
                description="Elasticsearch log search",
                confidence=0.85,
            )
        )

    if intent == "splunk":
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.SPLUNK,
                description="Splunk log search",
                confidence=0.85,
            )
        )

    if intent == "trace" or "jaeger" in content.lower()[:300] or "tempo" in content.lower()[:300]:
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.JAEGER,
                description="Distributed tracing (Jaeger/Tempo)",
                confidence=0.85,
            )
        )

    if "trivy" in content.lower() or intent == "image_scan":
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.TRIVY,
                description="Trivy vulnerability/SBOM scan",
                confidence=0.95,
            )
        )

    if "argocd" in content.lower() or intent in ("gitops", "gitops_reconcile"):
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.ARGOCD,
                description="ArgoCD application state",
                confidence=0.9,
            )
        )

    if "rag" in content.lower()[:200] or "knowledge base" in content.lower()[:200]:
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.RAG,
                description="RAG knowledge base retrieval",
                confidence=0.7,
            )
        )

    if "deterministic" in content.lower()[:300]:
        evidence.append(
            EvidenceRef(
                source=EvidenceSource.DETERMINISTIC,
                description="Deterministic local definition catalog",
                confidence=1.0,
            )
        )

    return evidence


_CAUSAL_PATTERN = re.compile(r"[-•]\s*T(\d+):\s*(.+?)(?:\n|$)", re.MULTILINE)


def _extract_causal_chain(content: str) -> List[CausalStep]:
    """Extract causal chain steps from RCA content."""
    chain: List[CausalStep] = []

    for match in _CAUSAL_PATTERN.finditer(content):
        order = int(match.group(1))
        event = match.group(2).strip()
        chain.append(CausalStep(order=order, event=event, timestamp=f"T{order}"))

    # Fallback: look for numbered causal steps
    if not chain:
        numbered = re.findall(r"(\d+)\.\s+(.+?)(?:\n|$)", content)
        # Only use if in a "WHY" or "CAUSAL" section
        why_idx = content.find("WHY")
        causal_idx = content.find("CAUSAL")
        section_start = min(
            why_idx if why_idx >= 0 else len(content),
            causal_idx if causal_idx >= 0 else len(content),
        )
        if section_start < len(content):
            section = content[section_start : section_start + 1000]
            for match in re.finditer(r"[-•]\s*(.+?)(?:\n|$)", section):
                event = match.group(1).strip()
                if event and len(event) > 10:
                    chain.append(
                        CausalStep(
                            order=len(chain) + 1,
                            event=event,
                            timestamp=f"T{len(chain)}",
                        )
                    )
                if len(chain) >= 10:
                    break

    return chain


def _detect_data_sources(content: str, intent: str, facts: Dict) -> List[str]:
    """Detect which data sources were used."""
    sources: List[str] = []
    lower = content.lower()

    if intent in ("pod", "node", "cluster", "cluster_deep") or "kubectl" in lower:
        sources.append(EvidenceSource.KUBECTL)
    if facts.get("prometheus_node_metrics") or "prometheus" in lower:
        sources.append(EvidenceSource.PROMETHEUS)
    if intent == "loki":
        sources.append(EvidenceSource.LOKI)
    if intent == "elastic":
        sources.append(EvidenceSource.ELASTICSEARCH)
    if intent == "splunk":
        sources.append(EvidenceSource.SPLUNK)
    if intent == "trace":
        sources.append(EvidenceSource.JAEGER)
    if intent == "image_scan":
        sources.append(EvidenceSource.TRIVY)
    if intent in ("gitops", "gitops_reconcile"):
        sources.append(EvidenceSource.ARGOCD)
    if "deterministic" in lower[:300]:
        sources.append(EvidenceSource.DETERMINISTIC)
    elif "knowledge base" in lower[:300]:
        sources.append(EvidenceSource.KNOWLEDGE_BASE)
    else:
        sources.append(EvidenceSource.LLM)

    return list(dict.fromkeys(sources))  # deduplicate preserving order


def _extract_affected_entities(content: str, facts: Dict) -> List[str]:
    """Extract affected entity names (pods, nodes, namespaces)."""
    entities: List[str] = []

    # From facts
    if facts.get("pod_name"):
        ns = facts.get("namespace", "")
        entities.append(f"{ns}/{facts['pod_name']}" if ns else facts["pod_name"])

    failing = facts.get("failing_resources", facts.get("failing_pods", []))
    if isinstance(failing, list):
        for item in failing[:10]:
            if isinstance(item, dict):
                ns = item.get("namespace", "")
                name = item.get("pod", item.get("name", ""))
                if name:
                    entities.append(f"{ns}/{name}" if ns else name)

    # From content — extract namespace/pod patterns
    pod_refs = re.findall(r"(?:namespace|ns)[=/:\s]+(\S+)", content[:2000])
    entities.extend(pod_refs[:5])

    return list(dict.fromkeys(entities))[:15]  # deduplicate, cap at 15


def _build_title(content: str, intent: str, response_type: str) -> str:
    """Generate a short title for the response."""
    _INTENT_TITLES = {
        "greeting": "Welcome",
        "pod": "Pod Diagnostics",
        "node": "Node Analysis",
        "cluster": "Cluster Health",
        "cluster_deep": "Deep Cluster Analysis",
        "synthetic": "Synthetic Monitoring",
        "loki": "Loki Log Analysis",
        "elastic": "Elasticsearch Log Analysis",
        "splunk": "Splunk Log Analysis",
        "trace": "Distributed Trace Analysis",
        "image_scan": "Image Vulnerability Scan",
        "finops": "FinOps Cost Analysis",
        "anomaly": "Anomaly Detection",
        "gitops_reconcile": "GitOps Reconciliation",
        "multi_cluster": "Multi-Cluster Federation",
        "executive_dashboard": "Executive Dashboard",
        "capacity_forecast": "Capacity Forecast",
        "incident_runbook": "Incident Runbook",
        "supply_chain": "Supply Chain Security",
        "netpol": "Network Policy Analysis",
        "rbac": "RBAC Security Audit",
        "compliance": "Compliance Posture",
        "drift": "Configuration Drift",
        "gitops": "GitOps Status",
        "remediation": "Auto-Remediation",
        "chaos_engineering": "Chaos Engineering",
        "policy_engine": "Policy Engine",
        "event_stream": "Event Stream",
        "rbac_attack_path": "RBAC Attack Paths",
        "predictive_scaling": "Predictive Scaling",
        "cluster_diff": "Cluster Diff",
        "runbook_executor": "Runbook Executor",
        "service_mesh": "Service Mesh",
        "correlation": "Correlation RCA",
        "platform_blueprint": "Platform Blueprint",
        "visualization_studio": "Visualization Studio",
        "generic": "AI Assistant",
    }

    if intent in _INTENT_TITLES:
        return _INTENT_TITLES[intent]

    # Feature module intents
    clean = intent.replace("_", " ").title()
    return clean if clean else "Analysis"


def _build_summary(content: str, response_type: str) -> str:
    """Extract a 1-2 line summary from the content."""
    if response_type == ResponseType.ERROR:
        return content[:200]

    # Look for a SUMMARY section
    summary_match = re.search(r"###\s*(?:🚨\s*)?SUMMARY\s*\n(.+?)(?:\n\n|\n###)", content, re.DOTALL)
    if summary_match:
        return summary_match.group(1).strip()[:300]

    # First meaningful line (not a header)
    for line in content.split("\n"):
        line = line.strip()
        if line and not line.startswith("#") and not line.startswith("**") and len(line) > 20:
            return line[:300]

    return content[:200]


def _extract_error(content: str) -> str:
    """Extract error message from error content."""
    if content.startswith("ERROR:"):
        return content.split("\n")[0]
    return content[:200]


_INCIDENT_INTENTS = {
    "pod",
    "node",
    "cluster",
    "cluster_deep",
    "correlation",
    "incident_runbook",
    "incident_timeline",
    "remediation",
    "runbook_executor",
    "pod_lifecycle",
    "workload_health_score",
    "endpoint_health",
    "image_pull",
    "deployment_history",
    "pdb_analyzer",
    "resource_leak",
    "traffic_analyzer",
    "service_mesh",
}

_INCIDENT_MARKERS = (
    "root cause",
    "incident",
    "crashloop",
    "crash loop",
    "imagepull",
    "image pull",
    "oomkill",
    "oom killed",
    "pending pod",
    "failed pod",
    "not ready",
    "unavailable",
    "degraded",
    "blast radius",
    "rollback",
    "remediation",
)


def _build_incident_rca(
    *,
    content: str,
    intent: str,
    response_type: str,
    severity: str,
    confidence: float,
    summary: str,
    actions: List[ActionItem],
    evidence: List[EvidenceRef],
    causal_chain: List[CausalStep],
    affected_entities: List[str],
    facts: Dict,
) -> Optional[IncidentRCA]:
    """Build the consistent incident RCA structure without live data calls."""
    if not _is_incident_response(content, intent, response_type, facts):
        return None

    evidence_dicts = [asdict(item) for item in evidence]
    if not evidence_dicts:
        evidence_dicts = _evidence_from_section(content)

    return IncidentRCA(
        summary=_clean_rca_text(summary)
        or _clean_rca_text(_extract_named_section(content, ("summary",)))
        or "Incident analysis completed.",
        severity=str(severity or facts.get("severity") or Severity.INFO).lower(),
        root_cause=_extract_root_cause(content, facts),
        confidence_score=_confidence_score(confidence, evidence),
        evidence=evidence_dicts,
        timeline=_extract_timeline(content, causal_chain, facts),
        blast_radius=_extract_blast_radius(content, affected_entities, facts),
        recommended_fix=_extract_recommended_fix(content, actions, facts),
        validation_commands=_extract_validation_commands(content, actions),
        rollback_plan=_extract_rollback_plan(content, actions),
        prevention_recommendation=_extract_prevention(content),
    )


def _is_incident_response(content: str, intent: str, response_type: str, facts: Dict) -> bool:
    """Return True when an answer should carry the incident RCA contract."""
    if facts.get("incident") or facts.get("root_cause") or facts.get("failing_pods"):
        return True

    response_value = response_type.value if isinstance(response_type, ResponseType) else str(response_type)
    if response_value == ResponseType.RCA:
        return True

    if intent in _INCIDENT_INTENTS:
        return True

    lower = content[:2500].lower()
    return any(marker in lower for marker in _INCIDENT_MARKERS)


def _confidence_score(confidence: float, evidence: List[EvidenceRef]) -> float:
    """Normalize confidence into a useful RCA score."""
    if confidence and confidence > 0:
        return round(max(0.0, min(1.0, float(confidence))), 2)
    if evidence:
        best = max(item.confidence for item in evidence)
        return round(max(0.45, min(0.85, best)), 2)
    return 0.5


def _extract_root_cause(content: str, facts: Dict) -> str:
    if facts.get("root_cause"):
        return _clean_rca_text(str(facts["root_cause"]))

    section = _extract_named_section(
        content,
        (
            "root cause",
            "likely cause",
            "why",
            "why is it broken",
        ),
    )
    if section:
        return _clean_rca_text(_first_meaningful_line(section))

    patterns = (
        r"root cause\s*[:\-]\s*(.+)",
        r"likely cause\s*[:\-]\s*(.+)",
        r"because\s+(.+)",
    )
    for pattern in patterns:
        match = re.search(pattern, content, re.IGNORECASE)
        if match:
            return _clean_rca_text(match.group(1))

    return "Unknown from available evidence; review the evidence and timeline before changing production."


def _extract_timeline(content: str, causal_chain: List[CausalStep], facts: Dict) -> List[Dict[str, Any]]:
    raw_timeline = facts.get("timeline")
    if isinstance(raw_timeline, list) and raw_timeline:
        return [_json_safe_timeline_item(item) for item in raw_timeline[:20]]

    timeline: List[Dict[str, Any]] = []
    for step in causal_chain[:20]:
        timeline.append(
            {
                "timestamp": step.timestamp or f"T{step.order}",
                "event": step.event,
                "component": step.component,
                "severity": step.severity,
                "source": "causal_chain",
            }
        )
    if timeline:
        return timeline

    section = _extract_named_section(content, ("timeline", "event context", "causal chain"))
    for idx, line in enumerate(_section_bullets(section)[:20], start=1):
        timeline.append(
            {
                "timestamp": f"T{idx}",
                "event": line,
                "component": "",
                "severity": "info",
                "source": "response",
            }
        )
    return timeline


def _json_safe_timeline_item(item: Any) -> Dict[str, Any]:
    if isinstance(item, dict):
        return {
            "timestamp": str(item.get("timestamp", item.get("time", ""))),
            "event": str(item.get("event", item.get("message", item))),
            "component": str(item.get("component", item.get("resource", ""))),
            "severity": str(item.get("severity", "info")),
            "source": str(item.get("source", "facts")),
        }
    return {
        "timestamp": "",
        "event": str(item),
        "component": "",
        "severity": "info",
        "source": "facts",
    }


def _extract_blast_radius(content: str, affected_entities: List[str], facts: Dict) -> Dict[str, Any]:
    blast = facts.get("blast_radius")
    if isinstance(blast, dict):
        return {
            "scope": str(blast.get("scope", "known")),
            "affected_entities": blast.get("affected_entities", affected_entities),
            "details": blast,
        }
    if blast:
        return {"scope": _clean_rca_text(str(blast)), "affected_entities": affected_entities}

    section = _extract_named_section(content, ("blast radius", "impact", "affected"))
    if section:
        return {
            "scope": _clean_rca_text(_first_meaningful_line(section)),
            "affected_entities": affected_entities,
        }

    if affected_entities:
        return {"scope": "Limited to identified affected entities.", "affected_entities": affected_entities}
    return {"scope": "Unknown from available evidence.", "affected_entities": []}


def _extract_recommended_fix(content: str, actions: List[ActionItem], facts: Dict) -> str:
    fix = facts.get("recommended_fix") or facts.get("recommendation")
    if fix:
        return _clean_rca_text(str(fix))

    section = _extract_named_section(
        content,
        (
            "recommended fix",
            "safest fix",
            "safe fix",
            "remediation",
            "fix",
            "recommended action",
        ),
    )
    if section:
        return _clean_rca_text(_first_meaningful_line(section))

    for action in actions:
        if action.dry_run_safe:
            return _action_as_fix(action)
    if actions:
        return _action_as_fix(actions[0])

    return "No safe automatic fix identified; inspect the evidence and apply the smallest reversible change."


def _extract_validation_commands(content: str, actions: List[ActionItem]) -> List[str]:
    section = _extract_named_section(content, ("validation", "validate", "verify", "health check"))
    commands = _commands_from_text(section)

    for action in actions:
        lower = action.command.lower()
        if any(token in lower for token in (" get ", " describe ", " logs ", "rollout status")):
            commands.append(action.command)

    if not commands:
        commands.extend(
            [
                "kubectl get pods -A",
                "kubectl get events -A --sort-by=.lastTimestamp",
            ]
        )
    return list(dict.fromkeys(commands))[:10]


def _extract_rollback_plan(content: str, actions: List[ActionItem]) -> str:
    section = _extract_named_section(content, ("rollback", "back out", "revert"))
    if section:
        return _clean_rca_text(_first_meaningful_line(section))

    inline = re.search(r"\broll\s*back\s+with\s+(.+?)(?:\.|\n|$)", content, re.IGNORECASE)
    if inline:
        return _clean_rca_text(inline.group(1))

    for action in actions:
        command = action.command.lower()
        if "helm upgrade" in command or "helm install" in command:
            return "Rollback the Helm release with `helm rollback <release> <revision>`."
        if any(token in command for token in ("kubectl apply", "kubectl patch", "kubectl set")):
            return "Rollback the owning workload with `kubectl rollout undo` or re-apply the last known-good manifest."

    return "No automatic rollback target identified; use the previous known-good manifest, image, or Helm release."


def _extract_prevention(content: str) -> str:
    section = _extract_named_section(content, ("prevention", "prevent", "next time", "hardening"))
    if section:
        return _clean_rca_text(_first_meaningful_line(section))
    return (
        "Add pre-deploy validation, alerting on early failure signals, resource/probe guardrails, "
        "and rollout health checks for this workload."
    )


def _evidence_from_section(content: str) -> List[Dict[str, Any]]:
    section = _extract_named_section(content, ("evidence", "proof", "signals"))
    refs = []
    for line in _section_bullets(section)[:10]:
        refs.append(
            {
                "source": EvidenceSource.DETERMINISTIC,
                "description": line,
                "freshness_seconds": 0.0,
                "confidence": 0.7,
            }
        )
    return refs


def _commands_from_text(text: str) -> List[str]:
    commands: List[str] = []
    for pattern in (_KUBECTL_PATTERN, _HELM_PATTERN, _ARGOCD_PATTERN):
        for match in pattern.finditer(text or ""):
            cmd = next((group for group in match.groups() if group), None)
            if cmd:
                commands.append(cmd.strip())
    return commands


def _action_as_fix(action: ActionItem) -> str:
    if action.description:
        return _clean_rca_text(f"{action.description}: `{action.command}`")
    return f"Review and run the lowest-risk action: `{action.command}`"


def _extract_named_section(content: str, headings: tuple[str, ...]) -> str:
    lines = content.splitlines()
    start = -1
    for idx, line in enumerate(lines):
        heading = _normalize_heading(line)
        if heading and any(target in heading for target in headings):
            inline = _inline_heading_value(line, headings)
            if inline:
                return inline
            start = idx + 1
            break

    if start < 0:
        return ""

    end = len(lines)
    for idx in range(start, len(lines)):
        if _looks_like_heading(lines[idx]):
            end = idx
            break
    return "\n".join(lines[start:end]).strip()


def _inline_heading_value(line: str, headings: tuple[str, ...]) -> str:
    clean = line.strip()
    clean = re.sub(r"^[#>\-*\d.\s]+", "", clean)
    clean = clean.replace("**", "").replace("__", "").strip()
    for target in headings:
        match = re.match(rf"(?i){re.escape(target)}\s*[:\-]\s*(.+)$", clean)
        if match:
            return match.group(1).strip()
    return ""


def _normalize_heading(line: str) -> str:
    clean = line.strip().lower()
    clean = re.sub(r"^[#>\-*\d.\s]+", "", clean)
    clean = clean.replace("**", "").replace("__", "").replace(":", "")
    clean = re.sub(r"[^a-z0-9 /_-]+", " ", clean)
    return re.sub(r"\s+", " ", clean).strip()


def _looks_like_heading(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith("#"):
        return True
    heading = _normalize_heading(stripped)
    known = (
        "summary",
        "severity",
        "root cause",
        "evidence",
        "timeline",
        "blast radius",
        "recommended",
        "validation",
        "rollback",
        "prevention",
    )
    return any(heading.startswith(item) for item in known)


def _section_bullets(section: str) -> List[str]:
    items = []
    for line in (section or "").splitlines():
        clean = _clean_rca_text(line)
        if clean:
            items.append(clean)
    return items


def _first_meaningful_line(text: str) -> str:
    for line in (text or "").splitlines():
        clean = _clean_rca_text(line)
        if clean:
            return clean
    return _clean_rca_text(text)


def _clean_rca_text(text: str) -> str:
    text = str(text or "").strip()
    text = re.sub(r"^[-*+]\s+", "", text)
    text = re.sub(r"^\d+[.)]\s+", "", text)
    text = text.replace("```", "").replace("`", "")
    text = text.replace("**", "").replace("__", "")
    text = re.sub(r"\s+", " ", text)
    return text.strip(" -:\t")[:700]


# ═══════════════════════════════════════════════════════════════════════════════
# Convenience: wrap analyze() with timing
# ═══════════════════════════════════════════════════════════════════════════════


def analyze_with_envelope(user_input: str) -> AIResponse:
    """Call agent.analyze() and wrap result in a structured envelope.

    This is the recommended entry point for API endpoints that want
    structured responses.
    """
    from agent import analyze
    from intent_router import detect_intent, route_intent

    # Detect intent for metadata
    intent_meta = detect_intent(user_input)
    intent = route_intent(intent_meta)

    # Time the analysis
    start = time.time()
    content = analyze(user_input)
    duration_ms = int((time.time() - start) * 1000)

    return build_response(
        content=content,
        intent=intent,
        intent_meta=intent_meta,
        duration_ms=duration_ms,
    )
