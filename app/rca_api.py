"""
rca_api.py — Unified analysis + signal correlation endpo    input_        @field_validator("diagnostics")
    @classmethod
    def diagnostics_must_be_dict_with_keys(cls, v: Dict) -> Dict:
        _validate_diagnostics_shape(v)
        return v


class EditMessageRequest(BaseModel):validator("diagnostics")
    @classmethod
    def diagnostics_must_be_dict_with_keys(cls, v: Dict) -> Dict:
        _validate_diagnostics_shape(v)
        return v: Literal["diagnostics"]
    diagnostics: Dict[str, Any]
    extracted_facts: Optional[Dict[str, Any]] = None

    @field_validator("diagnostics")
    @classmethod
    def diagnostics_must_be_dict_with_keys(cls, v: Dict) -> Dict:

Single paradigm: deterministic, structured, validated.
Replaces all legacy /api/chat endpoints.

Uses the unified SessionStore — no parallel ChatHistory.
"""

import logging
import time
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from rca_core import (
    compute_deterministic_rca as _compute_rca,
    select_primary_root_cause as _select_primary,
    build_causality_graph as _build_graph,
)
from rca_engine import derive_remediation_action as _derive_remediation
from rca_session import (
    get_store,
    SessionStore,
    MessageRole,
    ContentType,
    SignalType,
)

logger = logging.getLogger("rca_api")

router = APIRouter(prefix="/rca", tags=["rca"])

_KNOWN_DIAG_KEYS = {"pods", "nodes", "events", "services", "pvc_pending"}


def _validate_diagnostics_shape(v: Dict) -> None:
    """Shared validation — rejects non-dict, empty, missing keys, and non-dict list items."""
    if not isinstance(v, dict):
        raise ValueError("diagnostics must be a dict")
    if not v:
        raise ValueError("diagnostics must not be empty")
    if not any(k in v for k in _KNOWN_DIAG_KEYS):
        raise ValueError(f"diagnostics must contain at least one of: {', '.join(sorted(_KNOWN_DIAG_KEYS))}")
    for key in ("pods", "nodes", "events", "services"):
        items = v.get(key)
        if items is not None:
            if not isinstance(items, list):
                raise ValueError(f"diagnostics.{key} must be a list")
            for i, item in enumerate(items):
                if not isinstance(item, dict):
                    raise ValueError(f"diagnostics.{key}[{i}] must be a dict, got {type(item).__name__}")


# Request/ Response Models


class CreateSessionResponse(BaseModel):
    session_id: str


class DiagnosticsPayload(BaseModel):
    """Strict input contract. No free-form text + diagnostics mixing."""

    session_id: str
    input_type: str = Field(..., pattern="^diagnostics$")
    diagnostics: Dict[str, Any]
    extracted_facts: Optional[Dict[str, Any]] = None

    @field_validator("diagnostics")
    def diagnostics_must_be_dict_with_keys(cls, v):
        _validate_diagnostics_shape(v)
        return v


class EditMessageRequest(BaseModel):
    model_config = {"extra": "forbid"}

    message_id: str
    diagnostics: Dict[str, Any]
    extracted_facts: Optional[Dict[str, Any]] = None

    @field_validator("diagnostics")
    def diagnostics_must_be_dict_with_keys(cls, v):
        _validate_diagnostics_shape(v)
        return v


class AddSignalRequest(BaseModel):
    """Add an observability signal to the session for cross-correlation."""

    signal_type: str = Field(..., pattern="^(metrics|logs|traces|synthetic|events)$")
    source: str
    data: Dict[str, Any]
    correlated_message_id: Optional[str] = None

    @field_validator("data")
    def data_must_be_dict(cls, v):
        if not isinstance(v, dict):
            raise ValueError("data must be a dict")
        if not v:
            raise ValueError("data must not be empty")
        return v


class MessageOut(BaseModel):
    message_id: str
    role: str
    content_type: str
    content: Dict[str, Any]
    structured: Optional[Dict[str, Any]] = None
    ts: float
    edited: bool


class AnalyzeResponse(BaseModel):
    session_id: str
    message_id: str
    structured: Dict[str, Any]
    markdown: str
    messages_count: int
    correlated_signals: int


class SessionMessagesResponse(BaseModel):
    session_id: str
    messages: List[MessageOut]


class SessionContextResponse(BaseModel):
    session_id: str
    messages: List[MessageOut]
    signals: List[Dict[str, Any]]
    timeline: List[Dict[str, Any]]
    correlations: Dict[str, List[str]]


class SignalResponse(BaseModel):
    signal_id: str
    session_id: str


# Helpers


def _validate_session(store: SessionStore, session_id: str) -> None:
    if not store.exists(session_id):
        raise HTTPException(status_code=404, detail="Session not found")


def _run_analysis(
    diagnostics: Dict[str, Any], extracted_facts: Optional[Dict[str, Any]], session_signals: Optional[List[Dict]] = None
) -> Dict[str, Any]:
    """
    Run deterministic RCA on structured diagnostics.
    Optionally enriches with session signals for cross-correlation.

    Returns {"structured": {...}, "markdown": "..."}
    NO string concatenation. NO LLM. Passes dicts directly to analyzer.
    """
    # Build facts structure matching what compute_deterministic_rca expects
    facts: Dict[str, Any] = {}

    pods = diagnostics.get("pods", [])
    nodes = diagnostics.get("nodes", [])
    events = diagnostics.get("events", [])
    services = diagnostics.get("services", [])

    # Pod facts — map to analyzer schema
    failing_pods = []
    for p in pods:
        if isinstance(p, dict):
            failing_pods.append(
                {
                    "pod": p.get("name", ""),
                    "namespace": p.get("namespace", ""),
                    "status": p.get("status", ""),
                    "restarts": p.get("restarts", 0),
                    "reason": p.get("reason", ""),
                    "node": p.get("node", ""),
                }
            )
    facts["pods"] = {"failing_pods": failing_pods}

    # Node facts
    not_ready_nodes = []
    node_list = []
    for n in nodes:
        if isinstance(n, dict):
            name = n.get("name", "")
            status = n.get("status", "Ready")
            node_list.append(name)
            if status != "Ready":
                not_ready_nodes.append(name)
    facts["nodes"] = {"not_ready_nodes": not_ready_nodes, "node_list": node_list}

    # Storage facts
    facts["storage"] = {
        "disk_pressure_nodes": [n.get("name", "") for n in nodes if isinstance(n, dict) and n.get("disk_pressure")],
        "pvc_pending": diagnostics.get("pvc_pending", []),
        "evicted_pods": [p.get("name", "") for p in pods if isinstance(p, dict) and p.get("reason") == "Evicted"],
    }

    # Event facts
    warning_events = []
    for ev in events:
        if isinstance(ev, dict) and ev.get("type", "").lower() == "warning":
            warning_events.append(ev)
    facts["events"] = warning_events

    # Service facts
    no_endpoint_services = []
    for svc in services:
        if isinstance(svc, dict) and svc.get("endpoints", -1) == 0:
            no_endpoint_services.append(svc)
    facts["services"] = {"no_endpoint_services": no_endpoint_services}

    # Deployment correlation from extracted_facts
    if extracted_facts:
        facts["deployment_correlation"] = extracted_facts.get("deployment_correlation", {})
        facts["extracted_facts"] = extracted_facts

    # Cross-signal enrichment from session signals
    signal_summary = {}
    if session_signals:
        for sig in session_signals:
            st = sig.get("signal_type", "")
            if st not in signal_summary:
                signal_summary[st] = []
            signal_summary[st].append(sig.get("data", {}))
        facts["correlated_signals"] = signal_summary

    # Run deterministic RCA — structured dicts only
    deterministic_rca = _compute_rca(facts)
    primary_rc = _select_primary(deterministic_rca)
    causality_graph = _build_graph(facts, deterministic_rca)

    all_issues = deterministic_rca.get("all_issues", [])

    # Derive remediation actions (same logic as enrich_facts_with_rca)
    remediation_actions = []
    for issue in all_issues:
        affected = issue.get("affected_pods", [])
        action = _derive_remediation(
            {
                "deterministic_rca": issue.get("root_cause", ""),
                "rca_confidence": issue.get("confidence", 0.0),
                "pod": affected[0].get("pod", "unknown") if affected else "unknown",
                "namespace": affected[0].get("namespace", "unknown") if affected else "unknown",
                "memory_usage": None,
            }
        )
        remediation_actions.append(
            {
                "issue_type": issue.get("type"),
                "severity": issue.get("severity"),
                "root_cause": issue.get("root_cause"),
                "action": action["action"],
                "reason": action["reason"],
                "automation_safe": action["automation_safe"],
            }
        )

    # Build structured output
    structured_issues = []
    for iss in all_issues:
        structured_issues.append(
            {
                "type": iss.get("type", ""),
                "severity": iss.get("severity", ""),
                "category": iss.get("category", ""),
                "root_cause": iss.get("root_cause", ""),
                "evidence": iss.get("evidence", ""),
                "confidence": iss.get("confidence", 0.0),
                "causality": iss.get("causality", ""),
                "pod_count": iss.get("pod_count", 0),
                "affected_nodes": iss.get("affected_nodes", []),
            }
        )

    structured_root_causes = []
    if primary_rc and primary_rc.get("root_cause") != "No issues detected":
        structured_root_causes.append(
            {
                "root_cause": primary_rc.get("root_cause", ""),
                "severity": primary_rc.get("severity", ""),
                "confidence": primary_rc.get("confidence", 0.0),
                "causality": primary_rc.get("causality", ""),
            }
        )

    evidence_list = []
    evidence_summary = deterministic_rca.get("evidence_summary", {})
    if evidence_summary:
        evidence_list.append(
            {
                "total_issues": evidence_summary.get("total_issues", 0),
                "critical": evidence_summary.get("critical_issues", 0),
                "high": evidence_summary.get("high_issues", 0),
                "medium": evidence_summary.get("medium_issues", 0),
                "affected_pods": evidence_summary.get("affected_pods_total", 0),
                "affected_nodes": evidence_summary.get("affected_nodes_total", 0),
                "correlated_signal_types": list(signal_summary.keys()),
            }
        )

    # Build fix commands
    fixes = _build_fix_commands(all_issues)

    # Summary text
    if not all_issues:
        summary_text = "No issues detected in provided diagnostics."
    else:
        primary_text = primary_rc.get("root_cause", "Unknown")
        count = len(all_issues)
        summary_text = f"{count} issue(s) detected. Primary: {primary_text} [{primary_rc.get('severity', 'UNKNOWN')}]"
        if signal_summary:
            summary_text += f" (enriched with {len(signal_summary)} signal type(s))"

    structured = {
        "summary": summary_text,
        "issues": structured_issues,
        "root_causes": structured_root_causes,
        "evidence": evidence_list,
        "fixes": fixes,
        "remediation_actions": remediation_actions,
        "causality_chain": deterministic_rca.get("causality_chain", []),
        "causality_graph": causality_graph,
        "causal_scoring": {
            "method": primary_rc.get("scoring_method", "pattern"),
            "causal_score": primary_rc.get("causal_score"),
            "upstream_ratio": primary_rc.get("upstream_ratio"),
            "blast_radius": deterministic_rca.get("blast_radius", {}),
        },
    }

    # Build markdown (display only — UI must NOT parse this for logic)
    markdown = _build_markdown(structured)

    return {"structured": structured, "markdown": markdown}


def _infer_deployment_name(pod_name: str) -> str:
    """
    Best-effort deployment name from pod name.
    Handles: deploy-hash-hash, deploy-name-hash-hash, statefulset-N.
    NOT guaranteed correct — fix commands are advisory.
    """
    if not pod_name:
        return "DEPLOYMENT"
    parts = pod_name.rsplit("-", 2)
    # Standard ReplicaSet pattern: at least 3 segments, last 2 are hashes
    if len(parts) >= 3 and len(parts[-1]) >= 4 and len(parts[-2]) >= 4:
        return parts[0]
    # StatefulSet pattern: name-N
    parts2 = pod_name.rsplit("-", 1)
    if len(parts2) == 2 and parts2[-1].isdigit():
        return parts2[0]
    return pod_name


def _build_fix_commands(all_issues: List[Dict]) -> List[str]:
    """Build deterministic fix commands from issues."""
    fixes = []
    for iss in all_issues:
        category = iss.get("category", "")
        affected_pods = iss.get("affected_pods", [])

        if category == "memory" and affected_pods:
            pod = affected_pods[0]
            ns = pod.get("namespace", "default")
            deploy = _infer_deployment_name(pod.get("pod", ""))
            fixes.append(
                f"kubectl set resources deployment/{deploy} -n {ns} --limits=memory=512Mi --requests=memory=256Mi"
            )
        elif category == "application" and affected_pods:
            pod = affected_pods[0]
            ns = pod.get("namespace", "default")
            deploy = _infer_deployment_name(pod.get("pod", ""))
            fixes.append(f"kubectl rollout restart deployment/{deploy} -n {ns}")
            fixes.append(f"kubectl logs {pod.get('pod', 'POD')} -n {ns} --previous")
        elif category == "image" and affected_pods:
            pod = affected_pods[0]
            ns = pod.get("namespace", "default")
            fixes.append(f"kubectl describe pod {pod.get('pod', 'POD')} -n {ns}")
        elif category == "node":
            for node_name in iss.get("affected_nodes", []):
                fixes.append(f"kubectl describe node {node_name}")
                fixes.append(f"kubectl get pods --field-selector spec.nodeName={node_name} -A")
        elif category == "storage":
            fixes.append("kubectl get pvc -A | grep Pending")
            fixes.append("kubectl describe pv")
        elif category == "scheduling" and affected_pods:
            pod = affected_pods[0]
            ns = pod.get("namespace", "default")
            fixes.append(f"kubectl describe pod {pod.get('pod', 'POD')} -n {ns}")
            fixes.append("kubectl describe nodes | grep -A5 Allocatable")
        elif category == "eviction":
            fixes.append("kubectl get pods -A --field-selector status.reason=Evicted")
            fixes.append("kubectl describe nodes | grep -A3 Conditions")

    if not fixes:
        fixes.append("kubectl get pods -A | grep -v Running")
        fixes.append("kubectl get events -A --sort-by=.metadata.creationTimestamp | tail -20")
    return fixes


def _build_markdown(structured: Dict) -> str:
    """Build display markdown from structured data. UI should NOT parse this."""
    lines = []
    lines.append("### Summary")
    lines.append(structured.get("summary", ""))
    lines.append("")

    lines.append("### Issues")
    issues = structured.get("issues", [])
    if issues:
        for iss in issues:
            lines.append(f"- **[{iss['severity']}]** {iss['root_cause']} (confidence: {iss['confidence']:.0%})")
    else:
        lines.append("- None")
    lines.append("")

    lines.append("### Root Cause")
    rcs = structured.get("root_causes", [])
    if rcs:
        for rc in rcs:
            lines.append(f"{rc['root_cause']} [{rc['severity']}]")
            if rc.get("causality"):
                lines.append(f"  Causality: {rc['causality']}")
        scoring = structured.get("causal_scoring", {})
        if scoring.get("method") == "causal_graph":
            lines.append(
                f"  Scoring: causal graph (score={scoring.get('causal_score', 0):.4f}, upstream_ratio={scoring.get('upstream_ratio', 0):.3f})"
            )
            blast = scoring.get("blast_radius", {})
            if blast.get("count"):
                lines.append(f"  Blast radius: {blast['count']} affected resources")
    else:
        lines.append("No issues detected")
    lines.append("")

    lines.append("### Evidence")
    evidence = structured.get("evidence", [])
    if evidence:
        ev = evidence[0]
        lines.append(
            f"- {ev['total_issues']} issues: {ev['critical']} critical, {ev['high']} high, {ev['medium']} medium"
        )
        lines.append(f"- {ev['affected_pods']} pods affected, {ev['affected_nodes']} nodes affected")
        if ev.get("correlated_signal_types"):
            lines.append(f"- Cross-signal enrichment: {', '.join(ev['correlated_signal_types'])}")
    else:
        lines.append("- All provided data indicates healthy state")
    lines.append("")

    lines.append("### Fix Commands")
    fixes = structured.get("fixes", [])
    if fixes:
        lines.append("```bash")
        for f in fixes:
            lines.append(f)
        lines.append("```")

    return "\n".join(lines)


# Endpoints


@router.post("/session", response_model=CreateSessionResponse)
async def create_session():
    """Create a new analysis session."""
    store = get_store()
    sid = store.create_session()
    return CreateSessionResponse(session_id=sid)


@router.get("/session/{session_id}/messages", response_model=SessionMessagesResponse)
async def get_session_messages(session_id: str):
    """Fetch all messages. SINGLE SOURCE OF TRUTH — UI always calls this after mutations."""
    store = get_store()
    _validate_session(store, session_id)
    msgs = store.get_messages(session_id)
    return SessionMessagesResponse(
        session_id=session_id,
        messages=[MessageOut(**m) for m in msgs],
    )


@router.get("/session/{session_id}/context", response_model=SessionContextResponse)
async def get_session_context(session_id: str):
    """Fetch full session context: messages + signals + timeline + correlations."""
    store = get_store()
    _validate_session(store, session_id)
    ctx = store.get_context(session_id).to_dict()
    return SessionContextResponse(
        session_id=session_id,
        messages=[MessageOut(**m) for m in ctx["messages"]],
        signals=ctx["signals"],
        timeline=ctx["timeline"],
        correlations=ctx["correlations"],
    )


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_diagnostics(req: DiagnosticsPayload):
    """
    Submit structured diagnostics for deterministic RCA.
    Auto-enriches with any session signals for cross-correlation.
    """
    store = get_store()
    _validate_session(store, req.session_id)

    # Store user message — typed, not stringified
    user_content = {
        "input_type": req.input_type,
        "diagnostics": req.diagnostics,
        "extracted_facts": req.extracted_facts,
    }
    store.add_message(
        req.session_id,
        MessageRole.USER,
        ContentType.DIAGNOSTICS,
        user_content,
    )

    # Gather session signals for cross-correlation
    session_signals = store.get_signals(req.session_id)

    # Run deterministic analysis
    try:
        result = _run_analysis(req.diagnostics, req.extracted_facts, session_signals)
    except Exception as e:
        logger.exception("Analysis failed")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    # Store assistant response — typed with structured data
    asst_msg_id = store.add_message(
        req.session_id,
        MessageRole.ASSISTANT,
        ContentType.RCA_RESULT,
        {"markdown": result["markdown"]},
        structured=result["structured"],
    )

    # Record timeline event
    summary = result["structured"].get("summary", "")
    store.add_timeline_event(
        req.session_id,
        "rca_analysis",
        summary,
        severity="CRITICAL" if "CRITICAL" in summary else "INFO",
        related_ids=[asst_msg_id],
    )

    msgs = store.get_messages(req.session_id)

    return AnalyzeResponse(
        session_id=req.session_id,
        message_id=asst_msg_id,
        structured=result["structured"],
        markdown=result["markdown"],
        messages_count=len(msgs),
        correlated_signals=len(session_signals),
    )


@router.patch("/session/{session_id}/edit", response_model=AnalyzeResponse)
async def edit_and_reanalyze(session_id: str, req: EditMessageRequest):
    """Edit a user message, truncate after, re-run analysis. UI must re-fetch."""
    store = get_store()
    _validate_session(store, session_id)

    new_content = {
        "input_type": "diagnostics",
        "diagnostics": req.diagnostics,
        "extracted_facts": req.extracted_facts,
    }
    ok = store.edit_message(session_id, req.message_id, new_content)
    if not ok:
        raise HTTPException(status_code=404, detail="Message not found or not editable")

    session_signals = store.get_signals(session_id)

    try:
        result = _run_analysis(req.diagnostics, req.extracted_facts, session_signals)
    except Exception as e:
        logger.exception("Re-analysis failed")
        raise HTTPException(status_code=500, detail=f"Re-analysis failed: {str(e)}")

    asst_msg_id = store.add_message(
        session_id,
        MessageRole.ASSISTANT,
        ContentType.RCA_RESULT,
        {"markdown": result["markdown"]},
        structured=result["structured"],
    )

    store.add_timeline_event(
        session_id,
        "rca_reanalysis",
        "Edit + re-analyze",
        related_ids=[req.message_id, asst_msg_id],
    )

    msgs = store.get_messages(session_id)

    return AnalyzeResponse(
        session_id=session_id,
        message_id=asst_msg_id,
        structured=result["structured"],
        markdown=result["markdown"],
        messages_count=len(msgs),
        correlated_signals=len(session_signals),
    )


@router.post("/session/{session_id}/signal", response_model=SignalResponse)
async def add_signal(session_id: str, req: AddSignalRequest):
    """
    Add an observability signal to the session.
    Signals are auto-correlated with subsequent RCA analyses.
    """
    store = get_store()
    _validate_session(store, session_id)

    sig_type = SignalType(req.signal_type)
    sig_id = store.add_signal(
        session_id,
        sig_type,
        req.source,
        req.data,
        req.correlated_message_id,
    )

    store.add_timeline_event(
        session_id,
        f"signal_{req.signal_type}",
        f"Signal from {req.source}",
        related_ids=[sig_id],
    )

    return SignalResponse(signal_id=sig_id, session_id=session_id)


@router.get("/session/{session_id}/signals")
async def get_signals(session_id: str, signal_type: Optional[str] = None):
    """Fetch signals, optionally filtered by type."""
    store = get_store()
    _validate_session(store, session_id)
    st = SignalType(signal_type) if signal_type else None
    return {"session_id": session_id, "signals": store.get_signals(session_id, st)}


@router.get("/session/{session_id}/timeline")
async def get_timeline(session_id: str):
    """Fetch session timeline."""
    store = get_store()
    _validate_session(store, session_id)
    return {"session_id": session_id, "timeline": store.get_timeline(session_id)}
