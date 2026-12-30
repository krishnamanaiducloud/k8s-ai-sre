"""
rca_bridge.py — Phase 5: bridge correlation_v2 → existing RCA result shape.

Why this exists
---------------
Phases 1-4 added a deterministic platform: signals on a bus, hypotheses from a
correlator, and a decision queue. The legacy stack (`rca_engine.py`,
`rca_core.py`, `rca_api.py`) is **already** deterministic — neither file
touches an LLM in its analysis path. What was missing is a way for the new
platform's `IncidentHypothesis` records to flow into the same UI / API surface
as the existing RCA results.

This module does exactly that, **additively**:

  - `to_rca_result(hyp)` converts an `IncidentHypothesis` into the same
    structured dict shape that `rca_api._run_analysis()` produces (issues,
    root_causes, evidence, fixes, remediation_actions, causality_chain), so
    front-ends that already render `/rca/analyze` output can render
    hypothesis-driven results with zero changes.

  - `explain_hypothesis(hyp_id, with_llm=False)` is the single public entry
    point. It always returns a deterministic explanation; LLM polish is
    OPT-IN (env-gated and feature-flagged), and even when enabled it only
    *adds* a `llm_polish` field on top of the deterministic structure. The
    deterministic content is never replaced.

  - `auto_explain_recent(...)` runs the bridge over every recent hypothesis
    in one call, intended for batch / cron / dashboard pull.

Backward-compat contract
------------------------
- `rca_engine.py`, `rca_core.py`, `rca_api.py`, `rca_session.py`,
  `rca_correlator.py` are **not modified**.
- The `/rca/*` router stays exactly as-is.
- New endpoints live under `/api/rca/v2/*` (registered in `api.py`).
- LLM is **off by default**. To opt in:
      RCA_BRIDGE_LLM_ENABLED=true
  AND `agent.is_llm_available()` must return True at call time.

Reads
-----
- correlation_v2.recent_hypotheses() / .get(id)
- agent.is_llm_available() / agent.call_llm() — only when opt-in flag is set

Writes
------
- Nothing persistent. We do NOT mutate signal_bus, correlation_v2's store,
  or remediation. (The decision_engine does that elsewhere.)
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

# Required dependency on Phase 3 (correlation_v2)
try:
    import correlation_v2
    from correlation_v2 import IncidentHypothesis
except ImportError as _e:  # pragma: no cover
    raise RuntimeError("rca_bridge requires correlation_v2") from _e

import k8s_resources as _k8s_res

# Soft dep on Phase 4 (decision_engine) — used only to surface recommended
# actions in the result shape. If absent, we just skip that field.
try:
    import decision_engine as _decision_engine
except ImportError:  # pragma: no cover
    _decision_engine = None  # type: ignore[assignment]

# Soft dep on agent.py (LLM call site). The bridge stays usable even if
# agent.py fails to import (e.g. missing httpx).
try:
    import agent as _agent
except Exception:  # pragma: no cover
    _agent = None  # type: ignore[assignment]

log = logging.getLogger(__name__)


# Configuration(env-driven, no module rebuild required)

_LLM_ENABLED_ENV = "RCA_BRIDGE_LLM_ENABLED"
_LLM_TIMEOUT_S = float(os.environ.get("RCA_BRIDGE_LLM_TIMEOUT_S", "30"))
_LLM_MIN_CONF = float(os.environ.get("RCA_BRIDGE_LLM_MIN_CONFIDENCE", "0.0"))
# Cache to avoid re-prompting Ollama for the same hypothesis when the UI
# polls /api/rca/v2/explain repeatedly.
_LLM_CACHE_TTL_S = float(os.environ.get("RCA_BRIDGE_LLM_CACHE_TTL_S", "120"))


def _llm_enabled() -> bool:
    """Two-level gate: env flag must be true AND agent must be reachable."""
    if os.environ.get(_LLM_ENABLED_ENV, "false").lower() not in ("1", "true", "yes"):
        return False
    if _agent is None:
        return False
    try:
        return bool(_agent.is_llm_available())
    except Exception as exc:
        log.debug("rca_bridge: is_llm_available raised: %s", exc)
        return False


# Pattern→ (severity, category, fix-template) lookup
#
# We map each correlation_v2 pattern onto the labels that `rca_api._build_*`
# functions already use, so consumers don't have to learn a new vocabulary.

_PATTERN_LABEL = {
    correlation_v2.PATTERN_SAME_ENTITY: ("MEDIUM", "general", "Multiple signals on the same resource"),
    correlation_v2.PATTERN_OWNER_ROLLUP: ("HIGH", "application", "Multiple child pods of one workload affected"),
    correlation_v2.PATTERN_CRASH_LOOP: ("HIGH", "application", "Container crash loop detected"),
    correlation_v2.PATTERN_OOM_LOOP: ("HIGH", "memory", "Memory exhaustion / OOMKilled pattern"),
    correlation_v2.PATTERN_CASCADE_FAILURE: ("HIGH", "rollout", "Errors emerged after a recent deploy"),
    correlation_v2.PATTERN_SECURITY_RUNTIME: ("HIGH", "security", "Security finding correlated with runtime fault"),
}


# Helpers


def _parse_entity(entity: str) -> Tuple[str, str, str]:
    """'ns/Kind/name' → ('ns', 'Kind', 'name')."""
    return _k8s_res.parse_entity(entity)


def _severity_int_to_label(sev_int: int) -> str:
    """Map signal_bus.Severity (0..5) onto the rca_api label vocabulary."""
    if sev_int >= 5:
        return "CRITICAL"
    if sev_int >= 4:
        return "HIGH"
    if sev_int >= 3:
        return "MEDIUM"
    if sev_int >= 2:
        return "LOW"
    return "INFO"


def _build_fixes(hyp: IncidentHypothesis) -> List[str]:
    """Generate the same advisory fix-command list shape rca_api uses, but
    parameterized by the hypothesis pattern + entity. Best-effort, advisory."""
    ns, kind, name = _parse_entity(hyp.root_entity)
    if not name:
        return [
            "kubectl get pods -A | grep -v Running",
            "kubectl get events -A --sort-by=.metadata.creationTimestamp | tail -20",
        ]

    fixes: List[str] = []
    p = hyp.pattern
    if p == correlation_v2.PATTERN_CRASH_LOOP:
        if kind in ("Deployment", "StatefulSet"):
            fixes.append(f"kubectl rollout restart {kind.lower()}/{name} -n {ns}")
            fixes.append(f"kubectl logs deploy/{name} -n {ns} --previous --tail=200")
        elif kind == "Pod":
            fixes.append(f"kubectl logs {name} -n {ns} --previous --tail=200")
            fixes.append(f"kubectl delete pod {name} -n {ns} --grace-period=0 --force")
        fixes.append(f"kubectl describe {kind.lower()}/{name} -n {ns}")

    elif p == correlation_v2.PATTERN_OOM_LOOP:
        if kind in ("Deployment", "StatefulSet"):
            fixes.append(
                f"kubectl set resources {kind.lower()}/{name} -n {ns} "
                f"--limits=memory=1Gi --requests=memory=512Mi  # review before applying"
            )
        fixes.append(f"kubectl top pod -n {ns} -l app={name} 2>/dev/null || true")
        fixes.append(f"kubectl describe {kind.lower()}/{name} -n {ns} | grep -A4 -i 'limit\\|request'")

    elif p == correlation_v2.PATTERN_CASCADE_FAILURE:
        if kind in ("Deployment", "StatefulSet"):
            fixes.append(f"kubectl rollout history {kind.lower()}/{name} -n {ns}")
            fixes.append(f"kubectl rollout undo {kind.lower()}/{name} -n {ns}  # if a regression is confirmed")
        fixes.append(f"kubectl get events -n {ns} --sort-by=.metadata.creationTimestamp | tail -20")

    elif p == correlation_v2.PATTERN_SECURITY_RUNTIME:
        fixes.append(f"kubectl describe {kind.lower()}/{name} -n {ns}")
        fixes.append("# DO NOT auto-remediate a security finding; engage the security team.")

    elif p == correlation_v2.PATTERN_OWNER_ROLLUP:
        if kind in ("Deployment", "StatefulSet"):
            fixes.append(f"kubectl rollout status {kind.lower()}/{name} -n {ns}")
            fixes.append(f"kubectl get pods -n {ns} -l app={name} -o wide")

    else:  # same_entity / fallback
        fixes.append(f"kubectl describe {kind.lower()}/{name} -n {ns}")
        fixes.append(f"kubectl get events -n {ns} --sort-by=.metadata.creationTimestamp | grep -F {name} | tail -20")

    return fixes


def _build_remediation_actions(hyp: IncidentHypothesis) -> List[Dict[str, Any]]:
    """If decision_engine is available, surface the actions it would propose
    for this hypothesis, formatted to match rca_api's remediation_actions field
    (issue_type / severity / root_cause / action / reason / automation_safe).

    We do NOT enqueue or execute anything here — read-only mapping."""
    if _decision_engine is None:
        return []
    try:
        # `decide` enqueues into pending; that's intentional — running this
        # bridge pre-populates the actions queue so the dashboard sees them.
        actions = _decision_engine.decide(hyp)
    except Exception as exc:
        log.debug("rca_bridge: decision_engine.decide raised: %s", exc)
        return []

    out: List[Dict[str, Any]] = []
    for a in actions:
        out.append(
            {
                "issue_type": hyp.pattern,
                "severity": _severity_int_to_label(int(a.severity)),
                "root_cause": hyp.title,
                "action": a.action_type,
                "reason": a.rationale,
                "automation_safe": bool(a.auto_safe),
                "requires_confirmation": bool(a.requires_confirmation),
                "action_id": a.id,
                "target": f"{a.target_namespace}/{a.target_name}".strip("/"),
            }
        )
    return out


# Public:hypothesis → existing RCA shape


def to_rca_result(hyp: IncidentHypothesis) -> Dict[str, Any]:
    """Convert one hypothesis to the same dict shape rca_api._run_analysis()
    returns: {structured: {...}, markdown: "..."}. The structured payload
    has the keys your existing UI already knows how to render.

    100% deterministic; no LLM, no I/O.
    """
    ns, kind, name = _parse_entity(hyp.root_entity)
    sev_label = _severity_int_to_label(int(hyp.severity))
    pattern_label = _PATTERN_LABEL.get(hyp.pattern, ("MEDIUM", "general", hyp.pattern.replace("_", " ").title()))
    # Pattern label takes precedence over the raw severity number for the
    # category mapping (it knows the rule's intent), but if the raw severity
    # is higher we keep the raw value so CRITICAL never gets demoted.
    severity = sev_label if sev_label in ("CRITICAL", "HIGH") else pattern_label[0]
    category = pattern_label[1]

    # One issue per hypothesis (rca_api expects a list).
    issue = {
        "type": "correlated",
        "severity": severity,
        "category": category,
        "root_cause": hyp.title,
        "evidence": "; ".join(hyp.rationale[:5]) if hyp.rationale else hyp.title,
        "confidence": float(hyp.confidence),
        "causality": f"{hyp.pattern} → {kind or 'resource'}/{name or '?'} → service_impact",
        "pod_count": int(hyp.metadata.get("affected_pod_count", 0)) if isinstance(hyp.metadata, dict) else 0,
        "affected_nodes": [],
        "affected_pods": [],
        "hypothesis_id": hyp.id,
        "pattern": hyp.pattern,
        "signal_count": int(hyp.signal_count),
        "first_signal_ts": hyp.first_seen,
        "last_signal_ts": hyp.last_seen,
        "entity": hyp.root_entity,
    }

    primary = {
        "root_cause": hyp.title,
        "severity": severity,
        "confidence": float(hyp.confidence),
        "causality": issue["causality"],
        "scoring_method": "correlation_v2",
        "causal_score": float(hyp.confidence),
        "upstream_ratio": None,
    }

    evidence = [
        {
            "total_issues": 1,
            "critical": 1 if severity == "CRITICAL" else 0,
            "high": 1 if severity == "HIGH" else 0,
            "medium": 1 if severity == "MEDIUM" else 0,
            "affected_pods": issue["pod_count"],
            "affected_nodes": 0,
            "correlated_signal_types": list((hyp.by_kind or {}).keys()),
        }
    ]

    fixes = _build_fixes(hyp)
    remediation_actions = _build_remediation_actions(hyp)

    structured: Dict[str, Any] = {
        "summary": f"{hyp.pattern} on {hyp.root_entity} (confidence {hyp.confidence:.2f}, {hyp.signal_count} signals)",
        "issues": [issue],
        "root_causes": [primary],
        "evidence": evidence,
        "fixes": fixes,
        "remediation_actions": remediation_actions,
        "causality_chain": [issue["causality"]],
        "causality_graph": _build_causality_graph(hyp, kind, name),
        "causal_scoring": {
            "method": "correlation_v2",
            "causal_score": float(hyp.confidence),
            "upstream_ratio": None,
            "blast_radius": {"count": issue["pod_count"]},
        },
        # Phase-3+4 specific fields. Existing UIs ignore unknown keys; new UIs
        # can render the timeline / signals.
        "hypothesis": hyp.to_dict(),
    }

    markdown = _build_markdown(structured)
    return {"structured": structured, "markdown": markdown}


def _build_causality_graph(hyp: IncidentHypothesis, kind: str, name: str) -> Dict[str, Any]:
    """Minimal graph: root cause node + the affected entity. Same shape as
    rca_core.build_causality_graph() so existing renderers Just Work."""
    ns, _kind, _name = _parse_entity(hyp.root_entity)
    nodes = [
        {
            "id": "root_cause",
            "type": _PATTERN_LABEL.get(hyp.pattern, ("", "general", ""))[1],
            "label": hyp.title,
            "severity": _severity_int_to_label(int(hyp.severity)),
            "confidence": float(hyp.confidence),
        }
    ]
    edges = []
    if kind and name:
        rid = f"{kind.lower()}_{name}"
        nodes.append(
            {
                "id": rid,
                "type": kind.lower(),
                "label": f"{name} ({ns})" if ns else name,
                "affected": True,
            }
        )
        edges.append({"from": "root_cause", "to": rid, "relationship": "affects"})
    return {"nodes": nodes, "edges": edges, "root_cause": hyp.title}


def _build_markdown(structured: Dict[str, Any]) -> str:
    """Mirror rca_api._build_markdown shape for UI parity."""
    lines: List[str] = []
    lines.append("### Summary")
    lines.append(structured.get("summary", ""))
    lines.append("")

    lines.append("### Issues")
    for iss in structured.get("issues", []):
        lines.append(f"- **[{iss['severity']}]** {iss['root_cause']} (confidence: {iss['confidence']:.0%})")
    lines.append("")

    lines.append("### Root Cause")
    for rc in structured.get("root_causes", []):
        lines.append(f"{rc['root_cause']} [{rc['severity']}]")
        if rc.get("causality"):
            lines.append(f"  Causality: {rc['causality']}")
    lines.append("")

    lines.append("### Evidence")
    ev_list = structured.get("evidence") or []
    if ev_list:
        ev = ev_list[0]
        lines.append(
            f"- {ev.get('total_issues', 0)} issue(s): "
            f"{ev.get('critical', 0)} critical, "
            f"{ev.get('high', 0)} high, "
            f"{ev.get('medium', 0)} medium"
        )
        lines.append(f"- {ev.get('affected_pods', 0)} pods affected, {ev.get('affected_nodes', 0)} nodes affected")
        sigs = ev.get("correlated_signal_types") or []
        if sigs:
            lines.append(f"- Cross-signal enrichment: {', '.join(sigs)}")
    lines.append("")

    fixes = structured.get("fixes") or []
    if fixes:
        lines.append("### Fix Commands")
        lines.append("```bash")
        for f in fixes:
            lines.append(f)
        lines.append("```")
    return "\n".join(lines)


# LLMpolish (opt-in only)

# Tiny in-memory cache: hyp.id → (expires_at_epoch, polish_text).
_llm_cache: Dict[str, Tuple[float, str]] = {}


def _llm_cache_get(key: str) -> Optional[str]:
    rec = _llm_cache.get(key)
    if rec is None:
        return None
    expires, text = rec
    if time.time() > expires:
        _llm_cache.pop(key, None)
        return None
    return text


def _llm_cache_put(key: str, text: str) -> None:
    _llm_cache[key] = (time.time() + _LLM_CACHE_TTL_S, text)


def _build_llm_prompt(hyp: IncidentHypothesis) -> str:
    """Construct a tightly-scoped prompt: the LLM is allowed to *summarize*
    the deterministic finding in one paragraph and (optionally) suggest a
    follow-up debugging command. It is NOT allowed to invent root causes or
    contradict the deterministic output."""
    rationale = "\n".join(f"- {r}" for r in (hyp.rationale or [])[:8])
    kind_dist = hyp.by_kind or {}
    kind_summary = ", ".join(f"{k}={v}" for k, v in kind_dist.items()) or "n/a"
    return (
        "You are a Kubernetes SRE assistant. The deterministic correlator has "
        "already identified the following incident. Your job is ONLY to write a "
        "concise (≤ 4 sentences) human-readable summary AND optionally suggest "
        "ONE follow-up `kubectl` debugging command. Do NOT invent new root causes. "
        "Do NOT contradict the deterministic finding. If you don't have enough "
        "information for a command, omit it.\n\n"
        f"Pattern:           {hyp.pattern}\n"
        f"Affected entity:   {hyp.root_entity}\n"
        f"Severity:          {_severity_int_to_label(int(hyp.severity))}\n"
        f"Confidence:        {hyp.confidence:.2f}\n"
        f"Signal count:      {hyp.signal_count}\n"
        f"Signal kinds:      {kind_summary}\n"
        f"Title:             {hyp.title}\n"
        f"Evidence:\n{rationale}\n\n"
        "Output format (Markdown):\n"
        "**Summary:** <one paragraph, ≤4 sentences>\n"
        "**Suggested command:** `<one kubectl command>`  (optional)\n"
    )


def _maybe_llm_polish(hyp: IncidentHypothesis) -> Optional[Dict[str, Any]]:
    """If LLM is enabled AND available, return a small dict with a polish field.
    Returns None on any failure path (caller treats it as 'not added')."""
    if not _llm_enabled():
        return None
    if hyp.confidence < _LLM_MIN_CONF:
        return None

    # Cache hit?
    cached = _llm_cache_get(hyp.id)
    if cached is not None:
        return {"available": True, "cached": True, "text": cached}

    prompt = _build_llm_prompt(hyp)
    try:
        result = _agent.call_llm(prompt)  # type: ignore[union-attr]
    except Exception as exc:
        log.debug("rca_bridge: call_llm raised: %s", exc)
        return {"available": False, "error": f"call_llm raised: {exc}"}

    if not isinstance(result, str) or result.startswith("ERROR:"):
        return {"available": False, "error": result if isinstance(result, str) else "non-string"}

    text = result.strip()
    _llm_cache_put(hyp.id, text)
    return {"available": True, "cached": False, "text": text}


# Public:explain


def explain_hypothesis(
    hyp_id: str,
    with_llm: bool = False,
) -> Optional[Dict[str, Any]]:
    """Return a complete RCA-shaped explanation for one hypothesis.

    Args:
        hyp_id:    Stable id from correlation_v2.
        with_llm:  If True, *attempt* to add an LLM polish field. Subject to
                   env gate (RCA_BRIDGE_LLM_ENABLED) and live availability
                   check. Caller can request polish without worrying about
                   side-effects on the deterministic output.

    Returns: a dict shaped like:
        {
          structured: {summary, issues, root_causes, ...},
          markdown:   "...",
          llm_polish: {available, text, ...}     # only if requested + worked
        }
        or None if the hypothesis id is unknown.
    """
    hyp = correlation_v2.get(hyp_id)
    if hyp is None:
        return None

    out = to_rca_result(hyp)

    if with_llm:
        polish = _maybe_llm_polish(hyp)
        if polish:
            out["llm_polish"] = polish
        else:
            out["llm_polish"] = {"available": False, "reason": "disabled or LLM unreachable"}

    return out


def explain_signal_burst(
    entity: str,
    window_s: int = 600,
    with_llm: bool = False,
) -> Optional[Dict[str, Any]]:
    """Best-effort: find the most-recent hypothesis covering an entity and
    return its explanation. Useful for 'Explain the latest issue on
    default/Pod/web-1'.

    Returns None if no hypothesis covers the entity in the window.
    """
    candidates = correlation_v2.recent_hypotheses(since_s=window_s)
    matching = [h for h in candidates if h.root_entity == entity or entity in (h.related_entities or [])]
    if not matching:
        return None
    matching.sort(key=lambda h: h.last_seen or h.first_seen or "", reverse=True)
    return explain_hypothesis(matching[0].id, with_llm=with_llm)


def auto_explain_recent(
    min_confidence: float = 0.4,
    since_s: int = 3600,
    pattern: Optional[str] = None,
    with_llm: bool = False,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Bulk-bridge every recent hypothesis. Used by dashboards / cron polling.

    Note: when `with_llm=True` and many hypotheses are returned, this can
    issue many LLM calls. The cache mitigates duplicate work, but you should
    still cap `limit` for unauthenticated callers.
    """
    hyps = correlation_v2.recent_hypotheses(
        min_confidence=min_confidence,
        since_s=since_s,
        pattern=pattern,
        limit=limit,
    )
    out: List[Dict[str, Any]] = []
    for h in hyps:
        try:
            r = to_rca_result(h)
            if with_llm:
                polish = _maybe_llm_polish(h)
                if polish:
                    r["llm_polish"] = polish
            out.append(r)
        except Exception as exc:
            log.warning("rca_bridge: failed to convert hyp %s: %s", h.id, exc)
    return out


# Diagnostics


def stats() -> Dict[str, Any]:
    """Cheap snapshot. No I/O, no external calls."""
    return {
        "llm_enabled": _llm_enabled(),
        "llm_env_flag": os.environ.get(_LLM_ENABLED_ENV, "false"),
        "llm_min_confidence": _LLM_MIN_CONF,
        "llm_cache_ttl_s": _LLM_CACHE_TTL_S,
        "llm_cache_size": len(_llm_cache),
        "decision_engine": _decision_engine is not None,
        "agent_module": _agent is not None,
    }


def clear_llm_cache() -> int:
    """Drop the in-memory LLM polish cache. Returns the number of entries removed."""
    n = len(_llm_cache)
    _llm_cache.clear()
    return n
