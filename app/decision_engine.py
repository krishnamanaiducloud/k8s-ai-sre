"""
decision_engine.py — Deterministic action mapping (Phase 4).

Translates `IncidentHypothesis` records produced by `correlation_v2` into
`RecommendedAction` records that operators (or automation) can execute.
**LLM-free.** Every action is the output of a fixed rule with a written
rationale; an engineer can read the source and predict the output.

How it works
------------
1.  For each hypothesis (or a single one passed in), run the rule pipeline.
2.  Each rule that fires emits zero or more `RecommendedAction` records,
    each tagged with `auto_safe`, `requires_confirmation`, and a rationale.
3.  Actions are stored in-memory; operators read the queue via API.
4.  When `execute()` is called, we delegate to the existing `remediation.py`
    executor, which already enforces dry-run, cooldowns, circuit-breakers,
    namespace whitelisting, and writes an audit log to SQLite.
5.  After execution, we emit an `AUDIT` signal back onto `signal_bus` so
    downstream observers (correlator, dashboards, persistence sinks) see
    the action as part of the timeline.

Backward-compat
---------------
- `remediation.py` is the single executor. We do NOT reimplement kubectl
  invocation here; we map (action_type, target) → arguments and call into
  `remediation.execute()`. All its safety gates (dry-run, cooldown,
  circuit-breaker, namespace whitelist) apply unchanged.
- Existing endpoints / modules are untouched. `decision_engine` is purely
  additive: nothing references it unless explicitly wired in.

Action vocabulary
-----------------
- `restart_deployment` — `kubectl rollout restart deployment/<name>`
- `scale_deployment`   — `kubectl scale deployment/<name> --replicas=N`
- `kill_pod`           — force-delete pod; controller recreates
- `cordon_node`        — mark a node unschedulable
- `uncordon_node`      — re-enable scheduling
- `page`               — emit a high-severity AUDIT signal (intended to be
                          consumed by an alerting integration, e.g. an
                          Alertmanager forwarder or PagerDuty webhook)
- `runbook`            — invoke a named runbook via runbook_executor (if available)
- `investigate`        — annotate the hypothesis as needing human review;
                          no remediation. The default for low-confidence cases.
- `noop`               — explicit "do nothing"; recorded for audit trail.

Public API
----------
    import decision_engine
    from correlation_v2 import IncidentHypothesis

    # Decide what to do about a hypothesis
    actions = decision_engine.decide(hyp)

    # Bulk: decide for all current hypotheses on the queue
    actions = decision_engine.decide_all(min_confidence=0.4)

    # Read pending actions
    pending = decision_engine.list_pending()
    one     = decision_engine.get(action_id)

    # Execute (with confirmation for destructive ops)
    result = decision_engine.execute(action_id, confirm=True)

    # History / observability
    history = decision_engine.history(limit=50)
    stats   = decision_engine.stats()
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

# Hard deps — Phase 2/3 modules. We refuse to load without them so the
# operator gets a clean error rather than mysterious empty results.
try:
    import signal_bus
    from signal_bus import Severity, Kind, normalize_entity
except ImportError as _e:  # pragma: no cover
    raise RuntimeError("decision_engine requires signal_bus") from _e

import k8s_resources as _k8s_res

try:
    import correlation_v2
    from correlation_v2 import IncidentHypothesis
except ImportError as _e:  # pragma: no cover
    raise RuntimeError("decision_engine requires correlation_v2") from _e

# Soft dep — remediation provides the actual kubectl executor with all the
# safety gates. We can still produce recommendations without it (page,
# runbook, investigate, noop), and degrade gracefully on execute().
try:
    import remediation as _remediation
except ImportError:  # pragma: no cover
    _remediation = None  # type: ignore[assignment]

# Optional: runbook_executor for `runbook` action type
try:
    import runbook_executor as _runbook_executor
except ImportError:  # pragma: no cover
    _runbook_executor = None  # type: ignore[assignment]

log = logging.getLogger(__name__)


# Actionvocabulary

ACTION_RESTART_DEPLOYMENT = "restart_deployment"
ACTION_SCALE_DEPLOYMENT = "scale_deployment"
ACTION_KILL_POD = "kill_pod"
ACTION_CORDON_NODE = "cordon_node"
ACTION_UNCORDON_NODE = "uncordon_node"
ACTION_PAGE = "page"
ACTION_RUNBOOK = "runbook"
ACTION_INVESTIGATE = "investigate"
ACTION_NOOP = "noop"

# Actions that map directly to `remediation.execute()` action strings.
_REMEDIATION_ACTIONS = {
    ACTION_RESTART_DEPLOYMENT,
    ACTION_SCALE_DEPLOYMENT,
    ACTION_KILL_POD,
    ACTION_CORDON_NODE,
    ACTION_UNCORDON_NODE,
}

# Status enum-equivalent strings (kept as strings for simple JSON serdes).
STATUS_PENDING = "pending"
STATUS_EXECUTED = "executed"
STATUS_FAILED = "failed"
STATUS_SKIPPED = "skipped"
STATUS_SUPERSEDED = "superseded"  # newer action on same hypothesis replaces this


# RecommendedAction


@dataclass
class RecommendedAction:
    """One action proposed for an incident.

    Multiple actions can target a single hypothesis (e.g. `page` AND
    `restart_deployment`). The decision rules return a list per call.

    Stable id: hash of (hypothesis_id, action_type, target). Re-running the
    decider on the same hypothesis updates rather than duplicates.
    """

    id: str  # stable hash of inputs
    hypothesis_id: str  # back-link into correlation_v2
    pattern: str  # echoed from hypothesis for fast filtering

    action_type: str  # one of ACTION_* constants
    target_namespace: str  # for namespace-scoped actions
    target_name: str  # deployment / pod / node name
    params: Dict[str, Any]  # action-specific (e.g. {"replicas": 3})

    severity: Severity  # echoed from hypothesis
    confidence: float  # echoed from hypothesis
    rationale: str  # one-line why
    evidence: List[str]  # bullet list from hypothesis.rationale

    requires_confirmation: bool  # if true, execute() needs confirm=True
    auto_safe: bool  # if true, safe to fire automatically
    # (still subject to remediation.py gates)

    status: str  # STATUS_* string
    created_at: str  # ISO-8601
    updated_at: str  # ISO-8601
    executed_at: Optional[str] = None
    last_result: Optional[Dict[str, Any]] = None  # remediation.execute() output

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = int(self.severity)
        return d


# Stores

_pending: Dict[str, RecommendedAction] = {}
_history: List[RecommendedAction] = []
_HISTORY_CAP = 1000

_lock = threading.Lock()

_stats: Dict[str, Any] = {
    "decisions_run": 0,
    "actions_proposed": 0,
    "actions_executed": 0,
    "actions_failed": 0,
    "actions_skipped": 0,
    "by_action_type": {},
    "by_pattern": {},
    "started_at": time.time(),
}


# Helpers


def _now_iso() -> str:
    """Current UTC time as ISO-8601 string."""
    return _k8s_res.now_iso()


def _stable_action_id(hypothesis_id: str, action_type: str, target: str) -> str:
    h = hashlib.sha256()
    h.update(hypothesis_id.encode("utf-8"))
    h.update(b"|")
    h.update(action_type.encode("utf-8"))
    h.update(b"|")
    h.update(target.encode("utf-8"))
    return f"act_{h.hexdigest()[:16]}"


def _parse_entity(entity: str) -> Tuple[str, str, str]:
    """'ns/Kind/name' → ('ns', 'Kind', 'name')."""
    return _k8s_res.parse_entity(entity)


def _build_action(
    hypothesis: IncidentHypothesis,
    action_type: str,
    target_namespace: str,
    target_name: str,
    rationale: str,
    params: Optional[Dict[str, Any]] = None,
    requires_confirmation: bool = False,
    auto_safe: bool = False,
) -> RecommendedAction:
    """Construct a RecommendedAction with stable id + echoed hypothesis context."""
    target_full = f"{target_namespace}/{target_name}" if target_namespace else target_name
    aid = _stable_action_id(hypothesis.id, action_type, target_full)
    now = _now_iso()
    return RecommendedAction(
        id=aid,
        hypothesis_id=hypothesis.id,
        pattern=hypothesis.pattern,
        action_type=action_type,
        target_namespace=target_namespace,
        target_name=target_name,
        params=dict(params or {}),
        severity=hypothesis.severity,
        confidence=hypothesis.confidence,
        rationale=rationale,
        evidence=list(hypothesis.rationale),
        requires_confirmation=requires_confirmation,
        auto_safe=auto_safe,
        status=STATUS_PENDING,
        created_at=now,
        updated_at=now,
    )


def _upsert_action(action: RecommendedAction) -> bool:
    """Add or refresh an action. Returns True if new, False if updated."""
    with _lock:
        existing = _pending.get(action.id)
        if existing is None:
            _pending[action.id] = action
            _stats["actions_proposed"] += 1
            _stats["by_action_type"][action.action_type] = _stats["by_action_type"].get(action.action_type, 0) + 1
            _stats["by_pattern"][action.pattern] = _stats["by_pattern"].get(action.pattern, 0) + 1
            return True
        # Refresh evidence + confidence; keep created_at, executed status.
        existing.evidence = action.evidence
        existing.confidence = action.confidence
        existing.severity = action.severity
        existing.rationale = action.rationale
        existing.updated_at = action.updated_at
        return False


# Decisionrules
#
# Each rule is a function (hypothesis) -> List[RecommendedAction]. Rules are
# called in priority order; the first rule that produces at least one action
# generally wins for a given hypothesis, but rules CAN co-emit (e.g.
# `cascade_failure` emits both `page` and a rollback recommendation).


def _rule_crash_loop(hyp: IncidentHypothesis) -> List[RecommendedAction]:
    """Crash loop on a Deployment → rolling restart. On a bare Pod → kill_pod."""
    if hyp.pattern not in (correlation_v2.PATTERN_CRASH_LOOP, correlation_v2.PATTERN_OWNER_ROLLUP):
        return []
    ns, kind, name = _parse_entity(hyp.root_entity)
    if not ns or not name:
        return []
    if kind in ("Deployment", "StatefulSet"):
        return [
            _build_action(
                hypothesis=hyp,
                action_type=ACTION_RESTART_DEPLOYMENT,
                target_namespace=ns,
                target_name=name,
                rationale=(
                    f"Crash loop detected on {kind}/{name}; a rolling restart "
                    f"refreshes pods and picks up updated ConfigMaps/Secrets. "
                    f"Subject to remediation.py cooldown."
                ),
                requires_confirmation=(hyp.severity >= Severity.CRITICAL),
                auto_safe=True,  # restart is recoverable; controller manages it
            )
        ]
    if kind == "Pod":
        return [
            _build_action(
                hypothesis=hyp,
                action_type=ACTION_KILL_POD,
                target_namespace=ns,
                target_name=name,
                rationale=(
                    f"Pod {name} is in a crash loop. Force-delete lets the owning controller recreate it cleanly."
                ),
                requires_confirmation=False,
                auto_safe=True,
            )
        ]
    return []


def _rule_oom_loop(hyp: IncidentHypothesis) -> List[RecommendedAction]:
    """OOM loop → recommend a memory scale-up; never auto-execute (operator
    judgement on new memory limits is required)."""
    if hyp.pattern != correlation_v2.PATTERN_OOM_LOOP:
        return []
    ns, kind, name = _parse_entity(hyp.root_entity)
    if not ns or not name:
        return []

    actions: List[RecommendedAction] = []
    if kind in ("Deployment", "StatefulSet", "Pod"):
        # Page first — OOM patterns need engineer eyes on resource limits.
        actions.append(
            _build_action(
                hypothesis=hyp,
                action_type=ACTION_PAGE,
                target_namespace=ns,
                target_name=name,
                rationale=(
                    f"Memory exhaustion on {kind}/{name}. Operator must review "
                    f"memory limits / requests before any auto-action."
                ),
                requires_confirmation=False,
                auto_safe=True,
            )
        )
        # Recommended remediation as a *suggestion* — manual confirm only.
        if kind in ("Deployment", "StatefulSet"):
            actions.append(
                _build_action(
                    hypothesis=hyp,
                    action_type=ACTION_RESTART_DEPLOYMENT,
                    target_namespace=ns,
                    target_name=name,
                    rationale=(
                        "Restart can clear leaked memory state, but does NOT fix "
                        "undersized limits. Use only after reviewing trend data."
                    ),
                    requires_confirmation=True,
                    auto_safe=False,
                )
            )
    return actions


def _rule_cascade_failure(hyp: IncidentHypothesis) -> List[RecommendedAction]:
    """Deploy regression → page operator (rollback is policy-sensitive; we
    don't auto-trigger ArgoCD/Helm rollback from here)."""
    if hyp.pattern != correlation_v2.PATTERN_CASCADE_FAILURE:
        return []
    ns, kind, name = _parse_entity(hyp.root_entity)
    if not ns or not name:
        return []
    return [
        _build_action(
            hypothesis=hyp,
            action_type=ACTION_PAGE,
            target_namespace=ns,
            target_name=name,
            rationale=(
                f"High-severity errors emerged after a deploy event on {kind}/{name}. "
                f"Likely a regression — paging on-call. Consider rollback via gitops."
            ),
            requires_confirmation=False,
            auto_safe=True,
        )
    ]


def _rule_security_runtime(hyp: IncidentHypothesis) -> List[RecommendedAction]:
    """Security finding co-occurring with runtime fault → page only.
    We never auto-remediate security incidents — that's a policy call."""
    if hyp.pattern != correlation_v2.PATTERN_SECURITY_RUNTIME:
        return []
    ns, kind, name = _parse_entity(hyp.root_entity)
    if not ns or not name:
        return []
    return [
        _build_action(
            hypothesis=hyp,
            action_type=ACTION_PAGE,
            target_namespace=ns,
            target_name=name,
            rationale=(
                f"Security finding correlated with runtime fault on {kind}/{name}. "
                f"Manual triage required; auto-remediation disabled for security."
            ),
            requires_confirmation=False,
            auto_safe=True,
        )
    ]


def _rule_owner_rollup_high_conf(hyp: IncidentHypothesis) -> List[RecommendedAction]:
    """Owner-rollup with high confidence → restart deployment (with confirm).

    This is the "many pods of one workload misbehaving" case. Confidence
    must be high (≥ 0.7) to recommend a workload-wide restart, since it
    affects every pod of the controller.
    """
    if hyp.pattern != correlation_v2.PATTERN_OWNER_ROLLUP:
        return []
    if hyp.confidence < 0.7:
        return []
    ns, kind, name = _parse_entity(hyp.root_entity)
    if kind not in ("Deployment", "StatefulSet"):
        return []
    return [
        _build_action(
            hypothesis=hyp,
            action_type=ACTION_RESTART_DEPLOYMENT,
            target_namespace=ns,
            target_name=name,
            rationale=(
                f"{hyp.metadata.get('affected_pod_count', '?')} pods of {kind}/{name} "
                f"are affected (confidence {hyp.confidence:.2f}). Rolling restart "
                f"can refresh state across the workload."
            ),
            requires_confirmation=True,
            auto_safe=False,
        )
    ]


def _rule_default_investigate(hyp: IncidentHypothesis) -> List[RecommendedAction]:
    """Fallback: low-confidence or single-pattern hypotheses get an
    `investigate` recommendation. Always emitted last; serves as the
    catch-all so every hypothesis has at least one queued action."""
    return [
        _build_action(
            hypothesis=hyp,
            action_type=ACTION_INVESTIGATE,
            target_namespace=_parse_entity(hyp.root_entity)[0],
            target_name=_parse_entity(hyp.root_entity)[2],
            rationale=("Insufficient evidence for automated remediation. Operator review recommended."),
            requires_confirmation=False,
            auto_safe=True,
        )
    ]


# Ordered pipeline. The fallback runs only if all earlier rules emit nothing.
_TARGETED_RULES: List[Tuple[str, Callable[[IncidentHypothesis], List[RecommendedAction]]]] = [
    ("crash_loop", _rule_crash_loop),
    ("oom_loop", _rule_oom_loop),
    ("cascade_failure", _rule_cascade_failure),
    ("security_runtime", _rule_security_runtime),
    ("owner_rollup_high_conf", _rule_owner_rollup_high_conf),
]


# PublicAPI: decide


def decide(hypothesis: IncidentHypothesis) -> List[RecommendedAction]:
    """Run the decision rules on a single hypothesis.

    Returns the list of actions produced (newly created OR updated). Actions
    are also enqueued in the pending store so callers can iterate via
    `list_pending()` later.
    """
    produced: List[RecommendedAction] = []
    for _name, rule in _TARGETED_RULES:
        try:
            for act in rule(hypothesis):
                _upsert_action(act)
                produced.append(act)
        except Exception as exc:
            log.warning("decision_engine rule %s failed: %s", _name, exc, exc_info=False)

    if not produced:
        # Fallback: every hypothesis gets at least one queued action.
        try:
            for act in _rule_default_investigate(hypothesis):
                _upsert_action(act)
                produced.append(act)
        except Exception as exc:
            log.warning("decision_engine fallback rule failed: %s", exc)

    with _lock:
        _stats["decisions_run"] += 1
    return produced


def decide_all(min_confidence: float = 0.0, since_s: Optional[int] = None) -> List[RecommendedAction]:
    """Pull current hypotheses from correlation_v2 and decide each.

    Convenience for batch / cron / API callers. Filters on confidence and
    recency mirror correlation_v2.recent_hypotheses().
    """
    hyps = correlation_v2.recent_hypotheses(min_confidence=min_confidence, since_s=since_s)
    out: List[RecommendedAction] = []
    for h in hyps:
        out.extend(decide(h))
    return out


# PublicAPI: read


def list_pending(
    min_severity: Severity = Severity.INFO,
    only_auto_safe: bool = False,
    requires_confirmation: Optional[bool] = None,
    action_type: Optional[str] = None,
    limit: int = 200,
) -> List[RecommendedAction]:
    """Read pending actions, sorted by severity DESC then updated_at DESC."""
    min_sev = Severity.parse(min_severity)
    with _lock:
        snapshot = list(_pending.values())
    out: List[RecommendedAction] = []
    for a in snapshot:
        if a.status != STATUS_PENDING:
            continue
        if a.severity < min_sev:
            continue
        if only_auto_safe and not a.auto_safe:
            continue
        if requires_confirmation is not None and a.requires_confirmation != requires_confirmation:
            continue
        if action_type and a.action_type != action_type:
            continue
        out.append(a)
    out.sort(key=lambda a: (-int(a.severity), -(_iso_to_epoch(a.updated_at))))
    return out[:limit]


def get(action_id: str) -> Optional[RecommendedAction]:
    """Look up an action (pending OR historical)."""
    with _lock:
        if action_id in _pending:
            return _pending[action_id]
        for a in reversed(_history):
            if a.id == action_id:
                return a
    return None


def history(limit: int = 100) -> List[RecommendedAction]:
    """Return the most recent terminal-state actions (newest first)."""
    with _lock:
        return list(reversed(_history))[:limit]


def stats() -> Dict[str, Any]:
    """Snapshot of decision-engine stats. Cheap, safe to call frequently."""
    with _lock:
        return {
            "decisions_run": _stats["decisions_run"],
            "actions_proposed": _stats["actions_proposed"],
            "actions_executed": _stats["actions_executed"],
            "actions_failed": _stats["actions_failed"],
            "actions_skipped": _stats["actions_skipped"],
            "pending": sum(1 for a in _pending.values() if a.status == STATUS_PENDING),
            "history_size": len(_history),
            "by_action_type": dict(_stats["by_action_type"]),
            "by_pattern": dict(_stats["by_pattern"]),
            "uptime_s": round(time.time() - _stats["started_at"], 1),
            "remediation_available": _remediation is not None,
        }


def clear() -> None:
    """Wipe pending + history + stats. Test/diagnostic helper."""
    with _lock:
        _pending.clear()
        _history.clear()
        for k in ("decisions_run", "actions_proposed", "actions_executed", "actions_failed", "actions_skipped"):
            _stats[k] = 0
        _stats["by_action_type"] = {}
        _stats["by_pattern"] = {}
        _stats["started_at"] = time.time()


# PublicAPI: execute


def execute(action_id: str, confirm: bool = False, force: bool = False) -> Dict[str, Any]:
    """Execute a recommended action.

    Safety contract:
      1. If the action has `requires_confirmation=True`, the caller must pass
         `confirm=True` or we refuse.
      2. We delegate kubectl-mutating actions to `remediation.execute()`, which
         applies its own dry-run gate, cooldown, circuit-breaker, and namespace
         whitelist. `force=True` here ONLY bypasses remediation's `_ENABLED`
         flag; cooldowns & circuit-breakers still apply unless dry-run.
      3. After execution we emit an `AUDIT` Signal back onto signal_bus with
         the outcome, closing the observability loop.
      4. The action is moved from pending → history regardless of outcome.

    Returns a dict mirroring `remediation.execute()` shape with extras:
        {executed: bool, status: str, action_id, action_type, target,
         result: {...}}  (the result subdict is the remediation output)
    """
    action = None
    with _lock:
        action = _pending.get(action_id)
        if action is None:
            return {
                "executed": False,
                "status": STATUS_FAILED,
                "reason": f"Unknown or already-executed action: {action_id}",
            }
        if action.status != STATUS_PENDING:
            return {
                "executed": False,
                "status": action.status,
                "reason": f"Action is no longer pending (status={action.status})",
            }

    # Confirmation gate — outside the lock to keep it short.
    if action.requires_confirmation and not confirm:
        return {
            "executed": False,
            "status": STATUS_PENDING,
            "reason": "Action requires explicit confirmation (pass confirm=true)",
            "action_id": action_id,
            "action_type": action.action_type,
        }

    # Dispatch by action type.
    result: Dict[str, Any]
    success = False
    skipped = False

    try:
        if action.action_type in _REMEDIATION_ACTIONS:
            if _remediation is None:
                result = {"success": False, "skipped": True, "reason": "remediation module not available"}
                skipped = True
            else:
                result = _remediation.execute(
                    action=action.action_type,
                    namespace=action.target_namespace,
                    target=action.target_name,
                    params=action.params,
                    triggered_by=f"decision_engine/{action.hypothesis_id}",
                    force=force,
                )
                success = bool(result.get("success"))
                skipped = bool(result.get("skipped"))

        elif action.action_type == ACTION_PAGE:
            # `page` is observability-only here. We emit a high-severity AUDIT
            # signal that downstream integrations (Alertmanager, PagerDuty
            # forwarders) can subscribe to. No external HTTP calls from this
            # module — that's the integrations_hub's job.
            result = {
                "success": True,
                "skipped": False,
                "dry_run": False,
                "reason": "Page emitted as AUDIT signal on signal_bus",
            }
            success = True

        elif action.action_type == ACTION_RUNBOOK:
            if _runbook_executor is None or not hasattr(_runbook_executor, "execute"):
                result = {"success": False, "skipped": True, "reason": "runbook_executor module not available"}
                skipped = True
            else:
                rb_name = action.params.get("runbook", "")
                rb_result = (
                    _runbook_executor.execute(
                        runbook=rb_name,
                        namespace=action.target_namespace,
                        target=action.target_name,
                        params=action.params,
                    )
                    if rb_name
                    else {"success": False, "reason": "no runbook name in params"}
                )
                result = rb_result if isinstance(rb_result, dict) else {"success": True, "output": str(rb_result)}
                success = bool(result.get("success"))
                skipped = bool(result.get("skipped"))

        elif action.action_type in (ACTION_INVESTIGATE, ACTION_NOOP):
            # Acknowledged-only actions; no execution, just audit.
            result = {
                "success": True,
                "skipped": False,
                "dry_run": False,
                "reason": f"{action.action_type} action acknowledged",
            }
            success = True

        else:
            result = {"success": False, "skipped": True, "reason": f"Unknown action_type: {action.action_type}"}
            skipped = True

    except Exception as exc:
        log.warning("decision_engine execute(%s) raised: %s", action_id, exc, exc_info=False)
        result = {"success": False, "skipped": False, "reason": f"exception: {exc}"}
        success = False

    # Update action state and move to history.
    final_status = STATUS_SKIPPED if skipped else (STATUS_EXECUTED if success else STATUS_FAILED)
    now = _now_iso()
    with _lock:
        action.status = final_status
        action.executed_at = now
        action.updated_at = now
        action.last_result = result
        # Move out of pending into bounded history.
        _pending.pop(action.id, None)
        _history.append(action)
        if len(_history) > _HISTORY_CAP:
            del _history[: len(_history) - _HISTORY_CAP]
        if success:
            _stats["actions_executed"] += 1
        elif skipped:
            _stats["actions_skipped"] += 1
        else:
            _stats["actions_failed"] += 1

    # Emit AUDIT signal — closes the loop so the correlator + dashboards see it.
    try:
        sev = Severity.HIGH if action.action_type == ACTION_PAGE else Severity.MEDIUM
        signal_bus.emit_quick(
            source="decision_engine",
            kind=Kind.AUDIT,
            severity=sev,
            entity=normalize_entity(
                action.target_namespace or "cluster",
                "Action",
                action.target_name or action.action_type,
            ),
            title=f"Action {final_status}: {action.action_type} on {action.target_namespace}/{action.target_name}",
            attrs={
                "action_id": action.id,
                "action_type": action.action_type,
                "hypothesis_id": action.hypothesis_id,
                "pattern": action.pattern,
                "status": final_status,
                "success": success,
                "skipped": skipped,
                "result": result,
            },
            # Audit signals shouldn't be deduplicated — every execute is a distinct event.
            dedup_window_s=0,
        )
    except Exception as exc:
        log.debug("decision_engine: failed to emit AUDIT signal: %s", exc)

    return {
        "executed": success,
        "status": final_status,
        "action_id": action.id,
        "action_type": action.action_type,
        "target": f"{action.target_namespace}/{action.target_name}",
        "result": result,
    }


def supersede(action_id: str, reason: str = "superseded by newer decision") -> bool:
    """Mark a pending action as superseded without executing it. Useful when
    the hypothesis evolves and a newer recommendation should replace this one.
    """
    with _lock:
        a = _pending.pop(action_id, None)
        if a is None:
            return False
        a.status = STATUS_SUPERSEDED
        a.updated_at = _now_iso()
        a.last_result = {"reason": reason}
        _history.append(a)
        if len(_history) > _HISTORY_CAP:
            del _history[: len(_history) - _HISTORY_CAP]
    return True


# Helpers(internal)


def _iso_to_epoch(ts: str) -> float:
    """Parse ISO-8601 timestamp to epoch seconds."""
    return _k8s_res.iso_to_epoch(ts)
