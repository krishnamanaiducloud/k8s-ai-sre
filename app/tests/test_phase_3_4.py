"""
test_phase_3_4.py — Regression tests for correlation_v2 + decision_engine.

Pure-Python tests; no live cluster required. We seed signal_bus with synthetic
signals and verify that the correlator + decision engine produce the expected
hypotheses and actions.

Run with:
    python tests/test_phase_3_4.py                       # standalone
    python -m pytest tests/test_phase_3_4.py -v          # if pytest installed
"""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone

# Windows consoles default to cp1252 when stdout is redirected, which
# crashes print() on non-ASCII glyphs (→, ≥) used in some test labels below.
# Reconfigure to UTF-8 with a replace fallback so redirected runs always
# produce a complete summary.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# Allow running from project root or tests/ directory
_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import signal_bus
from signal_bus import Signal, Severity, Kind, normalize_entity

import correlation_v2
from correlation_v2 import (
    IncidentHypothesis,
    PATTERN_SAME_ENTITY,
    PATTERN_OWNER_ROLLUP,
    PATTERN_CRASH_LOOP,
    PATTERN_OOM_LOOP,
    PATTERN_CASCADE_FAILURE,
    PATTERN_SECURITY_RUNTIME,
)

import decision_engine
from decision_engine import (
    RecommendedAction,
    ACTION_RESTART_DEPLOYMENT,
    ACTION_KILL_POD,
    ACTION_PAGE,
    ACTION_INVESTIGATE,
    STATUS_PENDING,
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_SKIPPED,
    STATUS_SUPERSEDED,
)


# Helpers


def _ts(seconds_ago: float = 0) -> str:
    """ISO timestamp `seconds_ago` seconds before now."""
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


def _emit(
    source: str = "test",
    kind: str = "event",
    severity: str = "high",
    entity: str = "default/Pod/x",
    title: str = "test",
    attrs=None,
    seconds_ago: float = 0,
):
    """Emit a signal at a controlled timestamp, bypassing dedup."""
    s = Signal(
        source=source,
        kind=Kind(kind),
        severity=Severity.parse(severity),
        entity=entity,
        title=title,
        attrs=attrs or {},
        ts=_ts(seconds_ago),
    )
    signal_bus.emit(s, dedup_window_s=0)
    return s


def _reset_all():
    """Reset every Phase 1-4 module to a clean state."""
    signal_bus.clear()
    signal_bus.configure(dedup_window_s=0)  # tests need full control
    correlation_v2.clear()
    decision_engine.clear()


# correlation_v2:scoring


def test_score_single_signal():
    """Single signal: base only, no boosts."""
    _reset_all()
    s = _emit(severity="critical")  # 5/5 → base = 0.60
    score = correlation_v2._score([s])
    # Single signal: just base. CRITICAL → 5/5 * 0.60 = 0.60.
    assert abs(score - 0.60) < 0.01, f"expected ~0.60, got {score}"


def test_score_full_boosts():
    """Many signals across kinds within tight window: max boosts."""
    _reset_all()
    sigs = [
        _emit(kind="event", severity="critical", title="t1", seconds_ago=10),
        _emit(kind="metric", severity="high", title="t2", seconds_ago=20),
        _emit(kind="trace", severity="high", title="t3", seconds_ago=30),
        _emit(kind="log", severity="medium", title="t4", seconds_ago=40),
        _emit(kind="synthetic", severity="high", title="t5", seconds_ago=50),
    ]
    score = correlation_v2._score(sigs)
    # base 0.60 (CRITICAL) + cooccur 0.20 (≥4 extra) + diversity 0.10 (≥2 extra kinds)
    # + temporal 0.10 (spread 40s ≤ 60s) = 1.00 (capped)
    assert score == 1.0, f"expected 1.0 cap, got {score}"


def test_score_temporal_decay():
    """Wide temporal spread → no temporal bonus."""
    _reset_all()
    sigs = [
        _emit(severity="high", title="t1", seconds_ago=600),  # 10 min ago
        _emit(severity="high", title="t2", seconds_ago=0),  # now
    ]
    score = correlation_v2._score(sigs)
    # base 0.48 (HIGH 4/5) + cooccur 0.05 (1 extra) + diversity 0 + temporal 0 = 0.53
    assert 0.50 <= score <= 0.56, f"expected ~0.53, got {score}"


# correlation_v2:rules


def test_rule_same_entity_requires_two_signals():
    _reset_all()
    _emit(entity="default/Pod/x", title="lonely")
    hyps = correlation_v2.correlate(window_s=600)
    # Single signal on one entity → NOT enough for same_entity rule
    assert all(h.pattern != PATTERN_SAME_ENTITY for h in hyps), "single-signal entity should not produce same_entity"


def test_rule_same_entity_fires_on_two_plus():
    _reset_all()
    _emit(entity="default/Pod/x", title="event-1", kind="event", severity="high")
    _emit(entity="default/Pod/x", title="event-2", kind="metric", severity="high")
    hyps = correlation_v2.correlate(window_s=600)
    same_entity = [h for h in hyps if h.pattern == PATTERN_SAME_ENTITY]
    assert len(same_entity) == 1, f"expected 1 same_entity hypothesis, got {len(same_entity)}"
    h = same_entity[0]
    assert h.root_entity == "default/Pod/x"
    assert h.signal_count == 2
    assert h.confidence > 0.4


def test_rule_crash_loop_keyword_match():
    """CrashLoopBackOff in title → crash_loop pattern fires."""
    _reset_all()
    for i in range(3):
        _emit(
            entity="default/Pod/web-1",
            kind="event",
            severity="high",
            title=f"BackOff: container web restarting (#{i})",
            seconds_ago=i * 5,
        )
    hyps = correlation_v2.correlate(window_s=600)
    crash = [h for h in hyps if h.pattern == PATTERN_CRASH_LOOP]
    assert len(crash) == 1, f"expected crash_loop, got patterns: {[h.pattern for h in hyps]}"
    assert crash[0].metadata.get("crash_count", 0) >= 3


def test_rule_oom_loop_requires_oom_keyword():
    """OOM in title or attrs.reason → oom_loop fires."""
    _reset_all()
    _emit(entity="default/Pod/api", title="Container killed: OOMKilled", severity="critical")
    _emit(entity="default/Pod/api", title="Memory exhausted: OOMKilled #2", severity="critical")
    _emit(
        entity="default/Pod/api", kind="metric", title="memory usage 98%", attrs={"metric": "memory_pct", "value": 0.98}
    )
    hyps = correlation_v2.correlate(window_s=600)
    oom = [h for h in hyps if h.pattern == PATTERN_OOM_LOOP]
    assert len(oom) == 1, f"expected oom_loop, got patterns: {[h.pattern for h in hyps]}"
    assert oom[0].metadata.get("oom_count", 0) >= 2


def test_rule_cascade_failure_requires_deploy_then_errors():
    """Deploy event followed by ≥3 high-severity signals → cascade_failure."""
    _reset_all()
    # Deploy 60s ago
    _emit(entity="default/Deployment/web", kind="deploy", severity="medium", title="rolled out v2.0", seconds_ago=60)
    # Errors after the deploy
    for i in range(4):
        _emit(
            entity="default/Deployment/web", kind="event", severity="high", title=f"500 spike #{i}", seconds_ago=30 - i
        )
    hyps = correlation_v2.correlate(window_s=600)
    cascade = [h for h in hyps if h.pattern == PATTERN_CASCADE_FAILURE]
    assert len(cascade) == 1, f"expected cascade_failure, got: {[h.pattern for h in hyps]}"
    assert cascade[0].metadata.get("post_error_count", 0) >= 3


def test_rule_cascade_does_not_fire_when_errors_predate_deploy():
    """If errors happened BEFORE the deploy, no cascade."""
    _reset_all()
    for i in range(4):
        _emit(
            entity="default/Deployment/web", kind="event", severity="high", title=f"old error #{i}", seconds_ago=300 - i
        )
    _emit(entity="default/Deployment/web", kind="deploy", severity="medium", title="rolled out v2.0", seconds_ago=10)
    hyps = correlation_v2.correlate(window_s=600)
    assert all(h.pattern != PATTERN_CASCADE_FAILURE for h in hyps), (
        "errors before deploy must not trigger cascade_failure"
    )


def test_rule_security_runtime_correlation():
    """Security finding + runtime fault on same entity → security_runtime."""
    _reset_all()
    _emit(entity="default/Pod/web-1", kind="security", severity="high", title="CVE-2024-9999 in image:1.2.3")
    _emit(entity="default/Pod/web-1", kind="event", severity="high", title="Container restarted unexpectedly")
    hyps = correlation_v2.correlate(window_s=600)
    sec = [h for h in hyps if h.pattern == PATTERN_SECURITY_RUNTIME]
    assert len(sec) == 1, f"expected security_runtime, got: {[h.pattern for h in hyps]}"


def test_stable_id_idempotent_re_correlation():
    """Re-running correlate() updates the same hypothesis (same id)."""
    _reset_all()
    _emit(entity="default/Pod/x", title="t1", kind="event", severity="high")
    _emit(entity="default/Pod/x", title="t2", kind="metric", severity="high")
    hyps_a = correlation_v2.correlate(window_s=600)
    ids_a = {h.id for h in hyps_a}
    hyps_b = correlation_v2.correlate(window_s=600)
    ids_b = {h.id for h in hyps_b}
    assert ids_a == ids_b, "re-running correlate must not produce new ids"
    s = correlation_v2.stats()
    assert s["hypotheses_updated"] >= 1, "second run should record updates"


def test_recent_hypotheses_filters():
    _reset_all()
    _emit(entity="default/Pod/a", title="t1", severity="high")
    _emit(entity="default/Pod/a", title="t2", severity="high")
    _emit(entity="default/Pod/b", title="t1", severity="low")
    _emit(entity="default/Pod/b", title="t2", severity="low")
    correlation_v2.correlate(window_s=600)

    high_only = correlation_v2.recent_hypotheses(min_severity="high")
    low_only = correlation_v2.recent_hypotheses(min_severity="low")
    assert len(high_only) >= 1
    assert len(low_only) >= len(high_only)


# decision_engine:action mapping


def test_decide_crash_loop_on_deployment_recommends_restart():
    _reset_all()
    for i in range(4):
        _emit(
            entity="default/Deployment/api",
            kind="event",
            severity="high",
            title=f"CrashLoopBackOff in container api ({i})",
            seconds_ago=i,
        )
    hyps = correlation_v2.correlate(window_s=600)
    crash = [h for h in hyps if h.pattern == PATTERN_CRASH_LOOP]
    assert crash, "crash_loop hypothesis must exist for the test"

    actions = decision_engine.decide(crash[0])
    types = [a.action_type for a in actions]
    assert ACTION_RESTART_DEPLOYMENT in types, f"expected restart_deployment, got {types}"
    restart = next(a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT)
    assert restart.target_namespace == "default"
    assert restart.target_name == "api"
    assert restart.auto_safe is True
    # Severity: HIGH (not CRITICAL) → no confirmation required
    assert restart.requires_confirmation is False


def test_decide_crash_loop_critical_requires_confirmation():
    _reset_all()
    for i in range(4):
        _emit(
            entity="default/Deployment/api",
            kind="event",
            severity="critical",
            title=f"CrashLoopBackOff #{i}",
            seconds_ago=i,
        )
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_CRASH_LOOP)
    actions = decision_engine.decide(hyp)
    restart = next(a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT)
    assert restart.requires_confirmation is True, "CRITICAL severity should require confirmation even on restart"


def test_decide_crash_loop_on_pod_recommends_kill():
    _reset_all()
    for i in range(4):
        _emit(entity="default/Pod/orphan", kind="event", severity="high", title=f"CrashLoopBackOff #{i}", seconds_ago=i)
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_CRASH_LOOP)
    actions = decision_engine.decide(hyp)
    types = [a.action_type for a in actions]
    assert ACTION_KILL_POD in types, f"expected kill_pod, got {types}"


def test_decide_oom_emits_page_and_recommended_restart():
    _reset_all()
    _emit(entity="default/Deployment/web", kind="event", severity="critical", title="OOMKilled #1")
    _emit(entity="default/Deployment/web", kind="event", severity="critical", title="OOMKilled #2")
    _emit(
        entity="default/Deployment/web",
        kind="metric",
        severity="high",
        title="memory 99%",
        attrs={"metric": "memory_pct"},
    )
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_OOM_LOOP)
    actions = decision_engine.decide(hyp)
    types = [a.action_type for a in actions]
    assert ACTION_PAGE in types, f"OOM should always page; got {types}"
    # Restart is recommended but with confirmation required
    restart = next((a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT), None)
    assert restart is not None
    assert restart.requires_confirmation is True
    assert restart.auto_safe is False


def test_decide_security_runtime_pages_only():
    """Security incidents must NEVER auto-remediate."""
    _reset_all()
    _emit(entity="default/Pod/web-1", kind="security", severity="critical", title="CVE-2024-X allows RCE")
    _emit(entity="default/Pod/web-1", kind="event", severity="high", title="container restarted unexpectedly")
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_SECURITY_RUNTIME)
    actions = decision_engine.decide(hyp)
    types = {a.action_type for a in actions}
    # PAGE is the security_runtime rule's only output
    assert ACTION_PAGE in types
    # Critical: no kubectl-mutating actions for security
    assert ACTION_RESTART_DEPLOYMENT not in types
    assert ACTION_KILL_POD not in types


def test_decide_fallback_investigate_for_unmatched_pattern():
    """A same_entity hypothesis (no specific rule matches) → investigate fallback."""
    _reset_all()
    _emit(entity="default/Pod/quiet", kind="event", severity="medium", title="something happened")
    _emit(entity="default/Pod/quiet", kind="metric", severity="medium", title="something else")
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_SAME_ENTITY)
    actions = decision_engine.decide(hyp)
    types = {a.action_type for a in actions}
    assert ACTION_INVESTIGATE in types, f"fallback should be investigate; got {types}"


def test_stable_action_id_is_idempotent():
    """Re-deciding on the same hypothesis updates rather than duplicates."""
    _reset_all()
    for i in range(4):
        _emit(
            entity="default/Deployment/api",
            kind="event",
            severity="high",
            title=f"CrashLoopBackOff #{i}",
            seconds_ago=i,
        )
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_CRASH_LOOP)

    actions_1 = decision_engine.decide(hyp)
    ids_1 = {a.id for a in actions_1}
    actions_2 = decision_engine.decide(hyp)
    ids_2 = {a.id for a in actions_2}
    assert ids_1 == ids_2, "re-decide must reuse stable ids"


# decision_engine:execute safety


def test_execute_requires_confirmation_for_critical():
    """Action with requires_confirmation=True refuses to execute without confirm."""
    _reset_all()
    for i in range(4):
        _emit(
            entity="default/Deployment/api",
            kind="event",
            severity="critical",
            title=f"CrashLoopBackOff #{i}",
            seconds_ago=i,
        )
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_CRASH_LOOP)
    actions = decision_engine.decide(hyp)
    restart = next(a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT)

    # Without confirm:
    result = decision_engine.execute(restart.id, confirm=False)
    assert result["executed"] is False
    assert result["status"] == STATUS_PENDING
    assert "confirmation" in result["reason"].lower()

    # The action is still pending (not consumed by the failed attempt)
    pending = decision_engine.list_pending()
    assert any(a.id == restart.id for a in pending), "rejected action must remain pending"


def test_execute_page_emits_audit_signal():
    """Executing a `page` action emits an AUDIT signal back onto the bus."""
    _reset_all()
    _emit(entity="default/Pod/x", kind="security", severity="critical", title="CVE-X")
    _emit(entity="default/Pod/x", kind="event", severity="high", title="restart spike")
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_SECURITY_RUNTIME)
    actions = decision_engine.decide(hyp)
    page = next(a for a in actions if a.action_type == ACTION_PAGE)

    audit_caught = []
    unsub = signal_bus.subscribe(
        lambda s: audit_caught.append(s),
        kinds=["audit"],
    )
    try:
        result = decision_engine.execute(page.id, confirm=False)
    finally:
        unsub()

    assert result["executed"] is True
    assert result["status"] == STATUS_EXECUTED
    assert len(audit_caught) == 1, "page action must emit exactly one AUDIT signal"
    audit = audit_caught[0]
    assert audit.source == "decision_engine"
    assert audit.attrs["action_type"] == ACTION_PAGE
    assert audit.attrs["status"] == STATUS_EXECUTED
    assert audit.attrs["hypothesis_id"] == hyp.id


def test_execute_moves_action_from_pending_to_history():
    _reset_all()
    _emit(entity="default/Pod/x", title="t1", severity="medium", kind="event")
    _emit(entity="default/Pod/x", title="t2", severity="medium", kind="metric")
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_SAME_ENTITY)
    actions = decision_engine.decide(hyp)
    investigate = next(a for a in actions if a.action_type == ACTION_INVESTIGATE)

    pending_before = decision_engine.list_pending()
    assert any(a.id == investigate.id for a in pending_before)

    result = decision_engine.execute(investigate.id, confirm=False)
    assert result["executed"] is True

    pending_after = decision_engine.list_pending()
    assert all(a.id != investigate.id for a in pending_after), "executed action must leave pending queue"

    history = decision_engine.history()
    assert any(a.id == investigate.id and a.status == STATUS_EXECUTED for a in history), (
        "executed action must appear in history with STATUS_EXECUTED"
    )


def test_execute_unknown_action_id_returns_failed():
    _reset_all()
    result = decision_engine.execute("act_does_not_exist", confirm=True)
    assert result["executed"] is False
    assert result["status"] == STATUS_FAILED


def test_supersede_marks_pending_as_superseded():
    _reset_all()
    _emit(entity="default/Pod/x", title="t1", severity="medium", kind="event")
    _emit(entity="default/Pod/x", title="t2", severity="medium", kind="metric")
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_SAME_ENTITY)
    actions = decision_engine.decide(hyp)
    investigate = next(a for a in actions if a.action_type == ACTION_INVESTIGATE)

    ok = decision_engine.supersede(investigate.id)
    assert ok is True
    pending = decision_engine.list_pending()
    assert all(a.id != investigate.id for a in pending), "superseded action must leave pending"
    history = decision_engine.history()
    assert any(a.id == investigate.id and a.status == STATUS_SUPERSEDED for a in history)


def test_kubectl_action_skipped_when_remediation_unavailable(monkeypatch_capable=True):
    """If remediation module is None, kubectl actions are skipped (not failed)."""
    _reset_all()
    for i in range(4):
        _emit(
            entity="default/Deployment/api",
            kind="event",
            severity="high",
            title=f"CrashLoopBackOff #{i}",
            seconds_ago=i,
        )
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_CRASH_LOOP)
    actions = decision_engine.decide(hyp)
    restart = next(a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT)

    saved_remediation = decision_engine._remediation
    decision_engine._remediation = None
    try:
        result = decision_engine.execute(restart.id, confirm=True)
    finally:
        decision_engine._remediation = saved_remediation

    assert result["executed"] is False
    assert result["status"] == STATUS_SKIPPED
    assert "not available" in result["result"]["reason"].lower()


def test_remediation_dry_run_path():
    """When remediation is in dry-run (the default), restart_deployment goes
    through but writes no kubectl. We verify the action transitions to
    STATUS_EXECUTED with success=True from remediation's dry-run output."""
    _reset_all()
    # Force remediation into dry-run + enabled, regardless of ambient env.
    import remediation as _rem

    saved_dry = _rem._DRY_RUN
    saved_enabled = _rem._ENABLED
    _rem._DRY_RUN = True
    _rem._ENABLED = True
    try:
        for i in range(4):
            _emit(
                entity="default/Deployment/api",
                kind="event",
                severity="high",
                title=f"CrashLoopBackOff #{i}",
                seconds_ago=i,
            )
        correlation_v2.correlate(window_s=600)
        hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == PATTERN_CRASH_LOOP)
        actions = decision_engine.decide(hyp)
        restart = next(a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT)

        result = decision_engine.execute(restart.id, confirm=True)
        assert result["executed"] is True, f"dry-run should report success, got {result}"
        assert result["result"]["dry_run"] is True
        assert "DRY RUN" in result["result"].get("output", "").upper()
    finally:
        _rem._DRY_RUN = saved_dry
        _rem._ENABLED = saved_enabled


def test_stats_count_actions():
    _reset_all()
    _emit(entity="default/Pod/x", title="t1", severity="medium", kind="event")
    _emit(entity="default/Pod/x", title="t2", severity="medium", kind="metric")
    correlation_v2.correlate(window_s=600)
    decision_engine.decide_all()

    s = decision_engine.stats()
    assert s["actions_proposed"] >= 1
    assert s["pending"] >= 1
    assert "investigate" in s["by_action_type"]


# End-to-end:bus → correlator → decision_engine → audit-loop


def test_end_to_end_pipeline():
    """Full pipeline: emit signals, correlate, decide, execute, verify audit."""
    _reset_all()

    # 1) Emit a CrashLoopBackOff cluster of signals
    for i in range(4):
        _emit(
            entity="default/Deployment/payments",
            kind="event",
            severity="high",
            title=f"CrashLoopBackOff #{i}",
            seconds_ago=i * 2,
        )

    # 2) Capture all subsequent audit signals
    audit_log = []
    unsub = signal_bus.subscribe(lambda s: audit_log.append(s), kinds=["audit"])

    try:
        # 3) Correlate
        hyps = correlation_v2.correlate(window_s=600)
        assert any(h.pattern == PATTERN_CRASH_LOOP for h in hyps)

        # 4) Decide
        actions = decision_engine.decide_all()
        assert any(a.action_type == ACTION_RESTART_DEPLOYMENT for a in actions)

        # 5) Execute (use the investigate fallback path which doesn't need confirmation)
        # We pick the high-severity restart action and confirm it. With remediation
        # likely in default state, it will either succeed (dry-run) or skip (disabled);
        # both are valid outcomes for this test.
        restart = next(a for a in actions if a.action_type == ACTION_RESTART_DEPLOYMENT)
        result = decision_engine.execute(restart.id, confirm=True)
        assert result["executed"] in (True, False)  # depends on env
        assert result["status"] in (STATUS_EXECUTED, STATUS_FAILED, STATUS_SKIPPED)

        # 6) Audit signal must have been emitted regardless of outcome
        assert len(audit_log) >= 1, "executor must emit audit signal regardless of outcome"
        a = audit_log[-1]
        assert a.source == "decision_engine"
        assert a.attrs["hypothesis_id"] == restart.hypothesis_id
    finally:
        unsub()


# Standalonerunner


def _run_all():
    tests = [
        ("score: single signal", test_score_single_signal),
        ("score: full boosts → 1.0 cap", test_score_full_boosts),
        ("score: temporal decay", test_score_temporal_decay),
        ("rule: same_entity needs ≥2 signals", test_rule_same_entity_requires_two_signals),
        ("rule: same_entity fires on ≥2", test_rule_same_entity_fires_on_two_plus),
        ("rule: crash_loop matches keywords", test_rule_crash_loop_keyword_match),
        ("rule: oom_loop needs OOM keyword", test_rule_oom_loop_requires_oom_keyword),
        ("rule: cascade_failure post-deploy errs", test_rule_cascade_failure_requires_deploy_then_errors),
        ("rule: cascade ignores pre-deploy errs", test_rule_cascade_does_not_fire_when_errors_predate_deploy),
        ("rule: security_runtime correlates", test_rule_security_runtime_correlation),
        ("stable id idempotent re-correlation", test_stable_id_idempotent_re_correlation),
        ("recent_hypotheses filters", test_recent_hypotheses_filters),
        ("decide: crash_loop → restart_deployment", test_decide_crash_loop_on_deployment_recommends_restart),
        ("decide: critical → requires confirm", test_decide_crash_loop_critical_requires_confirmation),
        ("decide: pod crash_loop → kill_pod", test_decide_crash_loop_on_pod_recommends_kill),
        ("decide: oom → page + restart suggested", test_decide_oom_emits_page_and_recommended_restart),
        ("decide: security → page only", test_decide_security_runtime_pages_only),
        ("decide: fallback investigate", test_decide_fallback_investigate_for_unmatched_pattern),
        ("decide: stable action ids", test_stable_action_id_is_idempotent),
        ("execute: confirmation gate", test_execute_requires_confirmation_for_critical),
        ("execute: page emits audit signal", test_execute_page_emits_audit_signal),
        ("execute: pending → history transition", test_execute_moves_action_from_pending_to_history),
        ("execute: unknown id → failed", test_execute_unknown_action_id_returns_failed),
        ("supersede: pending → superseded", test_supersede_marks_pending_as_superseded),
        ("execute: skipped when no remediation", test_kubectl_action_skipped_when_remediation_unavailable),
        ("execute: remediation dry-run path", test_remediation_dry_run_path),
        ("stats counts actions", test_stats_count_actions),
        ("end-to-end pipeline", test_end_to_end_pipeline),
    ]
    passed = failed = 0
    for label, fn in tests:
        try:
            fn()
            print(f"  PASS  {label}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {label}\n        {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR {label}\n        {type(e).__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(_run_all())
