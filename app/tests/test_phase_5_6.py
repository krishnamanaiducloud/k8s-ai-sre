"""
test_phase_5_6.py — Regression tests for rca_bridge + Phase-6 migrations.

What this covers
----------------
Phase 5  (rca_bridge.py)
  - to_rca_result()  shape parity with /rca/analyze response
  - explain_hypothesis() for known and unknown ids
  - explain_signal_burst() lookup by entity
  - auto_explain_recent() bulk path with filters
  - LLM polish OFF by default; opt-in path returns 'unavailable' when no agent
  - LLM cache smoke test (clear_llm_cache returns count)
  - Decision-engine integration: remediation_actions populated when DE present

Phase 6  (cluster_state helper, pod_scan, event_stream)
  - cluster_state.find_resource_namespaces() over a stub fetcher
  - pod_scan._find_pod_namespaces() prefers the cache
  - event_stream._maybe_emit_signal: emits for warning/critical, not info
  - event_stream._maybe_emit_signal: respects EVENT_STREAM_EMIT_SIGNALS=false
  - event_stream.fetch_snapshot() round-trips from cluster_state stub

Standalone:
    python tests/test_phase_5_6.py
"""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone

# Windows consoles default to cp1252 when stdout is redirected, which
# crashes print() on non-ASCII glyphs (→) used in some test labels below.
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
from signal_bus import Signal, Severity, Kind

import correlation_v2
import decision_engine
import rca_bridge
import cluster_state
import pod_scan
import event_stream


def _seed_cluster_state(resource: str, fake_payload):
    """Seed cluster_state's internal cache with a fake all-namespaces JSON.

    Uses the same _Entry shape that the real fetcher writes, so subsequent
    `get_resources(...)` calls treat it as a fresh cache hit. Built-in
    resources (pods, events, etc.) are NOT served by `register_fetcher`
    — that hook is only for custom keys via `get_custom()`.
    """
    cache_key = cluster_state._key(resource, None)
    entry = cluster_state._Entry(
        data=fake_payload,
        fetched_at=time.time(),
        fetch_ms=0.0,
    )
    with cluster_state._global_lock:
        cluster_state._cache[cache_key] = entry


# Helpers


def _ts(seconds_ago: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


def _emit(
    source="t",
    kind="event",
    severity="high",
    entity="default/Pod/x",
    title="t",
    attrs=None,
    seconds_ago=0,
):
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
    signal_bus.clear()
    signal_bus.configure(dedup_window_s=0)
    correlation_v2.clear()
    decision_engine.clear()
    rca_bridge.clear_llm_cache()
    cluster_state.invalidate_all()


# Phase5: rca_bridge


def test_to_rca_result_shape_for_crash_loop():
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
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "crash_loop")

    out = rca_bridge.to_rca_result(hyp)
    assert "structured" in out and "markdown" in out
    s = out["structured"]
    # Same top-level keys rca_api._run_analysis() returns:
    for k in (
        "summary",
        "issues",
        "root_causes",
        "evidence",
        "fixes",
        "remediation_actions",
        "causality_chain",
        "causality_graph",
        "causal_scoring",
    ):
        assert k in s, f"missing key {k} in structured RCA"

    issue = s["issues"][0]
    assert issue["pattern"] == "crash_loop"
    assert issue["hypothesis_id"] == hyp.id
    assert issue["severity"] == "HIGH"
    assert issue["confidence"] > 0.4
    assert issue["entity"] == "default/Deployment/api"

    # Markdown is rendered from the structured payload
    assert "Summary" in out["markdown"]
    assert "Fix Commands" in out["markdown"]


def test_to_rca_result_oom_uses_memory_category():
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
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "oom_loop")

    out = rca_bridge.to_rca_result(hyp)
    issue = out["structured"]["issues"][0]
    assert issue["category"] == "memory"
    assert issue["severity"] in ("CRITICAL", "HIGH")
    fixes = out["structured"]["fixes"]
    assert any("set resources" in f for f in fixes), f"OOM fixes should suggest resource adjustment; got: {fixes}"


def test_to_rca_result_security_no_auto_remediation_in_fixes():
    _reset_all()
    _emit(entity="default/Pod/web-1", kind="security", severity="critical", title="CVE-2024-X RCE")
    _emit(entity="default/Pod/web-1", kind="event", severity="high", title="container restart")
    correlation_v2.correlate(window_s=600)
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "security_runtime")

    out = rca_bridge.to_rca_result(hyp)
    fixes = out["structured"]["fixes"]
    assert any("DO NOT auto-remediate" in f for f in fixes), (
        "security_runtime fixes must include the no-auto-remediate guard"
    )
    assert all("rollout restart" not in f for f in fixes)


def test_explain_hypothesis_unknown_id():
    _reset_all()
    out = rca_bridge.explain_hypothesis("hyp_does_not_exist")
    assert out is None


def test_explain_hypothesis_includes_remediation_actions_from_decision_engine():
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
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "crash_loop")

    out = rca_bridge.explain_hypothesis(hyp.id)
    assert out is not None
    actions = out["structured"]["remediation_actions"]
    assert len(actions) >= 1
    types = {a["action"] for a in actions}
    assert "restart_deployment" in types, f"expected restart_deployment in actions, got {types}"
    # Each action carries action_id (usable with /api/decisions/execute)
    for a in actions:
        assert a["action_id"], "every action must carry a stable action_id"


def test_explain_signal_burst_finds_recent_hypothesis():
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

    # Match by exact root_entity
    out = rca_bridge.explain_signal_burst("default/Deployment/api", window_s=600)
    assert out is not None
    assert out["structured"]["issues"][0]["entity"] == "default/Deployment/api"

    # No match for unknown entity
    out_miss = rca_bridge.explain_signal_burst("nowhere/Pod/zzz", window_s=600)
    assert out_miss is None


def test_auto_explain_recent_filters():
    _reset_all()
    # Two distinct hypothesis families on different entities
    for i in range(4):
        _emit(
            entity="default/Deployment/a", kind="event", severity="high", title=f"CrashLoopBackOff #{i}", seconds_ago=i
        )
    _emit(entity="default/Pod/b", title="t1", severity="medium")
    _emit(entity="default/Pod/b", title="t2", severity="medium")
    correlation_v2.correlate(window_s=600)

    all_results = rca_bridge.auto_explain_recent(min_confidence=0.0)
    assert len(all_results) >= 2

    only_crash = rca_bridge.auto_explain_recent(pattern="crash_loop", min_confidence=0.0)
    for r in only_crash:
        assert r["structured"]["issues"][0]["pattern"] == "crash_loop"
    assert len(only_crash) >= 1


def test_llm_polish_disabled_by_default():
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
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "crash_loop")

    # Default: env flag absent → llm_polish should report unavailable, NEVER
    # raise, NEVER replace deterministic content.
    assert os.environ.get("RCA_BRIDGE_LLM_ENABLED", "false").lower() not in ("1", "true", "yes")
    out = rca_bridge.explain_hypothesis(hyp.id, with_llm=True)
    assert out is not None
    assert out["llm_polish"]["available"] is False
    # Deterministic structure intact
    assert out["structured"]["issues"][0]["pattern"] == "crash_loop"


def test_llm_polish_with_stub_agent():
    """When agent.call_llm is monkeypatched and env is enabled, polish appears
    and deterministic structure is preserved."""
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
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "crash_loop")

    saved_env = os.environ.get("RCA_BRIDGE_LLM_ENABLED")
    saved_agent = rca_bridge._agent
    os.environ["RCA_BRIDGE_LLM_ENABLED"] = "true"

    class _StubAgent:
        @staticmethod
        def is_llm_available() -> bool:
            return True

        @staticmethod
        def call_llm(prompt: str) -> str:
            return "**Summary:** Deployment api is crash-looping.\n**Suggested command:** `kubectl logs deploy/api -n default --previous`"

    rca_bridge._agent = _StubAgent
    try:
        out = rca_bridge.explain_hypothesis(hyp.id, with_llm=True)
        assert out is not None
        assert out["llm_polish"]["available"] is True
        assert "crash-looping" in out["llm_polish"]["text"]
        # Deterministic structure preserved
        assert out["structured"]["issues"][0]["pattern"] == "crash_loop"

        # Cache hit on second call
        out2 = rca_bridge.explain_hypothesis(hyp.id, with_llm=True)
        assert out2["llm_polish"]["cached"] is True
    finally:
        rca_bridge._agent = saved_agent
        if saved_env is None:
            os.environ.pop("RCA_BRIDGE_LLM_ENABLED", None)
        else:
            os.environ["RCA_BRIDGE_LLM_ENABLED"] = saved_env


def test_llm_polish_handles_call_llm_error():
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
    hyp = next(h for h in correlation_v2.recent_hypotheses() if h.pattern == "crash_loop")

    saved_env = os.environ.get("RCA_BRIDGE_LLM_ENABLED")
    saved_agent = rca_bridge._agent
    os.environ["RCA_BRIDGE_LLM_ENABLED"] = "true"

    class _ErrorAgent:
        @staticmethod
        def is_llm_available() -> bool:
            return True

        @staticmethod
        def call_llm(prompt: str) -> str:
            return "ERROR: ollama unreachable"

    rca_bridge._agent = _ErrorAgent
    try:
        out = rca_bridge.explain_hypothesis(hyp.id, with_llm=True)
        assert out is not None
        assert out["llm_polish"]["available"] is False
        # Deterministic part still works
        assert out["structured"]["issues"][0]["pattern"] == "crash_loop"
    finally:
        rca_bridge._agent = saved_agent
        if saved_env is None:
            os.environ.pop("RCA_BRIDGE_LLM_ENABLED", None)
        else:
            os.environ["RCA_BRIDGE_LLM_ENABLED"] = saved_env


def test_clear_llm_cache_returns_count():
    _reset_all()
    rca_bridge._llm_cache["fake_id_1"] = (time.time() + 60, "x")
    rca_bridge._llm_cache["fake_id_2"] = (time.time() + 60, "y")
    n = rca_bridge.clear_llm_cache()
    assert n == 2
    assert rca_bridge.clear_llm_cache() == 0


def test_stats_shape():
    s = rca_bridge.stats()
    assert "llm_enabled" in s
    assert "decision_engine" in s
    assert "agent_module" in s
    assert "llm_cache_size" in s


# Phase6: cluster_state helper


def test_find_resource_namespaces_via_stub_fetcher():
    cluster_state.invalidate_all()
    fake = {
        "items": [
            {"metadata": {"name": "web-1", "namespace": "team-a"}},
            {"metadata": {"name": "web-1", "namespace": "team-b"}},
            {"metadata": {"name": "web-1", "namespace": "team-a"}},  # duplicate ns
            {"metadata": {"name": "api-1", "namespace": "team-a"}},
            {"metadata": {"name": "no-ns"}},  # malformed
        ]
    }
    _seed_cluster_state("pods", fake)

    ns_for_web = cluster_state.find_resource_namespaces("pods", "web-1")
    assert ns_for_web == ["team-a", "team-b"], f"expected sorted unique namespaces, got {ns_for_web}"

    ns_for_api = cluster_state.find_resource_namespaces("pods", "api-1")
    assert ns_for_api == ["team-a"]

    ns_missing = cluster_state.find_resource_namespaces("pods", "nope")
    assert ns_missing == []

    ns_empty_name = cluster_state.find_resource_namespaces("pods", "")
    assert ns_empty_name == []


# Phase6: pod_scan migration


def test_pod_scan_uses_cluster_state_when_available():
    cluster_state.invalidate_all()
    fake = {
        "items": [
            {"metadata": {"name": "p1", "namespace": "ns-1"}},
            {"metadata": {"name": "p1", "namespace": "ns-2"}},
        ]
    }
    _seed_cluster_state("pods", fake)

    namespaces = pod_scan._find_pod_namespaces("p1")
    assert namespaces == ["ns-1", "ns-2"]


def test_pod_scan_returns_empty_for_missing_pod():
    cluster_state.invalidate_all()
    _seed_cluster_state("pods", {"items": []})
    assert pod_scan._find_pod_namespaces("nonexistent") == []


# Phase6: event_stream signal emission


def test_event_stream_emits_signal_for_warning():
    _reset_all()
    saved_flag = event_stream._EMIT_SIGNALS
    event_stream._EMIT_SIGNALS = True
    try:
        event_stream._maybe_emit_signal(
            {
                "ts": _ts(0),
                "namespace": "team-a",
                "object_kind": "Pod",
                "object_name": "web-1",
                "type": "Warning",
                "severity": "warning",
                "reason": "FailedScheduling",
                "message": "0/3 nodes are available",
                "count": 2,
                "id": "uid-1",
                "source": "scheduler",
            }
        )
    finally:
        event_stream._EMIT_SIGNALS = saved_flag

    sigs = signal_bus.recent(limit=10)
    assert len(sigs) == 1
    s = sigs[0]
    assert s.kind == Kind.EVENT
    assert s.entity == "team-a/Pod/web-1"
    assert s.source == "event_stream"
    # Severity.parse maps "warning" → MEDIUM (no WARNING enum member)
    assert s.severity == Severity.MEDIUM
    assert "FailedScheduling" in s.title
    assert s.attrs.get("reason") == "FailedScheduling"
    assert s.attrs.get("count") == 2


def test_event_stream_emits_signal_for_critical():
    _reset_all()
    saved_flag = event_stream._EMIT_SIGNALS
    event_stream._EMIT_SIGNALS = True
    try:
        event_stream._maybe_emit_signal(
            {
                "ts": _ts(0),
                "namespace": "default",
                "object_kind": "Pod",
                "object_name": "api-1",
                "type": "Warning",
                "severity": "critical",  # critical reason like OOMKilled
                "reason": "OOMKilled",
                "message": "Container killed by OOM",
            }
        )
    finally:
        event_stream._EMIT_SIGNALS = saved_flag

    sigs = signal_bus.recent(limit=10)
    assert len(sigs) == 1
    assert sigs[0].severity == Severity.CRITICAL


def test_event_stream_skips_info_severity():
    _reset_all()
    saved_flag = event_stream._EMIT_SIGNALS
    event_stream._EMIT_SIGNALS = True
    try:
        event_stream._maybe_emit_signal(
            {
                "ts": _ts(0),
                "namespace": "default",
                "object_kind": "Pod",
                "object_name": "ok-1",
                "type": "Normal",
                "severity": "info",
                "reason": "Started",
            }
        )
    finally:
        event_stream._EMIT_SIGNALS = saved_flag
    assert len(signal_bus.recent(limit=10)) == 0, "info-level events must NOT hit the bus"


def test_event_stream_respects_emit_disable_flag():
    _reset_all()
    saved_flag = event_stream._EMIT_SIGNALS
    event_stream._EMIT_SIGNALS = False
    try:
        event_stream._maybe_emit_signal(
            {
                "ts": _ts(0),
                "namespace": "default",
                "object_kind": "Pod",
                "object_name": "x",
                "type": "Warning",
                "severity": "warning",
                "reason": "FailedMount",
            }
        )
    finally:
        event_stream._EMIT_SIGNALS = saved_flag
    assert len(signal_bus.recent(limit=10)) == 0


def test_event_stream_emit_failure_does_not_raise():
    """Even with malformed input, emission must NEVER raise."""
    _reset_all()
    saved_flag = event_stream._EMIT_SIGNALS
    event_stream._EMIT_SIGNALS = True
    try:
        # Missing required fields shouldn't crash:
        event_stream._maybe_emit_signal({"severity": "warning"})
        event_stream._maybe_emit_signal({})
    finally:
        event_stream._EMIT_SIGNALS = saved_flag
    # No assertions on bus content; the test passes if no exception was raised.


# Phase6: event_stream snapshot via cluster_state


def test_fetch_snapshot_uses_cluster_state_when_available():
    _reset_all()
    cluster_state.invalidate_all()
    now_iso = _ts(0)
    fake = {
        "items": [
            {
                "kind": "Event",
                "metadata": {"uid": "u1", "namespace": "ns1", "creationTimestamp": now_iso},
                "type": "Warning",
                "reason": "FailedScheduling",
                "message": "0/3 nodes available",
                "involvedObject": {"kind": "Pod", "name": "p1", "namespace": "ns1"},
                "count": 1,
            },
            {
                "kind": "Event",
                "metadata": {"uid": "u2", "namespace": "ns2", "creationTimestamp": now_iso},
                "type": "Normal",
                "reason": "Started",
                "message": "Container started",
                "involvedObject": {"kind": "Pod", "name": "p2", "namespace": "ns2"},
                "count": 1,
            },
        ]
    }
    _seed_cluster_state("events", fake)

    saved_use = event_stream._USE_CLUSTER_STATE
    saved_emit = event_stream._EMIT_SIGNALS
    event_stream._USE_CLUSTER_STATE = True
    event_stream._EMIT_SIGNALS = True
    try:
        events = event_stream.fetch_snapshot(limit=200)
    finally:
        event_stream._USE_CLUSTER_STATE = saved_use
        event_stream._EMIT_SIGNALS = saved_emit

    # Both events were parsed and returned (newest-first)
    assert len(events) == 2
    reasons = {e["reason"] for e in events}
    assert reasons == {"FailedScheduling", "Started"}

    # Only the warning hit the bus
    sigs = signal_bus.recent(limit=10)
    assert len(sigs) == 1
    assert sigs[0].attrs.get("reason") == "FailedScheduling"


# End-to-end:events → bus → correlator → rca_bridge


def test_e2e_events_to_rca_via_bridge():
    """Synthetic K8s events flow through event_stream → bus → correlator → bridge."""
    _reset_all()
    cluster_state.invalidate_all()
    now_iso = _ts(0)
    fake = {
        "items": [
            {
                "kind": "Event",
                "metadata": {"uid": f"u{i}", "namespace": "default", "creationTimestamp": now_iso},
                "type": "Warning",
                "reason": "BackOff",
                "message": f"Back-off restarting failed container ({i})",
                "involvedObject": {"kind": "Pod", "name": "api-1", "namespace": "default"},
                "count": 1,
            }
            for i in range(4)
        ]
    }
    _seed_cluster_state("events", fake)

    saved_use = event_stream._USE_CLUSTER_STATE
    saved_emit = event_stream._EMIT_SIGNALS
    event_stream._USE_CLUSTER_STATE = True
    event_stream._EMIT_SIGNALS = True
    try:
        # 1) Snapshot pulls events from cluster_state and emits to bus
        evts = event_stream.fetch_snapshot(limit=200)
        assert len(evts) == 4

        # 2) Correlator picks them up
        correlation_v2.correlate(window_s=600)
        hyps = correlation_v2.recent_hypotheses()
        crash = [h for h in hyps if h.pattern == "crash_loop"]
        assert crash, f"expected crash_loop hypothesis from BackOff events; got: {[h.pattern for h in hyps]}"

        # 3) Bridge produces a renderable RCA result
        out = rca_bridge.explain_hypothesis(crash[0].id)
        assert out is not None
        assert out["structured"]["issues"][0]["pattern"] == "crash_loop"
        assert out["structured"]["issues"][0]["entity"] == "default/Pod/api-1"
    finally:
        event_stream._USE_CLUSTER_STATE = saved_use
        event_stream._EMIT_SIGNALS = saved_emit


# Standalonerunner


def _run_all():
    tests = [
        # Phase 5
        ("rca_bridge: shape parity (crash_loop)", test_to_rca_result_shape_for_crash_loop),
        ("rca_bridge: oom uses memory category", test_to_rca_result_oom_uses_memory_category),
        ("rca_bridge: security has no auto-remediate", test_to_rca_result_security_no_auto_remediation_in_fixes),
        ("rca_bridge: explain unknown id", test_explain_hypothesis_unknown_id),
        (
            "rca_bridge: includes decision_engine actions",
            test_explain_hypothesis_includes_remediation_actions_from_decision_engine,
        ),
        ("rca_bridge: explain by entity", test_explain_signal_burst_finds_recent_hypothesis),
        ("rca_bridge: auto_explain_recent filters", test_auto_explain_recent_filters),
        ("rca_bridge: LLM disabled by default", test_llm_polish_disabled_by_default),
        ("rca_bridge: LLM polish with stub agent", test_llm_polish_with_stub_agent),
        ("rca_bridge: LLM ERROR: graceful", test_llm_polish_handles_call_llm_error),
        ("rca_bridge: clear_llm_cache count", test_clear_llm_cache_returns_count),
        ("rca_bridge: stats shape", test_stats_shape),
        # Phase 6
        ("cluster_state.find_resource_namespaces", test_find_resource_namespaces_via_stub_fetcher),
        ("pod_scan uses cluster_state", test_pod_scan_uses_cluster_state_when_available),
        ("pod_scan empty for missing pod", test_pod_scan_returns_empty_for_missing_pod),
        ("event_stream emits warning", test_event_stream_emits_signal_for_warning),
        ("event_stream emits critical", test_event_stream_emits_signal_for_critical),
        ("event_stream skips info severity", test_event_stream_skips_info_severity),
        ("event_stream respects EMIT_SIGNALS=false", test_event_stream_respects_emit_disable_flag),
        ("event_stream emit never raises", test_event_stream_emit_failure_does_not_raise),
        ("fetch_snapshot via cluster_state", test_fetch_snapshot_uses_cluster_state_when_available),
        ("end-to-end events → bus → bridge", test_e2e_events_to_rca_via_bridge),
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
