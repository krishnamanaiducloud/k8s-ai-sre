"""
test_phase_1_2.py — Regression tests for cluster_state + signal_bus.

Designed to run against the live cluster the user is connected to (uses
real `kubectl get` calls). Each test is small, fast, and idempotent.

Run with:
    python -m pytest tests/test_phase_1_2.py -v          # if pytest installed
    python tests/test_phase_1_2.py                       # standalone fallback

The standalone runner is intentional — these tests are a smoke harness for
operations engineers who may not have a pytest install in their toolchain.
"""

from __future__ import annotations

import os
import sys
import time
import threading
import tempfile

# Allow running from project root or tests/ directory
_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import cluster_state
import signal_bus
from signal_bus import Signal, Severity, Kind


# Sentinel raised by live-cluster tests when kubectl is unreachable. The
# standalone runner catches it as SKIP (not FAIL), since the tests are
# documented to run against the real cluster the user is connected to.
class _SkipTest(Exception):
    pass


def _skip_test(reason: str) -> None:
    """Skip in pytest, but keep the standalone runner dependency-free."""
    if "pytest" in sys.modules:
        import pytest

        pytest.skip(reason)
    raise _SkipTest(reason)


def _require_live_kubectl():
    """Probe that cluster_state can actually reach kubectl. Raise _SkipTest
    if not — lets the runner print a SKIP marker instead of failing.

    We do this by forcing a fresh fetch and checking whether it produced a
    miss (success) or an error (kubectl absent / context lost / timeout).
    """
    cluster_state.invalidate_all()
    before = cluster_state.stats()
    cluster_state.get_pods()
    after = cluster_state.stats()
    if after["misses"] == before["misses"] and after["errors"] > before["errors"]:
        _skip_test("kubectl unreachable — live-cluster test skipped")


# cluster_statetests


def test_cluster_state_basic_pods_fetch():
    """get_pods() returns a list and populates the cache."""
    _require_live_kubectl()
    cluster_state.invalidate_all()
    before = cluster_state.stats()
    pods = cluster_state.get_pods()
    assert isinstance(pods, list), "get_pods must return list"
    after = cluster_state.stats()
    assert after["misses"] == before["misses"] + 1, "first call must be a miss"
    assert after["hits"] == before["hits"], "first call must not be a hit"


def test_cluster_state_cache_hit():
    """Second call within TTL must hit the cache, not re-fetch."""
    _require_live_kubectl()
    cluster_state.invalidate_all()
    cluster_state.get_pods(max_age_s=60)
    before = cluster_state.stats()
    cluster_state.get_pods(max_age_s=60)
    after = cluster_state.stats()
    assert after["hits"] > before["hits"], "second call must be a hit"


def test_cluster_state_namespace_uses_all_cache():
    """Namespace-scoped read with fresh _all_ cache must NOT issue extra kubectl call."""
    cluster_state.invalidate_all()
    cluster_state.get_pods()  # warms _all_ cache
    misses_before = cluster_state.stats()["misses"]
    cluster_state.get_pods(namespace="default")  # should filter from _all_
    cluster_state.get_pods(namespace="kube-system")
    misses_after = cluster_state.stats()["misses"]
    assert misses_after == misses_before, (
        f"namespace reads must reuse _all_ cache; misses went {misses_before} -> {misses_after}"
    )


def test_cluster_state_stale_serve_on_failure():
    """If a refresh fails, callers get the previous stale entry, not nothing."""
    cluster_state.invalidate_all()
    pods = cluster_state.get_pods()
    if not pods:
        return  # nothing to assert against; cluster has zero pods (unlikely)
    # Force expiry by passing max_age_s=0 then break the fetcher temporarily.
    import kubectl_tool

    saved = kubectl_tool.run

    def broken(*a, **kw):
        raise RuntimeError("simulated kubectl outage")

    try:
        kubectl_tool.run = broken  # type: ignore[assignment]
        # Re-import to ensure cluster_state picks up the patched fn
        # (cluster_state captured a reference at import time, so we patch its ref too)
        cluster_state._kubectl_run = broken  # type: ignore[attr-defined]
        served = cluster_state.get_pods(max_age_s=0)  # forces refresh
        assert served == pods, "must serve stale on refresh failure"
        s = cluster_state.stats()
        assert s["stale_serves"] >= 1, "stale_serves counter must increment"
    finally:
        kubectl_tool.run = saved  # type: ignore[assignment]
        cluster_state._kubectl_run = saved  # type: ignore[attr-defined]


def test_cluster_state_stats_shape():
    """stats() result has all the keys downstream UIs/dashboards expect."""
    cluster_state.invalidate_all()
    cluster_state.get_pods()
    s = cluster_state.stats()
    for key in ("hits", "misses", "errors", "entries", "uptime_s", "by_resource"):
        assert key in s, f"stats() missing key {key!r}"


def test_cluster_state_indexed_lookups():
    """Index helpers find pods by label / by service selector / by name."""
    pods = cluster_state.get_pods()
    if not pods:
        return
    # Pick the first pod with at least one label and look it back up
    sample = next((p for p in pods if (p.get("metadata", {}).get("labels") or {})), None)
    if not sample:
        return
    md = sample["metadata"]
    found = cluster_state.find_pod(md["namespace"], md["name"])
    assert found is not None and found["metadata"]["name"] == md["name"]
    # Label query must include the sample pod
    label = next(iter(md.get("labels", {}).items()))
    matches = cluster_state.get_pods_by_label({label[0]: label[1]}, namespace=md["namespace"])
    assert any(p["metadata"]["name"] == md["name"] for p in matches)


# signal_bustests


def test_signal_emit_and_recent():
    signal_bus.clear()
    signal_bus.emit_quick(
        source="test",
        kind="event",
        severity="high",
        entity="default/Pod/test-pod",
        title="probe-failure",
    )
    sigs = signal_bus.recent(limit=10)
    assert len(sigs) == 1
    assert sigs[0].source == "test"
    assert sigs[0].entity == "default/Pod/test-pod"
    assert sigs[0].severity == Severity.HIGH


def test_signal_dedup_within_window():
    signal_bus.clear()
    signal_bus.configure(dedup_window_s=60)
    accepted_1 = signal_bus.emit_quick("test", "event", "high", "default/Pod/x", "same-title")
    accepted_2 = signal_bus.emit_quick("test", "event", "high", "default/Pod/x", "same-title")
    assert accepted_1 is True
    assert accepted_2 is False
    s = signal_bus.stats()
    assert s["deduped"] == 1
    assert s["emitted"] == 1


def test_signal_dedup_bypass_with_zero_window():
    signal_bus.clear()
    a = signal_bus.emit_quick("t", "event", "high", "ns/Pod/x", "x", dedup_window_s=0)
    b = signal_bus.emit_quick("t", "event", "high", "ns/Pod/x", "x", dedup_window_s=0)
    assert a is True and b is True


def test_signal_subscriber_filters():
    """Subscriber receives only signals matching its filter."""
    signal_bus.clear()
    received = []
    unsub = signal_bus.subscribe(
        lambda s: received.append(s),
        kinds=["metric"],
        min_severity="high",
    )
    try:
        signal_bus.emit_quick("t", "event", "high", "ns/Pod/x", "drop-different-kind")
        signal_bus.emit_quick("t", "metric", "low", "ns/Pod/y", "drop-low-severity")
        signal_bus.emit_quick("t", "metric", "critical", "ns/Pod/z", "keep")
    finally:
        unsub()
    assert len(received) == 1
    assert received[0].title == "keep"


def test_signal_subscriber_isolation():
    """An exception in one subscriber must not break others or the bus."""
    signal_bus.clear()
    received = []

    def bad(_):
        raise RuntimeError("subscriber boom")

    unsub_bad = signal_bus.subscribe(bad)
    unsub_good = signal_bus.subscribe(lambda s: received.append(s))
    try:
        signal_bus.emit_quick("t", "event", "high", "ns/Pod/a", "x")
        assert len(received) == 1
        assert signal_bus.stats()["subscriber_errors"] >= 1
    finally:
        unsub_bad()
        unsub_good()


def test_signal_severity_parse_aliases():
    """Severity.parse handles strings, ints, and SRE-style aliases."""
    assert signal_bus.Severity.parse("HIGH") == Severity.HIGH
    assert signal_bus.Severity.parse("warning") == Severity.MEDIUM
    assert signal_bus.Severity.parse("P1") == Severity.HIGH
    assert signal_bus.Severity.parse(5) == Severity.CRITICAL
    assert signal_bus.Severity.parse(99) == Severity.CRITICAL  # clamped
    assert signal_bus.Severity.parse(-3) == Severity.INFO  # clamped
    assert signal_bus.Severity.parse(None) == Severity.MEDIUM  # default


def test_signal_recent_filters():
    signal_bus.clear()
    signal_bus.emit_quick("a", "event", "low", "ns/Pod/x", "skip-1")
    signal_bus.emit_quick("b", "metric", "high", "ns/Pod/y", "keep-1")
    signal_bus.emit_quick("a", "metric", "critical", "ns/Pod/z", "keep-2")
    out = signal_bus.recent(min_severity="high", kinds=["metric"])
    titles = {s.title for s in out}
    assert titles == {"keep-1", "keep-2"}


def test_signal_group_by_entity():
    signal_bus.clear()
    signal_bus.emit_quick("a", "event", "high", "ns/Pod/x", "e1")
    signal_bus.emit_quick("b", "metric", "high", "ns/Pod/x", "m1")
    signal_bus.emit_quick("c", "trace", "high", "ns/Pod/y", "t1")
    groups = signal_bus.group_by_entity(since_s=60)
    assert len(groups["ns/Pod/x"]) == 2
    assert len(groups["ns/Pod/y"]) == 1


def test_signal_sqlite_sink_roundtrip():
    """SQLiteSink persists signals and queries return them back.

    On Windows SQLite can briefly hold the .db file even after every
    connection's `with` block exits, so we (a) explicitly unsubscribe
    the sink before the temp dir is cleaned up and (b) tolerate cleanup
    errors with ignore_cleanup_errors=True (Python 3.10+)."""
    signal_bus.clear()
    # ignore_cleanup_errors handles the Windows SQLite handle race.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        path = os.path.join(d, "signals.db")
        sink = signal_bus.SQLiteSink(path)
        unsub = signal_bus.subscribe(sink)
        try:
            signal_bus.emit_quick(
                "rbac",
                "security",
                "critical",
                "default/SA/admin",
                "cluster-admin binding",
                attrs={"binding": "cluster-admin"},
            )
            signal_bus.emit_quick("scan", "security", "low", "default/Pod/x", "low-cve", attrs={"cve": "CVE-2024-0000"})
            time.sleep(0.05)  # let writer flush
            rows = sink.query(min_severity="high")
            assert len(rows) == 1
            assert rows[0]["entity"] == "default/SA/admin"
            assert rows[0]["attrs"]["binding"] == "cluster-admin"
        finally:
            unsub()


def test_signal_concurrent_emission_no_race():
    """Multiple threads emitting simultaneously: no lost or corrupted signals."""
    signal_bus.clear()
    signal_bus.configure(dedup_window_s=0)  # disable dedup so all are kept
    N = 50
    THREADS = 8

    def worker(worker_id):
        for i in range(N):
            signal_bus.emit_quick(
                "stress",
                "metric",
                "high",
                f"ns/Pod/w{worker_id}-i{i}",
                f"signal-{worker_id}-{i}",
            )

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    s = signal_bus.stats()
    assert s["emitted"] == N * THREADS, f"expected {N * THREADS}, got {s['emitted']}"


# Standalonerunner


def _run_all():
    tests = [
        ("cluster_state basic fetch", test_cluster_state_basic_pods_fetch),
        ("cluster_state cache hit", test_cluster_state_cache_hit),
        ("cluster_state ns reuses _all_ cache", test_cluster_state_namespace_uses_all_cache),
        ("cluster_state serves stale on fail", test_cluster_state_stale_serve_on_failure),
        ("cluster_state stats shape", test_cluster_state_stats_shape),
        ("cluster_state indexed lookups", test_cluster_state_indexed_lookups),
        ("signal emit + recent", test_signal_emit_and_recent),
        ("signal dedup window", test_signal_dedup_within_window),
        ("signal dedup bypass on window=0", test_signal_dedup_bypass_with_zero_window),
        ("signal subscriber filters", test_signal_subscriber_filters),
        ("signal subscriber isolation", test_signal_subscriber_isolation),
        ("signal severity parse aliases", test_signal_severity_parse_aliases),
        ("signal recent filters", test_signal_recent_filters),
        ("signal group_by_entity", test_signal_group_by_entity),
        ("signal sqlite sink roundtrip", test_signal_sqlite_sink_roundtrip),
        ("signal concurrent emission", test_signal_concurrent_emission_no_race),
    ]
    passed = failed = skipped = 0
    for label, fn in tests:
        try:
            fn()
            print(f"  PASS  {label}")
            passed += 1
        except _SkipTest as e:
            print(f"  SKIP  {label}  ({e})")
            skipped += 1
        except AssertionError as e:
            print(f"  FAIL  {label}\n        {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR {label}\n        {type(e).__name__}: {e}")
            failed += 1
    tail = f"\n{passed} passed, {failed} failed"
    if skipped:
        tail += f", {skipped} skipped"
    print(tail)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(_run_all())
