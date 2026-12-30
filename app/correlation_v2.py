"""
correlation_v2.py — Deterministic signal correlator (Phase 3).

Joins normalized signals from `signal_bus` into `IncidentHypothesis` records
with **numeric, repeatable confidence**. Pure-Python rules engine; LLM-free.

Why deterministic-first?
------------------------
Probabilistic LLM reasoning is great for narration but a poor fit for the
hot path of an SRE platform: it's slow, non-reproducible, and adds a hard
dependency on a model service. This module produces hypotheses from rules
that any engineer can read, review, and adjust. An LLM may *enrich* a
hypothesis later (Phase 5), but it never *decides*.

How it works
------------
1.  Pull recent signals from `signal_bus` (default: last 10 minutes).
2.  Group them by entity (canonical "ns/Kind/name") and owner (Pod →
    owning Deployment via cluster_state).
3.  Run a fixed pipeline of rules in priority order. Each rule that fires
    produces zero or more `IncidentHypothesis` records.
4.  Score each hypothesis: base from max severity + co-occurrence boost +
    kind-diversity boost + temporal proximity boost. Result is in [0, 1].
5.  Stable-id the hypothesis by (pattern, root_entity) so re-runs UPDATE
    the existing record instead of creating duplicates — this is what
    lets dashboards show one row per real incident.

Backward-compat
---------------
- The legacy `correlation_engine.py` (105 KB) is left untouched. Both
  modules can run side-by-side. correlation_v2 is the new deterministic
  path; correlation_engine remains for whatever still calls it.
- `signal_bus`, `cluster_state` are the only required deps. Both are
  Phase 1+2 modules already in place.

Public API
----------
    import correlation_v2

    # Pull-mode: compute hypotheses from current bus state
    hyps = correlation_v2.correlate(window_s=600)

    # Read-mode: get the cached set
    recent = correlation_v2.recent_hypotheses(min_confidence=0.3, since_s=3600)
    one    = correlation_v2.get("hyp_<id>")

    # Optional: periodic background correlator
    correlation_v2.start_background(interval_s=30)
    correlation_v2.stop_background()

    # Stats / observability
    stats = correlation_v2.stats()
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

try:
    import signal_bus
    from signal_bus import Signal, Severity, Kind, normalize_entity, ts_to_epoch
except ImportError as _e:  # pragma: no cover
    raise RuntimeError("correlation_v2 requires signal_bus") from _e

import k8s_resources as _k8s_res

try:
    import cluster_state
except ImportError:  # pragma: no cover
    cluster_state = None  # type: ignore[assignment]

log = logging.getLogger(__name__)


# IncidentHypothesis


@dataclass
class IncidentHypothesis:
    """One correlated incident across N signals.

    `id` is stable across re-correlation runs: the same root_entity + pattern
    yields the same id, so dashboards show a single row that updates over
    time (with new signals appended) rather than churning duplicates.
    """

    id: str  # stable hash of pattern + root_entity
    pattern: str  # which rule produced this
    title: str  # short human-readable summary
    severity: Severity  # max severity across constituent signals
    confidence: float  # 0.0 .. 1.0 deterministic

    root_entity: str  # canonical "ns/Kind/name"
    related_entities: List[str]  # other entities pulled in by the rule

    signal_ids: List[str]  # references to signals on the bus
    signal_count: int  # quick read for UIs

    rationale: List[str]  # bullet evidence for the operator
    first_seen: str  # ISO-8601 of earliest signal
    last_seen: str  # ISO-8601 of newest signal
    created_at: str  # when correlator first produced this
    updated_at: str  # last re-correlation that touched it

    # Distribution snapshots (cheap to compute, useful for UIs)
    by_kind: Dict[str, int] = field(default_factory=dict)
    by_source: Dict[str, int] = field(default_factory=dict)
    by_severity: Dict[int, int] = field(default_factory=dict)

    # Optional: links into other systems (filled by enrichment passes later)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = int(self.severity)
        return d


# Configuration

# Default time window for "recent" signals fed into the correlator.
_DEFAULT_WINDOW_S = 600

# Confidence-score weights. All sum to a max of 1.0; base severity already
# delivers up to 0.6 so the boosts add headroom up to 1.0.
_W_BASE = 0.60  # max(severity) / 5  → up to 0.60 (5/5 * 0.60)
_W_COOCCUR = 0.20  # 0.05 per extra signal beyond 1, capped 0.20
_W_DIVERSITY = 0.10  # 0.05 per extra distinct kind, capped 0.10
_W_TEMPORAL = 0.10  # 0.10 if signals span < 60s, 0.05 if < 300s, else 0
# (Total cap: 1.00)

# Patterns labels — used as part of stable hypothesis IDs.
PATTERN_SAME_ENTITY = "same_entity"
PATTERN_OWNER_ROLLUP = "owner_rollup"
PATTERN_CASCADE_FAILURE = "cascade_failure"
PATTERN_CRASH_LOOP = "crash_loop"
PATTERN_OOM_LOOP = "oom_loop"
PATTERN_SECURITY_RUNTIME = "security_runtime"
PATTERN_DEPLOY_REGRESSION = "deploy_regression"


# Hypothesisstore

_store: Dict[str, IncidentHypothesis] = {}
_lock = threading.Lock()

_stats: Dict[str, Any] = {
    "runs": 0,
    "hypotheses_emitted": 0,
    "hypotheses_updated": 0,
    "last_run_ms": 0.0,
    "last_run_at": "",
    "by_pattern": {},
    "started_at": time.time(),
}


# Helpers


def _parse_entity(entity: str) -> Tuple[str, str, str]:
    """'ns/Kind/name' → ('ns', 'Kind', 'name')."""
    return _k8s_res.parse_entity(entity)


def _stable_id(pattern: str, root_entity: str) -> str:
    """Deterministic hash so re-runs update the same hypothesis."""
    h = hashlib.sha256()
    h.update(pattern.encode("utf-8"))
    h.update(b"|")
    h.update(root_entity.encode("utf-8"))
    return f"hyp_{h.hexdigest()[:16]}"


def _now_iso() -> str:
    """Current UTC time as ISO-8601 string."""
    return _k8s_res.now_iso()


def _max_severity(signals: Iterable[Signal]) -> Severity:
    sigs = list(signals)
    if not sigs:
        return Severity.INFO
    return Severity(max(int(s.severity) for s in sigs))


def _earliest_latest(signals: Iterable[Signal]) -> Tuple[str, str]:
    """Return (first_seen, last_seen) ISO timestamps from signal list."""
    sigs = list(signals)
    if not sigs:
        now = _now_iso()
        return (now, now)
    epochs = [(ts_to_epoch(s.ts) or 0.0, s.ts) for s in sigs]
    epochs.sort(key=lambda x: x[0])
    return (epochs[0][1], epochs[-1][1])


def _score(signals: List[Signal]) -> float:
    """Deterministic confidence score in [0, 1].

    Components (all bounded so total ≤ 1.0):
      - base       : max severity / 5  * W_BASE      → up to 0.60
      - cooccur    : (n-1) capped       * 0.05       → up to 0.20 (≥ 5 signals)
      - diversity  : (kinds-1) capped   * 0.05       → up to 0.10 (≥ 3 kinds)
      - temporal   : tight=0.10, mid=0.05            → up to 0.10
    """
    if not signals:
        return 0.0

    max_sev = max(int(s.severity) for s in signals)
    base = (max_sev / 5.0) * _W_BASE

    n_extra = max(0, len(signals) - 1)
    cooccur = min(_W_COOCCUR, n_extra * 0.05)

    kinds = {s.kind for s in signals}
    diversity = min(_W_DIVERSITY, max(0, len(kinds) - 1) * 0.05)

    if len(signals) >= 2:
        epochs = sorted(filter(None, (ts_to_epoch(s.ts) for s in signals)))
        spread = (epochs[-1] - epochs[0]) if epochs else 9999
        if spread <= 60:
            temporal = _W_TEMPORAL
        elif spread <= 300:
            temporal = _W_TEMPORAL / 2
        else:
            temporal = 0.0
    else:
        temporal = 0.0

    return min(1.0, base + cooccur + diversity + temporal)


def _distributions(signals: List[Signal]) -> Tuple[Dict[str, int], Dict[str, int], Dict[int, int]]:
    """Return (by_kind, by_source, by_severity) histograms for a UI."""
    by_kind: Dict[str, int] = Counter()
    by_source: Dict[str, int] = Counter()
    by_severity: Dict[int, int] = Counter()
    for s in signals:
        by_kind[s.kind.value] += 1
        by_source[s.source] += 1
        by_severity[int(s.severity)] += 1
    return dict(by_kind), dict(by_source), dict(by_severity)


def _owner_of_pod(namespace: str, pod_name: str) -> Optional[Tuple[str, str]]:
    """Return (Kind, name) of a pod's controller via cluster_state.

    Walks ownerReferences: Pod → ReplicaSet → Deployment (the common case).
    Returns None if cluster_state isn't available or owners can't be resolved.
    """
    if cluster_state is None:
        return None
    try:
        pod = cluster_state.find_pod(namespace, pod_name, max_age_s=120)
    except Exception:
        return None
    if not pod:
        return None
    refs = (pod.get("metadata", {}) or {}).get("ownerReferences", []) or []
    if not refs:
        return None
    parent = refs[0]
    pkind = parent.get("kind", "")
    pname = parent.get("name", "")
    if pkind == "ReplicaSet" and pname:
        # One more hop: ReplicaSet → Deployment
        try:
            for rs in cluster_state.get_replicasets(namespace, max_age_s=120):
                if rs.get("metadata", {}).get("name") == pname:
                    rs_refs = (rs.get("metadata", {}) or {}).get("ownerReferences", []) or []
                    if rs_refs:
                        return (rs_refs[0].get("kind", ""), rs_refs[0].get("name", ""))
                    break
        except Exception:
            pass
        return ("ReplicaSet", pname)
    return (pkind, pname) if pkind and pname else None


def _build_hypothesis(
    pattern: str,
    root_entity: str,
    title: str,
    signals: List[Signal],
    related_entities: Optional[List[str]] = None,
    rationale: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> IncidentHypothesis:
    """Construct an IncidentHypothesis with a stable id + computed confidence."""
    first, last = _earliest_latest(signals)
    by_kind, by_source, by_severity = _distributions(signals)
    hyp_id = _stable_id(pattern, root_entity)
    return IncidentHypothesis(
        id=hyp_id,
        pattern=pattern,
        title=title,
        severity=_max_severity(signals),
        confidence=round(_score(signals), 3),
        root_entity=root_entity,
        related_entities=sorted(set(related_entities or [])),
        signal_ids=[s.id for s in signals],
        signal_count=len(signals),
        rationale=rationale or [],
        first_seen=first,
        last_seen=last,
        created_at=_now_iso(),  # may be overwritten by upsert if existing
        updated_at=_now_iso(),
        by_kind=by_kind,
        by_source=by_source,
        by_severity=by_severity,
        metadata=metadata or {},
    )


def _upsert(hyp: IncidentHypothesis) -> bool:
    """Insert or merge a hypothesis. Returns True if newly created, False if updated."""
    with _lock:
        existing = _store.get(hyp.id)
        if existing is None:
            _store[hyp.id] = hyp
            _stats["hypotheses_emitted"] += 1
            _stats["by_pattern"][hyp.pattern] = _stats["by_pattern"].get(hyp.pattern, 0) + 1
            return True
        # Merge: preserve created_at; refresh everything else.
        hyp.created_at = existing.created_at
        # Union signal_ids (in case rules contributed disjoint sets across runs)
        merged_ids = list(dict.fromkeys(existing.signal_ids + hyp.signal_ids))
        hyp.signal_ids = merged_ids
        hyp.signal_count = len(merged_ids)
        _store[hyp.id] = hyp
        _stats["hypotheses_updated"] += 1
        return False


# Rulesengine
#
# Each rule receives:
#   * grouped: Dict[entity, List[Signal]]
# and returns a list of IncidentHypothesis records.
#
# Rules may overlap: a pod can produce a same_entity hypothesis AND get
# rolled into an owner_rollup hypothesis. The decision_engine and UI
# decide which to surface.
#
# Order matters only for the by_pattern stats; hypotheses are not
# deduplicated across rules (different patterns ARE different hypotheses).


def _rule_same_entity(grouped: Dict[str, List[Signal]]) -> List[IncidentHypothesis]:
    """Trivial rule: any entity with ≥ 2 signals → one hypothesis.

    Single-signal entities are skipped — they're pass-through events that
    don't yet warrant correlation. Decision engine handles them via direct
    severity routing if needed.
    """
    out: List[IncidentHypothesis] = []
    for entity, sigs in grouped.items():
        if len(sigs) < 2:
            continue
        rationale = [
            f"{len(sigs)} signals on {entity} within window",
            f"kinds: {', '.join(sorted({s.kind.value for s in sigs}))}",
            f"sources: {', '.join(sorted({s.source for s in sigs}))}",
        ]
        # Build a short title from the most-severe signal's title.
        peak = max(sigs, key=lambda s: int(s.severity))
        title = f"Multiple signals on {entity}: {peak.title}"
        out.append(
            _build_hypothesis(
                pattern=PATTERN_SAME_ENTITY,
                root_entity=entity,
                title=title,
                signals=sigs,
                rationale=rationale,
            )
        )
    return out


def _rule_owner_rollup(grouped: Dict[str, List[Signal]]) -> List[IncidentHypothesis]:
    """Roll pod-level signals up to their owning Deployment / StatefulSet.

    If multiple pods of the same Deployment fire signals in the window,
    that's a deployment-wide problem, not a per-pod one — so we surface
    it at the Deployment level with all child pod signals attached.
    """
    if cluster_state is None:
        return []

    by_owner: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"signals": [], "pods": set()})
    for entity, sigs in grouped.items():
        ns, kind, name = _parse_entity(entity)
        if kind != "Pod" or not name or not ns:
            continue
        owner = _owner_of_pod(ns, name)
        if not owner:
            continue
        owner_kind, owner_name = owner
        if not owner_kind or not owner_name:
            continue
        owner_entity = normalize_entity(ns, owner_kind, owner_name)
        by_owner[owner_entity]["signals"].extend(sigs)
        by_owner[owner_entity]["pods"].add(entity)

    out: List[IncidentHypothesis] = []
    for owner_entity, agg in by_owner.items():
        pods = agg["pods"]
        sigs = agg["signals"]
        if len(pods) < 2:
            # Only one pod misbehaving — same_entity rule already covers it.
            continue
        rationale = [
            f"{len(pods)} pods of {owner_entity} firing signals",
            f"{len(sigs)} signals total",
            f"kinds: {', '.join(sorted({s.kind.value for s in sigs}))}",
        ]
        peak = max(sigs, key=lambda s: int(s.severity))
        title = f"Workload-wide issue on {owner_entity}: {peak.title}"
        out.append(
            _build_hypothesis(
                pattern=PATTERN_OWNER_ROLLUP,
                root_entity=owner_entity,
                title=title,
                signals=sigs,
                related_entities=sorted(pods),
                rationale=rationale,
                metadata={"affected_pod_count": len(pods)},
            )
        )
    return out


def _rule_crash_loop(grouped: Dict[str, List[Signal]]) -> List[IncidentHypothesis]:
    """Detect repeated crash/restart events on the same entity.

    Trigger: ≥ 3 EVENT-kind signals whose title or attrs mention BackOff /
    CrashLoop / restart on the same entity within the window.
    """
    pat_keywords = ("crashloopbackoff", "backoff", "restart", "containercannotrun", "imagepullbackoff")
    out: List[IncidentHypothesis] = []
    for entity, sigs in grouped.items():
        crash_sigs = [
            s
            for s in sigs
            if s.kind == Kind.EVENT and any(k in s.title.lower() or k in str(s.attrs).lower() for k in pat_keywords)
        ]
        if len(crash_sigs) < 3:
            continue
        rationale = [
            f"{len(crash_sigs)} crash/restart events on {entity} within window",
            f"sample reasons: {', '.join(sorted({s.title[:40] for s in crash_sigs}))[:200]}",
        ]
        out.append(
            _build_hypothesis(
                pattern=PATTERN_CRASH_LOOP,
                root_entity=entity,
                title=f"Crash loop on {entity}",
                signals=crash_sigs,
                rationale=rationale,
                metadata={"crash_count": len(crash_sigs)},
            )
        )
    return out


def _rule_oom_loop(grouped: Dict[str, List[Signal]]) -> List[IncidentHypothesis]:
    """Detect OOMKilled events on the same entity, optionally + memory metric anomalies."""
    out: List[IncidentHypothesis] = []
    for entity, sigs in grouped.items():
        oom = [
            s
            for s in sigs
            if "oom" in s.title.lower()
            or "oom" in str(s.attrs).lower()
            or s.attrs.get("reason", "").lower() == "oomkilled"
        ]
        mem_metrics = [
            s for s in sigs if s.kind == Kind.METRIC and "mem" in (s.attrs.get("metric", "") + s.title).lower()
        ]
        all_relevant = oom + mem_metrics
        if len(oom) < 2 and not (oom and mem_metrics):
            continue
        rationale = [
            f"{len(oom)} OOMKilled events on {entity}",
            f"{len(mem_metrics)} corroborating memory metric signals",
        ]
        out.append(
            _build_hypothesis(
                pattern=PATTERN_OOM_LOOP,
                root_entity=entity,
                title=f"Memory exhaustion on {entity}",
                signals=all_relevant,
                rationale=rationale,
                metadata={"oom_count": len(oom)},
            )
        )
    return out


def _rule_cascade_failure(grouped: Dict[str, List[Signal]]) -> List[IncidentHypothesis]:
    """Detect a deploy event followed by an error spike within the window.

    Heuristic: if any DEPLOY-kind signal's timestamp precedes ≥ 3 high-severity
    signals on the same root entity (or its child pods, when we have rollup
    info via signal.attrs.deployment), it's a deploy-induced regression.
    """
    out: List[IncidentHypothesis] = []
    for entity, sigs in grouped.items():
        deploys = [s for s in sigs if s.kind == Kind.DEPLOY]
        errors = [s for s in sigs if s.severity >= Severity.HIGH and s.kind != Kind.DEPLOY]
        if not deploys or len(errors) < 3:
            continue
        deploy_epochs = sorted(filter(None, (ts_to_epoch(d.ts) for d in deploys)))
        if not deploy_epochs:
            continue
        deploy_t0 = deploy_epochs[0]
        post_deploy_errors = [e for e in errors if (ts_to_epoch(e.ts) or 0) > deploy_t0]
        if len(post_deploy_errors) < 3:
            continue
        rationale = [
            f"Deploy event at {deploys[0].ts} preceded {len(post_deploy_errors)} high-severity signals",
            f"sample post-deploy issues: {', '.join(sorted({e.title[:40] for e in post_deploy_errors[:3]}))}",
        ]
        all_relevant = deploys + post_deploy_errors
        out.append(
            _build_hypothesis(
                pattern=PATTERN_CASCADE_FAILURE,
                root_entity=entity,
                title=f"Deploy regression on {entity}",
                signals=all_relevant,
                rationale=rationale,
                metadata={
                    "deploy_count": len(deploys),
                    "post_error_count": len(post_deploy_errors),
                    "first_deploy_ts": deploys[0].ts,
                },
            )
        )
    return out


def _rule_security_runtime(grouped: Dict[str, List[Signal]]) -> List[IncidentHypothesis]:
    """Correlate a security finding with a runtime fault on the same entity.

    Triggers when an entity has both a SECURITY signal AND a non-security
    signal (event/metric/trace/log) at HIGH severity or above. This is the
    classic "we shipped a vuln and now we're seeing weird behavior" scenario
    that gets lost when scanners and runtime monitors don't talk to each other.
    """
    out: List[IncidentHypothesis] = []
    for entity, sigs in grouped.items():
        sec = [s for s in sigs if s.kind == Kind.SECURITY]
        runtime_high = [s for s in sigs if s.kind != Kind.SECURITY and s.severity >= Severity.HIGH]
        if not sec or not runtime_high:
            continue
        rationale = [
            f"{len(sec)} security findings on {entity}",
            f"{len(runtime_high)} concurrent high-severity runtime signals",
            f"top finding: {sec[0].title[:80]}",
        ]
        out.append(
            _build_hypothesis(
                pattern=PATTERN_SECURITY_RUNTIME,
                root_entity=entity,
                title=f"Security finding + runtime fault on {entity}",
                signals=sec + runtime_high,
                rationale=rationale,
                metadata={"security_count": len(sec), "runtime_high_count": len(runtime_high)},
            )
        )
    return out


# Ordered rule pipeline. Add new rules at the end; ordering only affects stats.
_RULES: List[Tuple[str, Callable[[Dict[str, List[Signal]]], List[IncidentHypothesis]]]] = [
    ("same_entity", _rule_same_entity),
    ("owner_rollup", _rule_owner_rollup),
    ("crash_loop", _rule_crash_loop),
    ("oom_loop", _rule_oom_loop),
    ("cascade_failure", _rule_cascade_failure),
    ("security_runtime", _rule_security_runtime),
]


# PublicAPI


def correlate(window_s: int = _DEFAULT_WINDOW_S, min_confidence: float = 0.0) -> List[IncidentHypothesis]:
    """Run the rules pipeline over recent signals.

    Returns the list of hypotheses produced this run (newly created OR
    updated). Hypotheses are also cached in the module store so callers
    can later read via `recent_hypotheses()` or `get(id)`.

    `window_s` controls how far back into the bus we look.
    `min_confidence` filters the returned list (cache still holds all).
    """
    t0 = time.time()
    sigs = signal_bus.recent(limit=10_000, since_s=window_s)
    grouped: Dict[str, List[Signal]] = defaultdict(list)
    for s in sigs:
        grouped[s.entity].append(s)

    produced: List[IncidentHypothesis] = []
    for _name, rule in _RULES:
        try:
            for hyp in rule(grouped):
                _upsert(hyp)
                produced.append(hyp)
        except Exception as exc:
            log.warning("correlation_v2 rule %s failed: %s", _name, exc, exc_info=False)

    elapsed_ms = (time.time() - t0) * 1000
    with _lock:
        _stats["runs"] += 1
        _stats["last_run_ms"] = round(elapsed_ms, 2)
        _stats["last_run_at"] = _now_iso()

    return [h for h in produced if h.confidence >= min_confidence]


def recent_hypotheses(
    min_confidence: float = 0.0,
    since_s: Optional[int] = None,
    pattern: Optional[str] = None,
    min_severity: Severity = Severity.INFO,
    limit: int = 100,
) -> List[IncidentHypothesis]:
    """Read cached hypotheses (newest-updated first)."""
    cutoff = time.time() - since_s if since_s else None
    min_sev = Severity.parse(min_severity)
    with _lock:
        snapshot = list(_store.values())

    def _key(h: IncidentHypothesis) -> float:
        # Sort by updated_at desc; fall back to created_at
        return -(ts_to_epoch(h.updated_at) or ts_to_epoch(h.created_at) or 0.0)

    out: List[IncidentHypothesis] = []
    for h in sorted(snapshot, key=_key):
        if cutoff is not None:
            t = ts_to_epoch(h.updated_at) or 0
            if t < cutoff:
                continue
        if h.confidence < min_confidence:
            continue
        if pattern and h.pattern != pattern:
            continue
        if h.severity < min_sev:
            continue
        out.append(h)
        if len(out) >= limit:
            break
    return out


def get(hypothesis_id: str) -> Optional[IncidentHypothesis]:
    """Look up one hypothesis by stable id."""
    with _lock:
        return _store.get(hypothesis_id)


def clear() -> None:
    """Wipe the hypothesis store + stats. Test/diagnostic helper."""
    with _lock:
        _store.clear()
        for k in ("runs", "hypotheses_emitted", "hypotheses_updated"):
            _stats[k] = 0
        _stats["by_pattern"] = {}
        _stats["last_run_ms"] = 0.0
        _stats["last_run_at"] = ""
        _stats["started_at"] = time.time()


def stats() -> Dict[str, Any]:
    """Snapshot of correlator stats. Safe to call frequently."""
    with _lock:
        return {
            "runs": _stats["runs"],
            "hypotheses_emitted": _stats["hypotheses_emitted"],
            "hypotheses_updated": _stats["hypotheses_updated"],
            "store_size": len(_store),
            "last_run_ms": _stats["last_run_ms"],
            "last_run_at": _stats["last_run_at"],
            "uptime_s": round(time.time() - _stats["started_at"], 1),
            "by_pattern": dict(_stats["by_pattern"]),
        }


# Optionalbackground correlator

_bg_thread: Optional[threading.Thread] = None
_bg_stop: threading.Event = threading.Event()


def _bg_loop(interval_s: int, window_s: int) -> None:
    while not _bg_stop.is_set():
        try:
            correlate(window_s=window_s)
        except Exception as exc:
            log.debug("correlation_v2 background run failed: %s", exc)
        if _bg_stop.wait(interval_s):
            return


def start_background(interval_s: int = 30, window_s: int = _DEFAULT_WINDOW_S) -> bool:
    """Start a background thread that re-correlates every interval_s seconds.

    Idempotent: a second call replaces the previous thread.
    """
    global _bg_thread
    stop_background()
    _bg_stop.clear()
    _bg_thread = threading.Thread(
        target=_bg_loop,
        args=(interval_s, window_s),
        daemon=True,
        name="correlation-v2-bg",
    )
    _bg_thread.start()
    log.info("correlation_v2: background correlator started every %ds (window=%ds)", interval_s, window_s)
    return True


def stop_background() -> bool:
    """Stop the background correlator if running."""
    global _bg_thread
    if _bg_thread and _bg_thread.is_alive():
        _bg_stop.set()
        _bg_thread.join(timeout=5)
    _bg_thread = None
    return True
