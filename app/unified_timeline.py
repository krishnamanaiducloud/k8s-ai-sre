"""Unified incident timeline — bridges signal_bus, correlation_v2, and kubectl events.

Produces a single chronological timeline that merges:
1. signal_bus signals (metrics, traces, logs, security, deploy, events)
2. correlation_v2 hypotheses (with confidence + rationale)
3. kubectl live events (for gap-filling when bus is sparse)
4. deployment changes (from ReplicaSets)

Each entry is a TimelineEntry with consistent schema for UI rendering:
- timestamp, severity, source, category, entity, title, detail, metadata

Public API:
    from unified_timeline import build_unified_timeline, get_incident_view

    # Full timeline for an incident window
    timeline = build_unified_timeline(namespace="prod", window_minutes=30)

    # Focused view around a specific hypothesis
    view = get_incident_view(hypothesis_id="hyp_abc123")
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)


@dataclass
class TimelineEntry:
    """A single entry in the unified timeline."""

    timestamp: str  # ISO-8601 UTC
    epoch: float  # seconds since epoch (for sorting)
    severity: str  # critical, high, medium, low, info
    source: str  # signal_bus, kubectl, hypothesis, deployment
    category: str  # scheduling, image, lifecycle, health, scaling, rollout, correlation, etc.
    entity: str  # canonical "ns/Kind/name" or "ns/pod-name"
    title: str  # short human-readable summary
    detail: str  # longer description
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentView:
    """Unified incident view combining timeline + hypotheses + evidence."""

    # Core timeline
    timeline: List[Dict[str, Any]]
    total_entries: int

    # Window info
    window_minutes: int
    scope: str  # namespace or "cluster-wide"
    generated_at: str  # ISO-8601
    generation_ms: int  # how long it took to build

    # Severity breakdown
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    # Hypotheses (from correlation_v2)
    hypotheses: List[Dict[str, Any]] = field(default_factory=list)
    hypothesis_count: int = 0

    # Category breakdown
    by_category: Dict[str, int] = field(default_factory=dict)
    by_source: Dict[str, int] = field(default_factory=dict)

    # Entities affected
    affected_entities: List[str] = field(default_factory=list)

    # Root cause (if correlation_v2 found one with high confidence)
    root_cause: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ═══════════════════════════════════════════════════════════════════════════════
# Signal Bus → Timeline entries
# ═══════════════════════════════════════════════════════════════════════════════

_SEVERITY_MAP = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}


def _signals_to_entries(
    namespace: str = "",
    window_minutes: int = 60,
) -> List[TimelineEntry]:
    """Convert signal_bus signals to timeline entries."""
    try:
        import signal_bus
        from signal_bus import ts_to_epoch
    except ImportError:
        return []

    entity_filter = f"{namespace}/" if namespace else None
    signals = signal_bus.recent(
        limit=2000,
        since_s=window_minutes * 60,
        entity_substr=entity_filter,
    )

    entries: List[TimelineEntry] = []
    for sig in signals:
        epoch = ts_to_epoch(sig.ts) or 0.0
        sev = _SEVERITY_MAP.get(int(sig.severity), "info")
        entries.append(
            TimelineEntry(
                timestamp=sig.ts,
                epoch=epoch,
                severity=sev,
                source="signal_bus",
                category=sig.kind.value,
                entity=sig.entity,
                title=sig.title,
                detail=str(sig.attrs.get("message", ""))[:300],
                metadata={
                    "signal_id": sig.id,
                    "bus_source": sig.source,
                    "kind": sig.kind.value,
                    "attrs": {k: str(v)[:100] for k, v in list(sig.attrs.items())[:10]},
                },
            )
        )

    return entries


# ═══════════════════════════════════════════════════════════════════════════════
# Correlation hypotheses → Timeline entries
# ═══════════════════════════════════════════════════════════════════════════════


def _hypotheses_to_entries(
    namespace: str = "",
    window_minutes: int = 60,
) -> Tuple[List[TimelineEntry], List[Dict[str, Any]]]:
    """Convert correlation_v2 hypotheses to timeline entries.

    Returns (timeline_entries, raw_hypotheses_list) so we can include both.
    """
    try:
        import correlation_v2
        from signal_bus import Severity as BusSeverity, ts_to_epoch
    except ImportError:
        return [], []

    hyps = correlation_v2.recent_hypotheses(
        min_confidence=0.2,
        since_s=window_minutes * 60,
        limit=50,
    )

    entries: List[TimelineEntry] = []
    raw_hyps: List[Dict[str, Any]] = []

    for hyp in hyps:
        # Filter by namespace if specified
        if namespace:
            ns_part = hyp.root_entity.split("/")[0] if "/" in hyp.root_entity else ""
            if namespace and ns_part != namespace:
                # Check related entities too
                if not any(namespace in e for e in hyp.related_entities):
                    continue

        epoch = ts_to_epoch(hyp.first_seen) or 0.0
        sev = _SEVERITY_MAP.get(int(hyp.severity), "info")

        entries.append(
            TimelineEntry(
                timestamp=hyp.first_seen,
                epoch=epoch,
                severity=sev,
                source="hypothesis",
                category="correlation",
                entity=hyp.root_entity,
                title=f"[{hyp.pattern}] {hyp.title}",
                detail="; ".join(hyp.rationale[:3]),
                metadata={
                    "hypothesis_id": hyp.id,
                    "pattern": hyp.pattern,
                    "confidence": hyp.confidence,
                    "signal_count": hyp.signal_count,
                    "related_entities": hyp.related_entities[:10],
                    "first_seen": hyp.first_seen,
                    "last_seen": hyp.last_seen,
                },
            )
        )

        raw_hyps.append(hyp.to_dict())

    return entries, raw_hyps


# ═══════════════════════════════════════════════════════════════════════════════
# Kubectl events → Timeline entries (gap-filler)
# ═══════════════════════════════════════════════════════════════════════════════


def _kubectl_events_to_entries(
    namespace: str = "",
    window_minutes: int = 60,
) -> List[TimelineEntry]:
    """Collect kubectl events as timeline entries (gap-filler when bus is sparse)."""
    try:
        import incident_timeline

        events = incident_timeline.collect_events(namespace, window_minutes)
    except Exception:
        return []

    entries: List[TimelineEntry] = []
    for ev in events:
        ts = ev.get("timestamp", "")
        try:
            epoch = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() if ts else 0.0
        except (ValueError, TypeError):
            epoch = 0.0

        entries.append(
            TimelineEntry(
                timestamp=ts,
                epoch=epoch,
                severity=ev.get("severity", "info"),
                source="kubectl",
                category=ev.get("category", "other"),
                entity=f"{ev.get('namespace', '')}/{ev.get('resource', '')}",
                title=ev.get("reason", ""),
                detail=ev.get("message", "")[:300],
                metadata={"count": ev.get("count", 1)},
            )
        )

    return entries


def _deployment_changes_to_entries(
    namespace: str = "",
    window_minutes: int = 60,
) -> List[TimelineEntry]:
    """Collect deployment rollout changes."""
    try:
        import incident_timeline

        changes = incident_timeline.collect_deployment_changes(namespace, window_minutes)
    except Exception:
        return []

    entries: List[TimelineEntry] = []
    for ch in changes:
        ts = ch.get("timestamp", "")
        try:
            epoch = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() if ts else 0.0
        except (ValueError, TypeError):
            epoch = 0.0

        entries.append(
            TimelineEntry(
                timestamp=ts,
                epoch=epoch,
                severity="medium",
                source="deployment",
                category="rollout",
                entity=f"{ch.get('namespace', '')}/{ch.get('resource', '')}",
                title=ch.get("reason", "Deployment rollout"),
                detail=ch.get("message", "")[:300],
                metadata={},
            )
        )

    return entries


# ═══════════════════════════════════════════════════════════════════════════════
# Public API
# ═══════════════════════════════════════════════════════════════════════════════


def build_unified_timeline(
    namespace: str = "",
    window_minutes: int = 60,
    include_kubectl: bool = True,
    min_severity: str = "info",
    limit: int = 500,
) -> IncidentView:
    """Build a unified incident timeline combining all signal sources.

    Args:
        namespace: Filter to specific namespace (empty = cluster-wide)
        window_minutes: How far back to look
        include_kubectl: Whether to include raw kubectl events (slower)
        min_severity: Minimum severity filter
        limit: Max entries to return

    Returns:
        IncidentView with merged, sorted timeline
    """
    t0 = time.time()
    all_entries: List[TimelineEntry] = []

    # 1. Signal bus signals (fast, in-memory)
    all_entries.extend(_signals_to_entries(namespace, window_minutes))

    # 2. Correlation hypotheses (fast, in-memory)
    hyp_entries, raw_hyps = _hypotheses_to_entries(namespace, window_minutes)
    all_entries.extend(hyp_entries)

    # 3. Kubectl events (slower, shell calls)
    if include_kubectl:
        all_entries.extend(_kubectl_events_to_entries(namespace, window_minutes))
        all_entries.extend(_deployment_changes_to_entries(namespace, window_minutes))

    # Deduplicate by (entity, title, timestamp truncated to second)
    seen: set = set()
    deduped: List[TimelineEntry] = []
    for entry in all_entries:
        key = (entry.entity, entry.title, entry.timestamp[:19])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(entry)

    # Filter by severity
    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    min_sev_num = sev_order.get(min_severity, 1)
    filtered = [e for e in deduped if sev_order.get(e.severity, 1) >= min_sev_num]

    # Sort by epoch (chronological)
    filtered.sort(key=lambda e: e.epoch)

    # Trim to limit
    if len(filtered) > limit:
        filtered = filtered[-limit:]

    # Compute breakdowns
    by_category: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    affected_entities: set = set()

    for e in filtered:
        by_category[e.category] = by_category.get(e.category, 0) + 1
        by_source[e.source] = by_source.get(e.source, 0) + 1
        sev_counts[e.severity] = sev_counts.get(e.severity, 0) + 1
        if e.entity:
            affected_entities.add(e.entity)

    # Find root cause (highest confidence hypothesis)
    root_cause = None
    if raw_hyps:
        best = max(raw_hyps, key=lambda h: h.get("confidence", 0))
        if best.get("confidence", 0) >= 0.5:
            root_cause = {
                "hypothesis_id": best.get("id"),
                "pattern": best.get("pattern"),
                "title": best.get("title"),
                "confidence": best.get("confidence"),
                "severity": best.get("severity"),
                "root_entity": best.get("root_entity"),
                "rationale": best.get("rationale", [])[:5],
                "signal_count": best.get("signal_count"),
            }

    generation_ms = int((time.time() - t0) * 1000)

    return IncidentView(
        timeline=[e.to_dict() for e in filtered],
        total_entries=len(filtered),
        window_minutes=window_minutes,
        scope=namespace or "cluster-wide",
        generated_at=datetime.now(timezone.utc).isoformat(),
        generation_ms=generation_ms,
        critical=sev_counts["critical"],
        high=sev_counts["high"],
        medium=sev_counts["medium"],
        low=sev_counts["low"],
        info=sev_counts["info"],
        hypotheses=raw_hyps,
        hypothesis_count=len(raw_hyps),
        by_category=by_category,
        by_source=by_source,
        affected_entities=sorted(affected_entities)[:50],
        root_cause=root_cause,
    )


def get_incident_view(
    hypothesis_id: str,
    window_minutes: int = 30,
) -> Optional[IncidentView]:
    """Build a focused incident view centered on a specific hypothesis.

    Narrows the timeline to entities related to the hypothesis.
    """
    try:
        import correlation_v2
    except ImportError:
        return None

    hyp = correlation_v2.get(hypothesis_id)
    if hyp is None:
        return None

    # Extract namespace from root entity
    parts = hyp.root_entity.split("/")
    namespace = parts[0] if len(parts) >= 2 else ""

    # Build full timeline for that namespace
    view = build_unified_timeline(
        namespace=namespace,
        window_minutes=window_minutes,
        include_kubectl=True,
    )

    # Filter timeline to only entries related to this hypothesis
    related = {hyp.root_entity} | set(hyp.related_entities)
    focused_timeline = [
        e
        for e in view.timeline
        if e.get("entity") in related
        or e.get("metadata", {}).get("hypothesis_id") == hypothesis_id
        or any(rel in e.get("entity", "") for rel in related)
    ]

    view.timeline = focused_timeline
    view.total_entries = len(focused_timeline)
    view.hypotheses = [hyp.to_dict()]
    view.hypothesis_count = 1
    view.root_cause = {
        "hypothesis_id": hyp.id,
        "pattern": hyp.pattern,
        "title": hyp.title,
        "confidence": hyp.confidence,
        "severity": int(hyp.severity),
        "root_entity": hyp.root_entity,
        "rationale": hyp.rationale[:5],
        "signal_count": hyp.signal_count,
    }

    return view


def build_llm_summary(namespace: str = "", window_minutes: int = 30) -> str:
    """Build an LLM-friendly text summary of the unified timeline.

    Used by agent.py when the intent is 'incident_timeline'.
    """
    view = build_unified_timeline(namespace, window_minutes, include_kubectl=True)

    lines = [
        f"## Unified Incident Timeline ({view.scope}, last {view.window_minutes} min)",
        "",
        f"Total events: {view.total_entries}",
        f"Critical: {view.critical} | High: {view.high} | Medium: {view.medium} | Low: {view.low}",
        "",
    ]

    if view.root_cause:
        rc = view.root_cause
        lines.extend(
            [
                f"### Probable Root Cause (confidence: {rc['confidence']:.0%})",
                f"Pattern: {rc['pattern']}",
                f"Title: {rc['title']}",
                f"Entity: {rc['root_entity']}",
                f"Evidence: {'; '.join(rc.get('rationale', [])[:3])}",
                "",
            ]
        )

    if view.hypotheses:
        lines.append(f"### Correlated Incidents ({view.hypothesis_count})")
        for h in view.hypotheses[:5]:
            lines.append(
                f"- [{h.get('pattern')}] {h.get('title')} "
                f"(conf={h.get('confidence', 0):.0%}, signals={h.get('signal_count', 0)})"
            )
        lines.append("")

    if view.by_category:
        lines.append("### Event Categories")
        for cat, count in sorted(view.by_category.items(), key=lambda x: -x[1]):
            lines.append(f"- {cat}: {count}")
        lines.append("")

    # Show recent critical/high entries
    critical_entries = [e for e in view.timeline if e.get("severity") in ("critical", "high")]
    if critical_entries:
        lines.append("### Critical/High Events (recent)")
        for entry in critical_entries[-15:]:
            ts = entry.get("timestamp", "")[:19]
            lines.append(
                f"  {ts} [{entry['severity'].upper()}] {entry['entity']}: "
                f"{entry['title']} — {entry.get('detail', '')[:100]}"
            )
        lines.append("")

    if view.affected_entities:
        lines.append(f"### Affected Entities ({len(view.affected_entities)})")
        for ent in view.affected_entities[:20]:
            lines.append(f"  - {ent}")

    return "\n".join(lines)
