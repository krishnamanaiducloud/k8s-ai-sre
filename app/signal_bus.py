"""In-process pub/sub bus for SRE signals.

All subsystems (events, metrics, traces, probes, security, drift, etc.)
emit normalized Signal records here. The bus dedups by entity+signature
within a sliding window and dispatches to subscribers.

Bounded memory via ring buffer (deque). Subscriber exceptions are isolated.
Optional SQLiteSink for persistence across restarts.
"""

from __future__ import annotations

import enum
import hashlib
import json
import logging
import sqlite3
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Union

log = logging.getLogger(__name__)


# Severity


class Severity(enum.IntEnum):
    """Numeric severity for ordering. Use comparisons: sig.severity >= HIGH."""

    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @classmethod
    def parse(cls, value: Union["Severity", int, str, None]) -> "Severity":
        """Best-effort coercion from heterogeneous source types.

        Accepts: Severity, int (clamped 1..5), str ('high', 'WARNING', 'P1', ...).
        Returns MEDIUM for unknowns so signals don't get silently swallowed.
        """
        if value is None:
            return cls.MEDIUM
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            return cls.HIGH if value else cls.LOW
        if isinstance(value, (int, float)):
            return cls(max(1, min(5, int(value))))
        s = str(value).upper().strip()
        # Direct enum name
        if s in cls.__members__:
            return cls[s]
        # Common aliases used across the codebase
        aliases = {
            "WARN": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "MINOR": cls.LOW,
            "MAJOR": cls.HIGH,
            "FATAL": cls.CRITICAL,
            "ERROR": cls.HIGH,
            "DEBUG": cls.INFO,
            "NOTICE": cls.INFO,
            "OK": cls.INFO,
            "P0": cls.CRITICAL,
            "P1": cls.HIGH,
            "P2": cls.MEDIUM,
            "P3": cls.LOW,
            "P4": cls.INFO,
        }
        return aliases.get(s, cls.MEDIUM)


# Signalkind


class Kind(str, enum.Enum):
    """Signal kind drives correlation grouping and subscriber routing."""

    EVENT = "event"  # K8s event
    METRIC = "metric"  # Prometheus / Datadog / metric anomaly
    TRACE = "trace"  # distributed trace error / slow span
    SYNTHETIC = "synthetic"  # synthetic probe failure
    SECURITY = "security"  # CVE / RBAC / compliance finding
    LOG = "log"  # log pattern alert
    DRIFT = "drift"  # config drift
    SLO = "slo"  # SLO breach
    DEPLOY = "deploy"  # deployment-related (rollback, restart)
    AUDIT = "audit"  # audit-log / compliance violation
    OTHER = "other"


# Signalrecord


@dataclass
class Signal:
    """Normalized signal record. Producers fill these out; consumers read.

    Required fields are positional; optional fields default sensibly. The
    `id` and `ts` are auto-filled in __post_init__ if left empty so callers
    can skip them in the common case.
    """

    source: str  # emitting module name
    kind: Kind  # event / metric / trace / ...
    severity: Severity  # 1..5
    entity: str  # canonical "ns/Kind/name"
    title: str  # short human summary

    attrs: Dict[str, Any] = field(default_factory=dict)  # structured details
    raw_ref: Dict[str, Any] = field(default_factory=dict)  # pointer to raw data
    ts: str = ""  # ISO-8601 UTC; auto
    id: str = ""  # auto stable+unique
    cluster: str = ""  # multi-cluster id

    def __post_init__(self) -> None:
        # Normalize timestamp
        if not self.ts:
            self.ts = datetime.now(timezone.utc).isoformat()
        # Coerce kind/severity from loose inputs
        if not isinstance(self.kind, Kind):
            try:
                self.kind = Kind(str(self.kind).lower())
            except ValueError:
                self.kind = Kind.OTHER
        if not isinstance(self.severity, Severity):
            self.severity = Severity.parse(self.severity)
        # Compute stable id
        if not self.id:
            self.id = self._compute_id()

    # Identity

    def signature(self) -> str:
        """Stable hash for deduplication. Same source+kind+entity+title within
        the dedup window are collapsed into one signal."""
        h = hashlib.sha256()
        for part in (self.source, self.kind.value, self.entity, self.title):
            h.update(part.encode("utf-8", errors="replace"))
            h.update(b"|")
        return h.hexdigest()

    def _compute_id(self) -> str:
        """Stable signature prefix + unique suffix so multi-emissions stay
        addressable while the prefix groups them."""
        return f"{self.signature()[:12]}-{uuid.uuid4().hex[:8]}"

    # Serialization

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["kind"] = self.kind.value
        d["severity"] = int(self.severity)
        return d


# Busstate

_BUFFER_SIZE = 5000
_DEDUP_WINDOW_S = 60  # signals with same signature within window collapse
_DEDUP_MAX_TRACK = 50000  # cap on dedup index to prevent unbounded growth

_buffer: "deque[Signal]" = deque(maxlen=_BUFFER_SIZE)
_dedup_seen: Dict[str, float] = {}  # signature → last_ts
_subscribers: List[Dict[str, Any]] = []  # [{cb, kinds, sources, min_severity}]
_lock = threading.Lock()

_stats: Dict[str, Any] = {
    "emitted": 0,
    "deduped": 0,
    "delivered": 0,
    "subscriber_errors": 0,
    "by_source": {},
    "by_kind": {},
    "by_severity": {},
    "started_at": time.time(),
}


# PublicAPI


def emit(signal: Signal, dedup_window_s: Optional[int] = None) -> bool:
    """Emit a signal onto the bus.

    Returns True if accepted (and dispatched), False if deduplicated.
    Subscribers are invoked synchronously from this thread; exceptions in
    a subscriber are caught and logged so one bad consumer never breaks
    the stream for others.

    Set `dedup_window_s` to override the default 60s window for a specific
    emission (e.g., 0 to bypass dedup entirely for a critical signal).
    """
    window = dedup_window_s if dedup_window_s is not None else _DEDUP_WINDOW_S
    sig = signal.signature()
    now = time.time()

    with _lock:
        last = _dedup_seen.get(sig)
        if window > 0 and last is not None and (now - last) < window:
            _stats["deduped"] += 1
            return False

        _dedup_seen[sig] = now
        _gc_dedup_index_locked(now)
        _buffer.append(signal)
        _stats["emitted"] += 1
        _bump_locked("by_source", signal.source)
        _bump_locked("by_kind", signal.kind.value)
        _bump_locked("by_severity", int(signal.severity))
        # Snapshot subscribers under lock; dispatch outside it.
        subs = list(_subscribers)

    for sub in subs:
        if sub["kinds"] and signal.kind not in sub["kinds"]:
            continue
        if sub["sources"] and signal.source not in sub["sources"]:
            continue
        if signal.severity < sub["min_severity"]:
            continue
        try:
            sub["cb"](signal)
            with _lock:
                _stats["delivered"] += 1
        except Exception as exc:
            log.warning("signal_bus subscriber raised: %s", exc, exc_info=False)
            with _lock:
                _stats["subscriber_errors"] += 1

    return True


def emit_quick(
    source: str,
    kind: Union[Kind, str],
    severity: Union[Severity, str, int],
    entity: str,
    title: str,
    attrs: Optional[Dict[str, Any]] = None,
    raw_ref: Optional[Dict[str, Any]] = None,
    cluster: str = "",
    dedup_window_s: Optional[int] = None,
) -> bool:
    """Convenience wrapper — build and emit a Signal in one call.

    Lets producers integrate with one extra line:
        signal_bus.emit_quick(
            "rbac_analyzer", "security", "high",
            "default/ServiceAccount/admin",
            "ServiceAccount has cluster-admin binding",
        )
    """
    return emit(
        Signal(
            source=source,
            kind=kind if isinstance(kind, Kind) else Kind(str(kind).lower()),
            severity=Severity.parse(severity),
            entity=entity,
            title=title,
            attrs=attrs or {},
            raw_ref=raw_ref or {},
            cluster=cluster,
        ),
        dedup_window_s=dedup_window_s,
    )


def subscribe(
    callback: Callable[[Signal], None],
    kinds: Optional[Iterable[Union[Kind, str]]] = None,
    sources: Optional[Iterable[str]] = None,
    min_severity: Union[Severity, str, int] = Severity.INFO,
) -> Callable[[], None]:
    """Subscribe to signals matching the filter. Returns an unsubscribe fn.

    All filters are AND'd: signal must match `kinds` AND `sources` AND have
    severity >= `min_severity`. Pass None to disable a filter.

    The callback is invoked synchronously from the emitter's thread. Keep
    it fast; offload heavy work to a queue if necessary.
    """
    kinds_set: Optional[Set[Kind]] = None
    if kinds:
        kinds_set = {k if isinstance(k, Kind) else Kind(str(k).lower()) for k in kinds}
    sources_set = set(sources) if sources else None
    sub: Dict[str, Any] = {
        "cb": callback,
        "kinds": kinds_set,
        "sources": sources_set,
        "min_severity": Severity.parse(min_severity),
    }
    with _lock:
        _subscribers.append(sub)

    def unsubscribe() -> None:
        with _lock:
            try:
                _subscribers.remove(sub)
            except ValueError:
                pass

    return unsubscribe


def recent(
    limit: int = 100,
    since_s: Optional[float] = None,
    kinds: Optional[Iterable[Union[Kind, str]]] = None,
    sources: Optional[Iterable[str]] = None,
    min_severity: Union[Severity, str, int] = Severity.INFO,
    entity_substr: Optional[str] = None,
) -> List[Signal]:
    """Read recent signals from the in-memory buffer (newest first).

    Filters mirror `subscribe()`. `since_s` clips by recency; `entity_substr`
    is a case-insensitive substring match on the entity field.
    """
    cutoff = time.time() - since_s if since_s else None
    kinds_set: Optional[Set[Kind]] = None
    if kinds:
        kinds_set = {k if isinstance(k, Kind) else Kind(str(k).lower()) for k in kinds}
    sources_set = set(sources) if sources else None
    min_sev = Severity.parse(min_severity)
    needle = entity_substr.lower() if entity_substr else None

    out: List[Signal] = []
    with _lock:
        snapshot = list(_buffer)
    for s in reversed(snapshot):
        if cutoff is not None:
            ts_epoch = ts_to_epoch(s.ts)
            if ts_epoch is not None and ts_epoch < cutoff:
                continue
        if kinds_set is not None and s.kind not in kinds_set:
            continue
        if sources_set is not None and s.source not in sources_set:
            continue
        if s.severity < min_sev:
            continue
        if needle is not None and needle not in s.entity.lower():
            continue
        out.append(s)
        if len(out) >= limit:
            break
    return out


def group_by_entity(since_s: float = 600) -> Dict[str, List[Signal]]:
    """Bucket recent signals by entity for downstream correlation.

    Used by the deterministic correlator (Phase 3): all signals attached to
    the same entity within `since_s` are candidate parts of one incident.
    """
    groups: Dict[str, List[Signal]] = {}
    for s in recent(limit=_BUFFER_SIZE, since_s=since_s):
        groups.setdefault(s.entity, []).append(s)
    return groups


def stats() -> Dict[str, Any]:
    """Snapshot of bus stats. Cheap, safe to call frequently."""
    with _lock:
        return {
            "emitted": _stats["emitted"],
            "deduped": _stats["deduped"],
            "delivered": _stats["delivered"],
            "subscriber_errors": _stats["subscriber_errors"],
            "buffer_size": len(_buffer),
            "buffer_capacity": _BUFFER_SIZE,
            "subscribers": len(_subscribers),
            "dedup_index_size": len(_dedup_seen),
            "dedup_window_s": _DEDUP_WINDOW_S,
            "uptime_s": round(time.time() - _stats["started_at"], 1),
            "by_source": dict(_stats["by_source"]),
            "by_kind": dict(_stats["by_kind"]),
            "by_severity": dict(_stats["by_severity"]),
        }


def clear() -> None:
    """Wipe buffer + counters. Test/diagnostic helper."""
    with _lock:
        _buffer.clear()
        _dedup_seen.clear()
        for k in ("emitted", "deduped", "delivered", "subscriber_errors"):
            _stats[k] = 0
        for k in ("by_source", "by_kind", "by_severity"):
            _stats[k] = {}
        _stats["started_at"] = time.time()


def configure(
    buffer_size: Optional[int] = None,
    dedup_window_s: Optional[int] = None,
) -> None:
    """Tune bus parameters at runtime.

    buffer_size resize preserves the most recent records that fit.
    dedup_window_s=0 disables dedup entirely.
    """
    global _BUFFER_SIZE, _DEDUP_WINDOW_S, _buffer
    with _lock:
        if buffer_size is not None and buffer_size > 0:
            _BUFFER_SIZE = buffer_size
            _buffer = deque(_buffer, maxlen=buffer_size)
        if dedup_window_s is not None and dedup_window_s >= 0:
            _DEDUP_WINDOW_S = dedup_window_s


# Helpers


def _bump_locked(bucket_name: str, key: Any) -> None:
    """Increment a stats sub-dict counter. MUST be called under _lock."""
    bucket = _stats[bucket_name]
    bucket[key] = bucket.get(key, 0) + 1


def _gc_dedup_index_locked(now: float) -> None:
    """Drop dedup entries older than 2× the window. Caps total entries.
    MUST be called under _lock (we mutate _dedup_seen here)."""
    if len(_dedup_seen) <= _DEDUP_MAX_TRACK:
        # Lazy GC: only purge when index gets too big — keeps emit() fast.
        return
    cutoff = now - (_DEDUP_WINDOW_S * 2)
    stale = [sig for sig, ts in _dedup_seen.items() if ts < cutoff]
    for s in stale:
        _dedup_seen.pop(s, None)
    # If still too big, drop oldest half (defensive)
    if len(_dedup_seen) > _DEDUP_MAX_TRACK:
        ordered = sorted(_dedup_seen.items(), key=lambda kv: kv[1])
        for sig, _ in ordered[: len(ordered) // 2]:
            _dedup_seen.pop(sig, None)


def ts_to_epoch(ts: str) -> Optional[float]:
    """Parse ISO-8601 timestamp; return epoch seconds or None on failure."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def normalize_entity(namespace: str, kind: str, name: str) -> str:
    """Canonical entity string used across the platform.

    Format: 'namespace/Kind/name'. Use 'cluster' as namespace for non-namespaced
    resources (Node, ClusterRole, ...). Used as the join key for correlation.
    """
    return f"{namespace or 'cluster'}/{kind}/{name}"


# OptionalSQLite sink for durability


class SQLiteSink:
    """Persistent sink for cross-restart / cross-process signal replay.

    Subscribe an instance to mirror every signal to disk:
        sink = signal_bus.SQLiteSink('/var/lib/aiops/signals.db')
        signal_bus.subscribe(sink)

    Read back later (for the correlator, RCA, exec dashboards):
        rows = sink.query(since_s=3600, min_severity=Severity.HIGH)

    Schema is intentionally flat (one row per signal). The `attrs` and
    `raw_ref` columns hold JSON. Indexes cover the typical query shapes:
    by recency, by entity, by (kind, severity).
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        # check_same_thread=False because we serialize via self._lock.
        return sqlite3.connect(self.db_path, check_same_thread=False)

    def _init_schema(self) -> None:
        with self._lock, self._conn() as c:
            c.execute("""
                CREATE TABLE IF NOT EXISTS signals (
                    id        TEXT PRIMARY KEY,
                    ts        TEXT    NOT NULL,
                    ts_epoch  REAL    NOT NULL,
                    source    TEXT    NOT NULL,
                    kind      TEXT    NOT NULL,
                    severity  INTEGER NOT NULL,
                    entity    TEXT    NOT NULL,
                    title     TEXT    NOT NULL,
                    attrs     TEXT,
                    raw_ref   TEXT,
                    cluster   TEXT
                )
            """)
            c.execute("CREATE INDEX IF NOT EXISTS idx_signals_ts     ON signals(ts_epoch)")
            c.execute("CREATE INDEX IF NOT EXISTS idx_signals_entity ON signals(entity)")
            c.execute("CREATE INDEX IF NOT EXISTS idx_signals_ks     ON signals(kind, severity)")

    # Make instances callable so they slot directly into subscribe().
    def __call__(self, signal: Signal) -> None:
        ts_epoch = ts_to_epoch(signal.ts) or time.time()
        try:
            with self._lock, self._conn() as c:
                c.execute(
                    "INSERT OR REPLACE INTO signals "
                    "(id, ts, ts_epoch, source, kind, severity, entity, title, attrs, raw_ref, cluster) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        signal.id,
                        signal.ts,
                        ts_epoch,
                        signal.source,
                        signal.kind.value,
                        int(signal.severity),
                        signal.entity,
                        signal.title,
                        json.dumps(signal.attrs, default=str),
                        json.dumps(signal.raw_ref, default=str),
                        signal.cluster or "",
                    ),
                )
        except sqlite3.Error as exc:
            log.warning("SQLiteSink insert failed: %s", exc)

    def query(
        self,
        since_s: Optional[float] = None,
        min_severity: Union[Severity, str, int] = Severity.INFO,
        kinds: Optional[List[str]] = None,
        sources: Optional[List[str]] = None,
        entity_substr: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Read signals back from the persistent store.

        Returns flat dicts (not Signal objects) so consumers don't need to
        reconstruct enums on the read path.
        """
        sql = "SELECT id, ts, source, kind, severity, entity, title, attrs, raw_ref, cluster FROM signals WHERE 1=1"
        params: List[Any] = []
        if since_s:
            sql += " AND ts_epoch >= ?"
            params.append(time.time() - since_s)
        sql += " AND severity >= ?"
        params.append(int(Severity.parse(min_severity)))
        if kinds:
            sql += " AND kind IN ({})".format(",".join(["?"] * len(kinds)))
            params.extend(kinds)
        if sources:
            sql += " AND source IN ({})".format(",".join(["?"] * len(sources)))
            params.extend(sources)
        if entity_substr:
            sql += " AND entity LIKE ?"
            params.append(f"%{entity_substr}%")
        sql += " ORDER BY ts_epoch DESC LIMIT ?"
        params.append(int(limit))

        with self._lock, self._conn() as c:
            rows = c.execute(sql, params).fetchall()

        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "id": r[0],
                    "ts": r[1],
                    "source": r[2],
                    "kind": r[3],
                    "severity": r[4],
                    "entity": r[5],
                    "title": r[6],
                    "attrs": json.loads(r[7]) if r[7] else {},
                    "raw_ref": json.loads(r[8]) if r[8] else {},
                    "cluster": r[9] or "",
                }
            )
        return out

    def prune(self, older_than_s: float) -> int:
        """Delete rows older than the given age (in seconds). Returns # deleted."""
        cutoff = time.time() - older_than_s
        with self._lock, self._conn() as c:
            cur = c.execute("DELETE FROM signals WHERE ts_epoch < ?", (cutoff,))
            return cur.rowcount or 0
