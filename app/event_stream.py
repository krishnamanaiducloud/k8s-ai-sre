"""
Real-time Kubernetes Event Stream — WebSocket-based live tail.

Capabilities:
- Stream K8s events in real-time via WebSocket
- Filter by namespace, severity, reason, involved object
- Maintain an in-memory buffer for recent events
- Aggregate event counts for dashboard sparklines
"""

import asyncio
import json
import logging
import os
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("EVENT_STREAM_ENABLED", "true").lower() != "false"
_BUFFER_SIZE = int(os.environ.get("EVENT_STREAM_BUFFER", "500"))

# Phase 6: optional integrations. Both are no-ops if the modules / env flags
# are unavailable, so the existing event_stream behavior is preserved.
_EMIT_SIGNALS = os.environ.get("EVENT_STREAM_EMIT_SIGNALS", "true").lower() != "false"
_USE_CLUSTER_STATE = os.environ.get("EVENT_STREAM_USE_CACHE", "true").lower() != "false"

try:
    import signal_bus as _signal_bus
except Exception:  # pragma: no cover
    _signal_bus = None  # type: ignore[assignment]

try:
    import cluster_state as _cluster_state
except Exception:  # pragma: no cover
    _cluster_state = None  # type: ignore[assignment]

_lock = threading.Lock()
_event_buffer: deque = deque(maxlen=_BUFFER_SIZE)
_subscribers: Set = set()
_watcher_thread: Optional[threading.Thread] = None
_running = False

# Event severity mapping
_SEVERITY_MAP = {
    "Normal": "info",
    "Warning": "warning",
}

_CRITICAL_REASONS = {
    "OOMKilled",
    "OOMKilling",
    "CrashLoopBackOff",
    "FailedMount",
    "FailedScheduling",
    "Evicted",
    "NodeNotReady",
    "BackOff",
    "ErrImagePull",
    "ImagePullBackOff",
    "FailedCreate",
}


def _kubectl_watch_events():
    """Background thread that watches K8s events."""
    global _running
    _running = True

    while _running:
        try:
            proc = subprocess.Popen(
                "kubectl get events -A --watch-only -o json",
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            buffer = ""
            while _running and proc.poll() is None:
                char = proc.stdout.read(1)
                if not char:
                    break
                buffer += char

                # Try to parse complete JSON objects
                if char == "\n" and buffer.strip():
                    try:
                        event_raw = json.loads(buffer.strip())
                        event = _parse_event(event_raw)
                        if event:
                            with _lock:
                                _event_buffer.append(event)
                            # Notify subscribers asynchronously
                            _notify_subscribers(event)
                            # Phase 6: project onto the signal bus for the
                            # correlator / decision_engine / RCA bridge.
                            _maybe_emit_signal(event)
                    except json.JSONDecodeError:
                        pass
                    buffer = ""

            if proc.poll() is None:
                proc.terminate()

        except Exception as e:
            log.warning(f"Event watcher error: {e}")

        if _running:
            time.sleep(5)  # Reconnect delay


def _parse_event(raw: Dict) -> Optional[Dict]:
    """Parse a raw K8s event into a structured format."""
    if not raw or raw.get("kind") != "Event":
        return None

    metadata = raw.get("metadata", {})
    involved = raw.get("involvedObject", {})
    event_type = raw.get("type", "Normal")
    reason = raw.get("reason", "")
    message = raw.get("message", "")

    severity = _SEVERITY_MAP.get(event_type, "info")
    if reason in _CRITICAL_REASONS:
        severity = "critical"
    elif event_type == "Warning":
        severity = "warning"

    return {
        "id": metadata.get("uid", ""),
        "ts": metadata.get("creationTimestamp", datetime.now(timezone.utc).isoformat()),
        "namespace": metadata.get("namespace", involved.get("namespace", "")),
        "type": event_type,
        "severity": severity,
        "reason": reason,
        "message": message,
        "object_kind": involved.get("kind", ""),
        "object_name": involved.get("name", ""),
        "source": raw.get("source", {}).get("component", ""),
        "count": raw.get("count", 1),
        "first_ts": raw.get("firstTimestamp"),
        "last_ts": raw.get("lastTimestamp"),
    }


def _notify_subscribers(event: Dict):
    """Notify all WebSocket subscribers of a new event."""
    dead = set()
    for sub in _subscribers.copy():
        try:
            sub(event)
        except Exception:
            dead.add(sub)
    _subscribers.difference_update(dead)


def _maybe_emit_signal(event: Dict) -> None:
    """Project a parsed K8s event onto signal_bus as a `Kind.EVENT` signal.

    Wrapped in try/except so any failure in the bus path can never break the
    event stream itself. We only emit warning + critical severities to keep
    the bus useful (info-level events would drown out real signals). The
    bus's own dedup window squashes duplicates from K8s `count > 1` updates.
    """
    if not _EMIT_SIGNALS or _signal_bus is None:
        return
    sev = event.get("severity") or "info"
    if sev not in ("warning", "critical"):
        return
    try:
        ns = event.get("namespace") or ""
        kind_name = event.get("object_kind") or ""
        name = event.get("object_name") or ""
        entity = _signal_bus.normalize_entity(ns, kind_name, name) if (ns or kind_name or name) else ""
        reason = event.get("reason") or ""
        message = event.get("message") or ""
        title = (f"{reason}: {message}".strip(": ")[:240]) or reason or "event"

        # Build a Signal directly so the K8s event timestamp is preserved on
        # the bus (emit_quick has no ts param). Falls back to "" → auto-now.
        sig = _signal_bus.Signal(
            source="event_stream",
            kind=_signal_bus.Kind.EVENT,
            severity=_signal_bus.Severity.parse(sev),
            entity=entity,
            title=title,
            attrs={
                "reason": reason,
                "type": event.get("type"),
                "count": event.get("count", 1),
                "source_comp": event.get("source"),
                "event_uid": event.get("id"),
            },
            ts=event.get("ts") or event.get("last_ts") or event.get("first_ts") or "",
        )
        _signal_bus.emit(sig)
    except Exception as exc:  # noqa: BLE001
        log.debug("event_stream: signal emission failed: %s", exc)


# PublicAPI


def start_watcher():
    """Start the background event watcher thread."""
    global _watcher_thread
    if not _ENABLED:
        return
    if _watcher_thread and _watcher_thread.is_alive():
        return
    _watcher_thread = threading.Thread(target=_kubectl_watch_events, daemon=True)
    _watcher_thread.start()
    log.info("Event stream watcher started")


def stop_watcher():
    """Stop the background event watcher."""
    global _running
    _running = False


def subscribe(callback):
    """Register a callback for real-time events."""
    _subscribers.add(callback)


def unsubscribe(callback):
    """Unregister a callback."""
    _subscribers.discard(callback)


def get_recent_events(
    limit: int = 100,
    namespace: Optional[str] = None,
    severity: Optional[str] = None,
    reason: Optional[str] = None,
) -> List[Dict]:
    """Get recent events from the buffer with optional filters."""
    with _lock:
        events = list(_event_buffer)

    if namespace:
        events = [e for e in events if e.get("namespace") == namespace]
    if severity:
        events = [e for e in events if e.get("severity") == severity]
    if reason:
        reason_lower = reason.lower()
        events = [e for e in events if reason_lower in e.get("reason", "").lower()]

    return list(reversed(events[-limit:]))


def get_event_stats() -> Dict:
    """Get event statistics for dashboard display."""
    with _lock:
        events = list(_event_buffer)

    total = len(events)
    by_severity = {"critical": 0, "warning": 0, "info": 0}
    by_namespace = {}
    by_reason = {}

    for e in events:
        sev = e.get("severity", "info")
        by_severity[sev] = by_severity.get(sev, 0) + 1

        ns = e.get("namespace", "unknown")
        by_namespace[ns] = by_namespace.get(ns, 0) + 1

        reason = e.get("reason", "unknown")
        by_reason[reason] = by_reason.get(reason, 0) + 1

    # Top reasons
    top_reasons = sorted(by_reason.items(), key=lambda x: -x[1])[:10]

    return {
        "total_buffered": total,
        "buffer_size": _BUFFER_SIZE,
        "watcher_running": _running,
        "subscribers": len(_subscribers),
        "by_severity": by_severity,
        "by_namespace": dict(sorted(by_namespace.items(), key=lambda x: -x[1])[:15]),
        "top_reasons": [{"reason": r, "count": c} for r, c in top_reasons],
    }


def fetch_snapshot(limit: int = 200) -> List[Dict]:
    """Fetch a one-time snapshot of recent cluster events (non-streaming).

    Phase 6 migration: prefer `cluster_state.get_events()` which serves the
    cluster-wide read from a 30-second TTL cache shared by other modules
    (correlator, RCA, etc.). Falls back to a fresh `kubectl get events`
    subprocess if the cache module is unavailable, so behavior is
    byte-identical when running outside the platform.
    """
    items: List[Dict] = []

    if _USE_CLUSTER_STATE and _cluster_state is not None:
        try:
            items = _cluster_state.get_events(namespace=None) or []
        except Exception as exc:
            log.debug("event_stream: cluster_state.get_events failed, falling back: %s", exc)
            items = []

    if not items:
        # Legacy path — fresh kubectl call
        raw = subprocess.run(
            "kubectl get events -A --sort-by=.metadata.creationTimestamp -o json",
            shell=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if raw.returncode != 0:
            return []
        try:
            data = json.loads(raw.stdout)
        except Exception:
            return []
        items = data.get("items", []) or []

    events = []
    for item in items[-limit:]:
        parsed = _parse_event(item)
        if parsed:
            events.append(parsed)

    # Also populate buffer + signal bus (snapshot path was previously silent
    # to the bus; under Phase 6 it now contributes warning/critical events).
    with _lock:
        for e in events:
            _event_buffer.append(e)
    for e in events:
        _maybe_emit_signal(e)

    return list(reversed(events))


def get_summary() -> Dict:
    stats = get_event_stats()
    return {
        "enabled": _ENABLED,
        "watcher_running": _running,
        **stats,
    }


def build_llm_summary() -> str:
    stats = get_event_stats()
    lines = [
        "REAL-TIME EVENT STREAM:",
        f"  Watcher: {'running' if _running else 'stopped'}",
        f"  Buffered events: {stats['total_buffered']}/{stats['buffer_size']}",
        f"  By severity: critical={stats['by_severity'].get('critical', 0)}, "
        f"warning={stats['by_severity'].get('warning', 0)}, info={stats['by_severity'].get('info', 0)}",
    ]
    if stats["top_reasons"]:
        lines.append("  Top reasons: " + ", ".join(f"{r['reason']}({r['count']})" for r in stats["top_reasons"][:5]))
    return "\n".join(lines)
