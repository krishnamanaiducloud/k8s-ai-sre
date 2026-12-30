"""Unified cluster events timeline with filtering and grouping.

Aggregates K8s events into a filterable, searchable timeline with
entity grouping, severity classification, and time-window queries.
"""

import json
import logging
import re
import threading
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=30, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def _classify_severity(event: Dict) -> str:
    etype = event.get("type", "Normal")
    reason = event.get("reason", "")
    if etype == "Warning":
        if reason in (
            "OOMKilling",
            "FailedScheduling",
            "Unhealthy",
            "BackOff",
            "FailedMount",
            "FailedCreate",
            "EvictionThresholdMet",
        ):
            return "HIGH"
        return "MEDIUM"
    return "LOW"


def query(namespace: str = "", entity: str = "", severity: str = "", minutes: int = 60, limit: int = 200) -> Dict:
    """Query events with optional filters."""
    cmd = "get events --all-namespaces -o json --sort-by=.lastTimestamp"
    if namespace:
        cmd = f"get events -n {namespace} -o json --sort-by=.lastTimestamp"

    data = _kube_json(cmd)
    if not data:
        return {"events": [], "summary": {"total": 0}}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=minutes)
    events = []

    for ev in data.get("items", []):
        # Time filter
        ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            ts = now

        if ts < cutoff:
            continue

        sev = _classify_severity(ev)
        if severity and sev != severity.upper():
            continue

        obj = ev.get("involvedObject", {})
        obj_name = f"{obj.get('kind', '')}/{obj.get('name', '')}"
        if entity and entity.lower() not in obj_name.lower():
            continue

        events.append(
            {
                "timestamp": ts_str,
                "namespace": ev.get("metadata", {}).get("namespace", ""),
                "type": ev.get("type", ""),
                "reason": ev.get("reason", ""),
                "severity": sev,
                "object": obj_name,
                "message": ev.get("message", "")[:300],
                "count": ev.get("count", 1),
                "source": ev.get("source", {}).get("component", ""),
            }
        )

        if len(events) >= limit:
            break

    # Group by entity
    by_entity = defaultdict(list)
    for ev in events:
        by_entity[ev["object"]].append(ev)

    result = {
        "events": events,
        "by_entity": {k: v for k, v in sorted(by_entity.items(), key=lambda x: -len(x[1]))[:20]},
        "summary": {
            "total": len(events),
            "by_severity": {
                "HIGH": sum(1 for e in events if e["severity"] == "HIGH"),
                "MEDIUM": sum(1 for e in events if e["severity"] == "MEDIUM"),
                "LOW": sum(1 for e in events if e["severity"] == "LOW"),
            },
            "unique_entities": len(by_entity),
            "time_window_minutes": minutes,
        },
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
