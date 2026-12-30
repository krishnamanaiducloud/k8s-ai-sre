"""Kubernetes event anomaly detection.

Detects unusual event bursts, repeated warning patterns, and
event storms that indicate emerging cluster problems.
"""

import json
import logging
import os
import re
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_BURST_THRESHOLD = int(os.environ.get("EVENT_BURST_THRESHOLD", "50"))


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


def analyze() -> Dict:
    events = _kube_json("get events --all-namespaces -o json")
    if not events:
        return {"anomalies": [], "summary": {"total_events": 0}}

    items = events.get("items", [])
    reason_counts = Counter()
    type_counts = Counter()
    ns_counts = Counter()
    repeated = []
    warnings = []

    for ev in items:
        reason = ev.get("reason", "Unknown")
        etype = ev.get("type", "Normal")
        ns = ev.get("metadata", {}).get("namespace", "cluster")
        count = ev.get("count", 1)
        msg = ev.get("message", "")

        reason_counts[reason] += count
        type_counts[etype] += count
        ns_counts[ns] += count

        if count >= _BURST_THRESHOLD:
            repeated.append(
                {
                    "namespace": ns,
                    "reason": reason,
                    "type": etype,
                    "count": count,
                    "message": msg[:200],
                    "involved_object": ev.get("involvedObject", {}).get("name", ""),
                    "last_seen": ev.get("lastTimestamp", ""),
                }
            )

        if etype == "Warning":
            warnings.append(
                {
                    "namespace": ns,
                    "reason": reason,
                    "count": count,
                    "message": msg[:200],
                    "involved_object": ev.get("involvedObject", {}).get("name", ""),
                }
            )

    # Detect anomalous reason spikes
    anomalies = []
    avg_count = sum(reason_counts.values()) / len(reason_counts) if reason_counts else 0
    for reason, cnt in reason_counts.most_common(10):
        if cnt > avg_count * 5 and cnt > 20:
            anomalies.append(
                {
                    "type": "event_spike",
                    "reason": reason,
                    "count": cnt,
                    "average": round(avg_count, 1),
                    "severity": "HIGH" if cnt > avg_count * 10 else "MEDIUM",
                }
            )

    # Namespace hotspots
    ns_hotspots = [{"namespace": ns, "event_count": cnt} for ns, cnt in ns_counts.most_common(5) if cnt > 100]

    result = {
        "anomalies": anomalies,
        "repeated_events": sorted(repeated, key=lambda r: -r["count"])[:20],
        "top_warnings": sorted(warnings, key=lambda w: -w["count"])[:20],
        "namespace_hotspots": ns_hotspots,
        "reason_distribution": dict(reason_counts.most_common(15)),
        "type_distribution": dict(type_counts),
        "summary": {
            "total_events": len(items),
            "warning_events": type_counts.get("Warning", 0),
            "anomaly_count": len(anomalies),
            "burst_events": len(repeated),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_anomalies() -> List[Dict]:
    with _lock:
        return _last.get("anomalies", []) if _last else []
