"""Event stream graph — temporal volume stacked area flow.

Produces stream/ThemeRiver chart data showing event volumes over time,
stacked by reason/type, creating a fluid flowing visualization of
cluster activity patterns.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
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
            raw = _kubectl_run(cmd, timeout=25, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze(hours: int = 24, bucket_minutes: int = 60) -> Dict:
    events = _kube_json("get events --all-namespaces -o json")
    if not events:
        return {"stream": {}, "summary": {}}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)
    buckets = int((hours * 60) / bucket_minutes)

    # Group events by reason into time buckets
    reason_series: Dict[str, List[int]] = defaultdict(lambda: [0] * buckets)
    reason_totals = Counter()
    type_totals = Counter()

    for ev in events.get("items", []):
        ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue

        if ts < cutoff:
            continue

        reason = ev.get("reason", "Unknown")
        etype = ev.get("type", "Normal")
        count = ev.get("count", 1)

        bucket_idx = min(int((ts - cutoff).total_seconds() / (bucket_minutes * 60)), buckets - 1)
        reason_series[reason][bucket_idx] += count
        reason_totals[reason] += count
        type_totals[etype] += count

    # Select top reasons for the stream
    top_reasons = [r for r, _ in reason_totals.most_common(10)]

    # Color palette for streams
    palette = [
        "#3b82f6",
        "#22c55e",
        "#f59e0b",
        "#ef4444",
        "#8b5cf6",
        "#06b6d4",
        "#ec4899",
        "#84cc16",
        "#f97316",
        "#6366f1",
    ]

    # Build stream layers
    layers = []
    for i, reason in enumerate(top_reasons):
        layers.append(
            {
                "key": reason,
                "values": reason_series[reason],
                "color": palette[i % len(palette)],
                "total": reason_totals[reason],
            }
        )

    # Time labels
    time_labels = []
    for i in range(buckets):
        t = cutoff + timedelta(minutes=i * bucket_minutes)
        time_labels.append(t.strftime("%H:%M"))

    stream = {
        "layers": layers,
        "time_labels": time_labels,
        "chart_type": "stream_graph",
        "config": {
            "offset": "wiggle",  # ThemeRiver style centering
            "interpolation": "cardinal",
            "opacity": 0.8,
            "stroke_width": 0.5,
        },
    }

    # Peak detection
    total_per_bucket = [sum(reason_series[r][i] for r in top_reasons) for i in range(buckets)]
    peak_idx = total_per_bucket.index(max(total_per_bucket)) if total_per_bucket else 0
    peak_time = (cutoff + timedelta(minutes=peak_idx * bucket_minutes)).strftime("%H:%M")

    result = {
        "stream": stream,
        "type_breakdown": dict(type_totals),
        "summary": {
            "total_events": sum(reason_totals.values()),
            "unique_reasons": len(reason_totals),
            "top_reason": top_reasons[0] if top_reasons else "",
            "peak_time": peak_time,
            "peak_volume": max(total_per_bucket) if total_per_bucket else 0,
            "warning_pct": round(type_totals.get("Warning", 0) / max(sum(type_totals.values()), 1) * 100, 1),
            "hours_analyzed": hours,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_stream() -> Dict:
    with _lock:
        return _last.get("stream", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
