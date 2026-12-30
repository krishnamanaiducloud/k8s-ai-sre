"""Alert correlation matrix — co-occurrence heatmap.

Computes which warning event types co-occur within the same time
windows and namespaces, producing a correlation heatmap matrix.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from itertools import combinations
from typing import Dict, List, Optional, Tuple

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
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze(window_minutes: int = 30) -> Dict:
    events = _kube_json("get events --all-namespaces --field-selector type=Warning -o json")
    if not events:
        return {"matrix": {"labels": [], "data": []}, "summary": {}}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=24)

    # Group events by time window + namespace
    window_events: Dict[str, set] = defaultdict(set)
    reason_counts = Counter()

    for ev in events.get("items", []):
        reason = ev.get("reason", "Unknown")
        ns = ev.get("metadata", {}).get("namespace", "")
        ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")

        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue

        if ts < cutoff:
            continue

        reason_counts[reason] += 1
        # Create window key: namespace + time bucket
        bucket = int((ts - cutoff).total_seconds() / (window_minutes * 60))
        window_key = f"{ns}:{bucket}"
        window_events[window_key].add(reason)

    # Compute co-occurrence matrix
    top_reasons = [r for r, _ in reason_counts.most_common(15)]
    n = len(top_reasons)
    reason_idx = {r: i for i, r in enumerate(top_reasons)}

    co_occurrence = [[0] * n for _ in range(n)]
    for reasons in window_events.values():
        present = [r for r in reasons if r in reason_idx]
        for a, b in combinations(present, 2):
            i, j = reason_idx[a], reason_idx[b]
            co_occurrence[i][j] += 1
            co_occurrence[j][i] += 1
        # Self-occurrence (diagonal)
        for r in present:
            i = reason_idx[r]
            co_occurrence[i][i] += 1

    # Normalize to correlation coefficients
    max_val = max(max(row) for row in co_occurrence) if co_occurrence and n > 0 else 1
    normalized = [[round(v / max_val, 2) if max_val > 0 else 0 for v in row] for row in co_occurrence]

    # Find strongest correlations
    correlations = []
    for i in range(n):
        for j in range(i + 1, n):
            if co_occurrence[i][j] > 0:
                correlations.append(
                    {
                        "alert_a": top_reasons[i],
                        "alert_b": top_reasons[j],
                        "co_occurrences": co_occurrence[i][j],
                        "strength": normalized[i][j],
                    }
                )
    correlations.sort(key=lambda c: -c["strength"])

    result = {
        "matrix": {
            "labels": top_reasons,
            "data": normalized,
            "raw_counts": co_occurrence,
            "chart_type": "heatmap_matrix",
            "color_scale": {"min": "#f0fdf4", "max": "#ef4444"},
        },
        "top_correlations": correlations[:10],
        "reason_counts": dict(reason_counts.most_common(15)),
        "summary": {
            "unique_alert_types": len(reason_counts),
            "time_windows_analyzed": len(window_events),
            "strongest_pair": f"{correlations[0]['alert_a']} ↔ {correlations[0]['alert_b']}"
            if correlations
            else "none",
            "window_minutes": window_minutes,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_matrix() -> Dict:
    with _lock:
        return _last.get("matrix", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
