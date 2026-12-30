"""Error rate sparkline — per-namespace error event time series.

Produces sparkline-ready time series data for quick inline
visualization of error trends across namespaces and workloads.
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


def analyze(hours: int = 24, bucket_minutes: int = 30) -> Dict:
    events = _kube_json("get events --all-namespaces --field-selector type=Warning -o json")
    if not events:
        return {"sparklines": {}, "summary": {}}

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)
    buckets = int((hours * 60) / bucket_minutes)

    # Per-namespace time-bucketed counts
    ns_series: Dict[str, List[int]] = defaultdict(lambda: [0] * buckets)
    ns_total = Counter()
    workload_errors = Counter()

    for ev in events.get("items", []):
        ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue

        if ts < cutoff:
            continue

        ns = ev.get("metadata", {}).get("namespace", "")
        obj = ev.get("involvedObject", {})
        count = ev.get("count", 1)

        # Calculate bucket index
        offset_min = (ts - cutoff).total_seconds() / 60
        bucket_idx = min(int(offset_min / bucket_minutes), buckets - 1)

        ns_series[ns][bucket_idx] += count
        ns_total[ns] += count
        workload_errors[f"{ns}/{obj.get('name', '')}"] += count

    # Build sparkline data
    sparklines = {}
    for ns, series in ns_series.items():
        sparklines[ns] = {
            "data": series,
            "total": ns_total[ns],
            "peak": max(series),
            "trend": "rising" if sum(series[-3:]) > sum(series[:3]) else "falling",
            "bucket_minutes": bucket_minutes,
        }

    # Overall cluster sparkline
    cluster_series = [0] * buckets
    for series in ns_series.values():
        for i, v in enumerate(series):
            cluster_series[i] += v

    sparklines["_cluster"] = {
        "data": cluster_series,
        "total": sum(ns_total.values()),
        "peak": max(cluster_series) if cluster_series else 0,
        "trend": "rising" if sum(cluster_series[-3:]) > sum(cluster_series[:3]) else "falling",
        "bucket_minutes": bucket_minutes,
    }

    result = {
        "sparklines": sparklines,
        "chart_type": "sparkline",
        "top_error_workloads": [{"workload": w, "errors": c} for w, c in workload_errors.most_common(10)],
        "config": {
            "hours": hours,
            "bucket_minutes": bucket_minutes,
            "buckets": buckets,
            "color": "#ef4444",
        },
        "summary": {
            "total_warnings": sum(ns_total.values()),
            "namespaces_with_errors": len(ns_series),
            "hottest_namespace": ns_total.most_common(1)[0][0] if ns_total else "",
            "cluster_trend": sparklines.get("_cluster", {}).get("trend", ""),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_sparklines() -> Dict:
    with _lock:
        return _last.get("sparklines", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
