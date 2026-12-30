"""API server latency histogram — request duration distribution.

Analyzes Kubernetes API server responsiveness through endpoint health
checks and event timing to produce histogram visualization data.
"""

import json
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

# Histogram buckets in milliseconds
_BUCKETS = [10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000]


def _kube_timed(cmd: str) -> tuple:
    """Run kubectl command and return (result, duration_ms)."""
    try:
        if _kubectl_run:
            start = time.time()
            raw = _kubectl_run(cmd, timeout=30, max_output=0)
            duration_ms = (time.time() - start) * 1000
            if not raw or raw.startswith("COMMAND:"):
                return None, duration_ms
            return raw, duration_ms
        return None, 0
    except Exception:
        return None, 0


def analyze() -> Dict:
    # Test multiple API endpoints and measure latency
    test_commands = [
        ("get namespaces", "namespaces"),
        ("get nodes", "nodes"),
        ("get pods -n kube-system", "pods/kube-system"),
        ("get services --all-namespaces", "services"),
        ("get deployments --all-namespaces", "deployments"),
        ("get events --all-namespaces --limit=10", "events"),
        ("get configmaps -n kube-system", "configmaps"),
        ("api-versions", "api-versions"),
    ]

    latencies = []
    endpoint_results = []

    for cmd, label in test_commands:
        raw, duration_ms = _kube_timed(cmd)
        success = raw is not None
        latencies.append(duration_ms)
        endpoint_results.append(
            {
                "endpoint": label,
                "latency_ms": round(duration_ms, 1),
                "success": success,
                "color": _latency_color(duration_ms),
            }
        )

    # Build histogram
    histogram = [0] * len(_BUCKETS)
    for lat in latencies:
        for i, bucket in enumerate(_BUCKETS):
            if lat <= bucket:
                histogram[i] += 1
                break
        else:
            histogram[-1] += 1

    # Percentiles
    sorted_lat = sorted(latencies)
    n = len(sorted_lat)

    result = {
        "histogram": {
            "buckets": [f"≤{b}ms" for b in _BUCKETS],
            "counts": histogram,
            "chart_type": "histogram",
            "color": "#3b82f6",
        },
        "endpoints": endpoint_results,
        "percentiles": {
            "p50": round(sorted_lat[int(n * 0.5)] if n > 0 else 0, 1),
            "p90": round(sorted_lat[int(n * 0.9)] if n > 0 else 0, 1),
            "p95": round(sorted_lat[int(n * 0.95)] if n > 0 else 0, 1),
            "p99": round(sorted_lat[int(n * 0.99)] if n > 0 else 0, 1),
            "max": round(max(latencies) if latencies else 0, 1),
            "min": round(min(latencies) if latencies else 0, 1),
            "avg": round(sum(latencies) / len(latencies) if latencies else 0, 1),
        },
        "summary": {
            "endpoints_tested": len(endpoint_results),
            "successful": sum(1 for e in endpoint_results if e["success"]),
            "failed": sum(1 for e in endpoint_results if not e["success"]),
            "avg_latency_ms": round(sum(latencies) / len(latencies) if latencies else 0, 1),
            "slowest_endpoint": max(endpoint_results, key=lambda e: e["latency_ms"])["endpoint"]
            if endpoint_results
            else "",
            "health": "healthy" if all(e["success"] for e in endpoint_results) else "degraded",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _latency_color(ms: float) -> str:
    if ms <= 100:
        return "#22c55e"
    if ms <= 500:
        return "#f59e0b"
    return "#ef4444"


def get_histogram() -> Dict:
    with _lock:
        return _last.get("histogram", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
