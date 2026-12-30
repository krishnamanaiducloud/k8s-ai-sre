"""Latency ridgeline plot — overlapping density distributions.

Produces ridgeline/joy plot data showing pod startup latency
distributions across namespaces, revealing patterns and outliers
with overlapping kernel-density-style curves.
"""

import json
import logging
import math
import threading
from collections import defaultdict
from datetime import datetime, timezone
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
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def _parse_ts(s: str) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _kde_estimate(values: List[float], n_points: int = 50) -> Dict:
    """Simple Gaussian KDE approximation for visualization."""
    if not values:
        return {"x": [], "y": []}

    min_v, max_v = min(values), max(values)
    if min_v == max_v:
        return {"x": [min_v], "y": [1.0]}

    bandwidth = (max_v - min_v) / max(len(values) ** 0.5, 3)
    x_range = [min_v + (max_v - min_v) * i / (n_points - 1) for i in range(n_points)]
    densities = []

    for x in x_range:
        density = sum(math.exp(-0.5 * ((x - v) / bandwidth) ** 2) for v in values) / (
            len(values) * bandwidth * math.sqrt(2 * math.pi)
        )
        densities.append(round(density, 6))

    # Normalize to 0-1 for visual rendering
    max_d = max(densities) if densities else 1
    normalized = [round(d / max_d, 3) if max_d > 0 else 0 for d in densities]

    return {"x": [round(v, 1) for v in x_range], "y": normalized}


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"ridgeline": [], "summary": {}}

    # Compute startup latencies per namespace
    ns_latencies: Dict[str, List[float]] = defaultdict(list)

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        conditions = pod.get("status", {}).get("conditions", [])
        created = _parse_ts(meta.get("creationTimestamp", ""))
        if not created:
            continue

        ready_ts = None
        for cond in conditions:
            if cond.get("type") == "Ready" and cond.get("status") == "True":
                ready_ts = _parse_ts(cond.get("lastTransitionTime", ""))
                break

        if ready_ts and ready_ts > created:
            latency_sec = (ready_ts - created).total_seconds()
            if 0 < latency_sec < 600:  # Cap at 10min to avoid noise
                ns_latencies[ns].append(latency_sec)

    # Build ridgeline data (top namespaces by sample count)
    sorted_ns = sorted(ns_latencies.items(), key=lambda x: -len(x[1]))[:15]

    palette = [
        "#3b82f6",
        "#10b981",
        "#f59e0b",
        "#ef4444",
        "#8b5cf6",
        "#06b6d4",
        "#ec4899",
        "#84cc16",
        "#f97316",
        "#6366f1",
        "#14b8a6",
        "#a855f7",
        "#f43f5e",
        "#22d3ee",
        "#facc15",
    ]

    ridgeline = []
    for i, (ns, latencies) in enumerate(sorted_ns):
        kde = _kde_estimate(latencies)
        ridgeline.append(
            {
                "namespace": ns,
                "curve": kde,
                "stats": {
                    "count": len(latencies),
                    "mean": round(sum(latencies) / len(latencies), 1),
                    "median": round(sorted(latencies)[len(latencies) // 2], 1),
                    "p95": round(sorted(latencies)[int(len(latencies) * 0.95)], 1)
                    if len(latencies) > 5
                    else round(max(latencies), 1),
                    "min": round(min(latencies), 1),
                    "max": round(max(latencies), 1),
                },
                "color": palette[i % len(palette)],
                "opacity": 0.7,
            }
        )

    result = {
        "ridgeline": ridgeline,
        "chart_config": {
            "chart_type": "ridgeline",
            "x_label": "Startup Latency (seconds)",
            "overlap": 0.5,
            "fill_opacity": 0.6,
            "stroke_width": 2,
        },
        "summary": {
            "namespaces_analyzed": len(ridgeline),
            "total_pods_measured": sum(r["stats"]["count"] for r in ridgeline),
            "slowest_namespace": ridgeline[0]["namespace"]
            if ridgeline and max(ridgeline, key=lambda r: r["stats"]["p95"])
            else "",
            "fastest_namespace": min(ridgeline, key=lambda r: r["stats"]["median"])["namespace"] if ridgeline else "",
            "global_median": round(
                sorted([latency for latencies in ns_latencies.values() for latency in latencies])[
                    sum(len(v) for v in ns_latencies.values()) // 2
                ],
                1,
            )
            if ns_latencies
            else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_ridgeline() -> List[Dict]:
    with _lock:
        return _last.get("ridgeline", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
