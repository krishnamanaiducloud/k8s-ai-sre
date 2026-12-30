"""Pod age distribution — violin/box plot visualization.

Produces violin plot data showing the age distribution of pods per
namespace, revealing stale long-running pods and rapid churners
with quartile markers and density curves.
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


def _quartiles(values: List[float]) -> Dict:
    if not values:
        return {"q1": 0, "median": 0, "q3": 0, "min": 0, "max": 0, "iqr": 0}
    s = sorted(values)
    n = len(s)
    return {
        "min": round(s[0], 1),
        "q1": round(s[int(n * 0.25)], 1),
        "median": round(s[n // 2], 1),
        "q3": round(s[int(n * 0.75)], 1),
        "max": round(s[-1], 1),
        "iqr": round(s[int(n * 0.75)] - s[int(n * 0.25)], 1),
    }


def _density_curve(values: List[float], n_points: int = 30) -> List[Dict]:
    """Symmetric density for violin shape."""
    if not values:
        return []
    min_v, max_v = min(values), max(values)
    if min_v == max_v:
        return [{"y": min_v, "width": 1.0}]

    bandwidth = (max_v - min_v) / max(len(values) ** 0.4, 3)
    points = []
    for i in range(n_points):
        y = min_v + (max_v - min_v) * i / (n_points - 1)
        density = sum(math.exp(-0.5 * ((y - v) / bandwidth) ** 2) for v in values) / (len(values) * bandwidth)
        points.append({"y": round(y, 1), "width": round(density, 4)})

    # Normalize widths
    max_w = max(p["width"] for p in points) if points else 1
    for p in points:
        p["width"] = round(p["width"] / max_w, 3) if max_w > 0 else 0

    return points


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"violins": [], "summary": {}}

    now = datetime.now(timezone.utc)
    ns_ages: Dict[str, List[float]] = defaultdict(list)

    for pod in pods.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        created_str = pod.get("metadata", {}).get("creationTimestamp", "")
        try:
            created = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
            age_hours = (now - created).total_seconds() / 3600
            ns_ages[ns].append(age_hours)
        except (ValueError, TypeError):
            pass

    # Build violin data per namespace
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
    ]

    violins = []
    sorted_ns = sorted(ns_ages.items(), key=lambda x: -len(x[1]))[:15]

    for i, (ns, ages) in enumerate(sorted_ns):
        if not ages:
            continue
        quarts = _quartiles(ages)
        curve = _density_curve(ages)

        violins.append(
            {
                "namespace": ns,
                "density_curve": curve,
                "quartiles": quarts,
                "count": len(ages),
                "mean_hours": round(sum(ages) / len(ages), 1),
                "color": palette[i % len(palette)],
                "outliers": [round(a, 1) for a in ages if a > quarts["q3"] + 1.5 * quarts["iqr"]][:10],
            }
        )

    # Global stats
    all_ages = [a for ages in ns_ages.values() for a in ages]

    result = {
        "violins": violins,
        "chart_config": {
            "chart_type": "violin",
            "orientation": "vertical",
            "y_axis": {"label": "Pod Age (hours)", "log_scale": True},
            "show_box": True,
            "show_median": True,
            "show_outliers": True,
            "bandwidth": "silverman",
        },
        "summary": {
            "namespaces_plotted": len(violins),
            "total_pods": len(all_ages),
            "global_median_hours": round(sorted(all_ages)[len(all_ages) // 2], 1) if all_ages else 0,
            "oldest_pod_hours": round(max(all_ages), 1) if all_ages else 0,
            "youngest_pod_hours": round(min(all_ages), 1) if all_ages else 0,
            "pods_over_7d": sum(1 for a in all_ages if a > 168),
            "pods_under_1h": sum(1 for a in all_ages if a < 1),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_violins() -> List[Dict]:
    with _lock:
        return _last.get("violins", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
