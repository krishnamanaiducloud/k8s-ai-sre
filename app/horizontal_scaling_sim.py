"""HPA what-if simulator.

Takes current HPA config and simulates scaling behavior under different
CPU/memory loads to help tune min/max replicas and utilization targets.
"""

import json
import logging
import math
import threading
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


def analyze() -> Dict:
    hpas = _kube_json("get hpa --all-namespaces -o json")
    if not hpas:
        return {"hpas": [], "summary": {}}

    results = []
    for hpa in hpas.get("items", []):
        meta = hpa.get("metadata", {})
        spec = hpa.get("spec", {})
        status = hpa.get("status", {})

        min_replicas = spec.get("minReplicas", 1)
        max_replicas = spec.get("maxReplicas", 10)
        current = status.get("currentReplicas", 0)
        desired = status.get("desiredReplicas", 0)

        metrics = []
        for m in spec.get("metrics", []):
            mtype = m.get("type", "")
            if mtype == "Resource":
                res = m.get("resource", {})
                target = res.get("target", {})
                metrics.append(
                    {
                        "type": "Resource",
                        "name": res.get("name", ""),
                        "target_type": target.get("type", ""),
                        "target_value": target.get("averageUtilization", target.get("averageValue", "")),
                    }
                )

        # Simulate different load levels
        simulations = []
        for load_pct in [25, 50, 75, 100, 125, 150, 200]:
            sim_replicas = _simulate_replicas(current, load_pct, metrics, min_replicas, max_replicas)
            simulations.append(
                {
                    "load_percent": load_pct,
                    "predicted_replicas": sim_replicas,
                    "at_max": sim_replicas >= max_replicas,
                    "at_min": sim_replicas <= min_replicas,
                }
            )

        results.append(
            {
                "namespace": meta.get("namespace", ""),
                "name": meta.get("name", ""),
                "target": spec.get("scaleTargetRef", {}),
                "min_replicas": min_replicas,
                "max_replicas": max_replicas,
                "current_replicas": current,
                "desired_replicas": desired,
                "metrics": metrics,
                "simulations": simulations,
                "headroom_pct": round((max_replicas - current) / max_replicas * 100, 1) if max_replicas > 0 else 0,
            }
        )

    result = {
        "hpas": results,
        "summary": {
            "total_hpas": len(results),
            "at_max_replicas": sum(1 for h in results if h["current_replicas"] >= h["max_replicas"]),
            "at_min_replicas": sum(1 for h in results if h["current_replicas"] <= h["min_replicas"]),
            "avg_headroom_pct": round(sum(h["headroom_pct"] for h in results) / len(results), 1) if results else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _simulate_replicas(current: int, load_pct: int, metrics: List[Dict], min_r: int, max_r: int) -> int:
    if not metrics or current == 0:
        return current
    # Simple simulation: replicas scale proportionally to load vs target
    target_util = 50  # default
    for m in metrics:
        if m.get("name") == "cpu" and m.get("target_value"):
            try:
                target_util = int(m["target_value"])
            except (ValueError, TypeError):
                pass

    needed = math.ceil(current * (load_pct / target_util))
    return max(min_r, min(needed, max_r))


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
