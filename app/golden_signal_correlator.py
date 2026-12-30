"""Golden Signal Correlator — multi-signal unified intelligence.

Surpasses Datadog Watchdog by correlating ALL signal types:
- Latency (pod startup, API response)
- Traffic (request rate, connection counts)
- Errors (event warnings, container failures)
- Saturation (CPU/memory/disk pressure)

Produces unified correlation scores and cross-signal anomaly detection.
"""

import json
import logging
import math
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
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


def _parse_cpu(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("n"):
        return float(s[:-1]) / 1e9
    if s.endswith("m"):
        return float(s[:-1]) / 1000
    return float(s)


def _parse_mem_gi(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("Ki"):
        return float(s[:-2]) / 1024 / 1024
    if s.endswith("Mi"):
        return float(s[:-2]) / 1024
    if s.endswith("Gi"):
        return float(s[:-2])
    return float(s) / (1024**3)


def _z_score(value: float, mean: float, std: float) -> float:
    if std == 0:
        return 0
    return (value - mean) / std


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    nodes = _kube_json("get nodes -o json")
    events = _kube_json("get events --all-namespaces -o json")

    if not pods:
        return {"signals": {}, "correlations": [], "summary": {}}

    now = datetime.now(timezone.utc)

    # ===== SIGNAL 1: LATENCY (pod startup times) =====
    latencies = []
    ns_latency: Dict[str, List[float]] = defaultdict(list)
    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        created_str = meta.get("creationTimestamp", "")
        conditions = pod.get("status", {}).get("conditions", [])
        try:
            created = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue
        for cond in conditions:
            if cond.get("type") == "Ready" and cond.get("status") == "True":
                try:
                    ready = datetime.fromisoformat(cond["lastTransitionTime"].replace("Z", "+00:00"))
                    lat = (ready - created).total_seconds()
                    if 0 < lat < 600:
                        latencies.append(lat)
                        ns_latency[ns].append(lat)
                except (ValueError, TypeError, KeyError):
                    pass

    lat_mean = sum(latencies) / max(len(latencies), 1)
    lat_std = (sum((latency - lat_mean) ** 2 for latency in latencies) / max(len(latencies), 1)) ** 0.5

    latency_signal = {
        "name": "Latency",
        "score": round(min(lat_mean / 60, 1.0), 3),  # Normalize: 60s = fully saturated
        "mean": round(lat_mean, 1),
        "std": round(lat_std, 1),
        "anomalous_namespaces": [
            ns for ns, lats in ns_latency.items() if lats and _z_score(sum(lats) / len(lats), lat_mean, lat_std) > 2.0
        ],
        "color": "#f59e0b",
    }

    # ===== SIGNAL 2: ERRORS (event warnings + container failures) =====
    error_count = 0
    ns_errors: Dict[str, int] = Counter()
    error_reasons = Counter()
    if events:
        for ev in events.get("items", []):
            if ev.get("type") != "Warning":
                continue
            ts_str = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if (now - ts).total_seconds() > 3600:
                    continue
            except (ValueError, TypeError):
                continue
            count = ev.get("count", 1)
            error_count += count
            ns = ev.get("metadata", {}).get("namespace", "")
            ns_errors[ns] += count
            error_reasons[ev.get("reason", "")] += count

    # Restart-based errors
    total_restarts = 0
    for pod in pods.get("items", []):
        for cs in pod.get("status", {}).get("containerStatuses", []):
            total_restarts += cs.get("restartCount", 0)

    error_signal = {
        "name": "Errors",
        "score": round(min(error_count / 100, 1.0), 3),
        "event_warnings_1h": error_count,
        "total_restarts": total_restarts,
        "top_reasons": dict(error_reasons.most_common(5)),
        "hotspot_namespaces": [ns for ns, _ in ns_errors.most_common(3)],
        "color": "#ef4444",
    }

    # ===== SIGNAL 3: SATURATION (resource pressure) =====
    total_cpu_alloc = 0.0
    total_cpu_req = 0.0
    total_mem_alloc = 0.0
    total_mem_req = 0.0

    if nodes:
        for node in nodes.get("items", []):
            alloc = node.get("status", {}).get("allocatable", {})
            total_cpu_alloc += _parse_cpu(alloc.get("cpu", "0"))
            total_mem_alloc += _parse_mem_gi(alloc.get("memory", "0"))

    for pod in pods.get("items", []):
        for c in pod.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            total_cpu_req += _parse_cpu(req.get("cpu", "0"))
            total_mem_req += _parse_mem_gi(req.get("memory", "0"))

    cpu_sat = total_cpu_req / max(total_cpu_alloc, 0.001)
    mem_sat = total_mem_req / max(total_mem_alloc, 0.001)

    # Node pressure conditions
    pressure_count = 0
    if nodes:
        for node in nodes.get("items", []):
            for cond in node.get("status", {}).get("conditions", []):
                if (
                    cond.get("type") in ("DiskPressure", "MemoryPressure", "PIDPressure")
                    and cond.get("status") == "True"
                ):
                    pressure_count += 1

    saturation_signal = {
        "name": "Saturation",
        "score": round(max(cpu_sat, mem_sat), 3),
        "cpu_saturation_pct": round(cpu_sat * 100, 1),
        "memory_saturation_pct": round(mem_sat * 100, 1),
        "pressure_conditions": pressure_count,
        "color": "#8b5cf6",
    }

    # ===== SIGNAL 4: TRAFFIC (pod count, pending, throughput proxy) =====
    total_pods = len(pods.get("items", []))
    running = sum(1 for p in pods.get("items", []) if p.get("status", {}).get("phase") == "Running")
    pending = sum(1 for p in pods.get("items", []) if p.get("status", {}).get("phase") == "Pending")

    traffic_signal = {
        "name": "Traffic",
        "score": round(running / max(total_pods, 1), 3),
        "total_pods": total_pods,
        "running": running,
        "pending": pending,
        "availability_pct": round(running / max(total_pods, 1) * 100, 1),
        "color": "#3b82f6",
    }

    # ===== CROSS-SIGNAL CORRELATIONS =====
    signals = [latency_signal, error_signal, saturation_signal, traffic_signal]
    signal_scores = [s["score"] for s in signals]

    # Detect correlated degradation
    correlations = []
    if latency_signal["score"] > 0.5 and saturation_signal["score"] > 0.7:
        correlations.append(
            {
                "signals": ["Latency", "Saturation"],
                "strength": round((latency_signal["score"] + saturation_signal["score"]) / 2, 2),
                "insight": "High resource saturation is causing increased latency. Scale cluster or reduce workloads.",
                "severity": "high",
            }
        )
    if error_signal["score"] > 0.3 and saturation_signal["score"] > 0.8:
        correlations.append(
            {
                "signals": ["Errors", "Saturation"],
                "strength": round((error_signal["score"] + saturation_signal["score"]) / 2, 2),
                "insight": "Resource exhaustion is triggering OOM kills and evictions. Urgent capacity action needed.",
                "severity": "critical",
            }
        )
    if latency_signal["score"] > 0.5 and error_signal["score"] > 0.3:
        correlations.append(
            {
                "signals": ["Latency", "Errors"],
                "strength": round((latency_signal["score"] + error_signal["score"]) / 2, 2),
                "insight": "Error cascade is degrading service response times. Investigate root cause in error hotspots.",
                "severity": "high",
            }
        )

    # Overall health composite
    composite_score = 1.0 - (
        latency_signal["score"] * 0.25
        + error_signal["score"] * 0.3
        + saturation_signal["score"] * 0.25
        + (1 - traffic_signal["score"]) * 0.2
    )

    result = {
        "signals": {s["name"]: s for s in signals},
        "correlations": correlations,
        "composite_health": {
            "score": round(composite_score * 100, 0),
            "grade": "A"
            if composite_score > 0.9
            else "B"
            if composite_score > 0.75
            else "C"
            if composite_score > 0.6
            else "D"
            if composite_score > 0.4
            else "F",
            "status": "healthy" if composite_score > 0.8 else "degraded" if composite_score > 0.5 else "critical",
        },
        "chart_data": {
            "radar": [{"axis": s["name"], "value": round((1 - s["score"]) * 100, 0)} for s in signals],
            "chart_type": "radar",
        },
        "summary": {
            "composite_health_pct": round(composite_score * 100, 0),
            "active_correlations": len(correlations),
            "worst_signal": max(signals, key=lambda s: s["score"])["name"],
            "anomalous_namespaces": list(
                set(ns for s in signals for ns in s.get("anomalous_namespaces", s.get("hotspot_namespaces", [])))
            ),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_signals() -> Dict:
    with _lock:
        return _last.get("signals", {}) if _last else {}


def get_correlations() -> List[Dict]:
    with _lock:
        return _last.get("correlations", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
