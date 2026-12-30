"""
Prometheus metrics correlation client.

Connects to Prometheus HTTP API to fetch node/pod/storage metrics
and provides timeline correlation for incident enrichment.

Configuration via environment variables:
  PROMETHEUS_URL      — default: http://prometheus-server.monitoring.svc.cluster.local:9090
  PROMETHEUS_TIMEOUT  — HTTP timeout in seconds, default: 10
  PROMETHEUS_TOKEN    — Bearer token for authenticated endpoints (optional)
"""

import os
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

import requests

PROMETHEUS_URL = os.environ.get(
    "PROMETHEUS_URL",
    "http://prometheus-server.monitoring.svc.cluster.local:9090",
).rstrip("/")

_TIMEOUT = int(os.environ.get("PROMETHEUS_TIMEOUT", "10"))
_TOKEN = os.environ.get("PROMETHEUS_TOKEN", "")


# =========================================================
# LOW-LEVEL QUERY HELPERS
# =========================================================


def _headers() -> Dict:
    if _TOKEN:
        return {"Authorization": f"Bearer {_TOKEN}"}
    return {}


def _instant(promql: str) -> Optional[List]:
    try:
        r = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={"query": promql},
            headers=_headers(),
            timeout=_TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
        if data.get("status") == "success":
            return data["data"]["result"]
    except Exception:
        pass
    return None


def _range(
    promql: str,
    start: datetime,
    end: datetime,
    step: str = "1m",
) -> Optional[List]:
    try:
        r = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query_range",
            params={
                "query": promql,
                "start": start.isoformat(),
                "end": end.isoformat(),
                "step": step,
            },
            headers=_headers(),
            timeout=_TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
        if data.get("status") == "success":
            return data["data"]["result"]
    except Exception:
        pass
    return None


# =========================================================
# AVAILABILITY CHECK
# =========================================================


def is_available() -> bool:
    try:
        r = requests.get(
            f"{PROMETHEUS_URL}/-/healthy",
            headers=_headers(),
            timeout=3,
        )
        return r.status_code == 200
    except Exception:
        return False


# =========================================================
# INSTANT METRIC FETCHERS
# =========================================================


def fetch_node_metrics() -> Dict:
    return {
        "node_cpu_percent": _instant('100 - (avg by(node) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'),
        "node_memory_percent": _instant("100 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes * 100)"),
        "node_disk_percent": _instant(
            'round(100 - (node_filesystem_avail_bytes{mountpoint="/"} '
            '/ node_filesystem_size_bytes{mountpoint="/"} * 100), 0.1)'
        ),
        "node_disk_pressure": _instant('kube_node_status_condition{condition="DiskPressure",status="true"}'),
        "node_memory_pressure": _instant('kube_node_status_condition{condition="MemoryPressure",status="true"}'),
        "node_pid_pressure": _instant('kube_node_status_condition{condition="PIDPressure",status="true"}'),
    }


def fetch_pod_metrics(namespace: str = "") -> Dict:
    ns_filter = f',namespace="{namespace}"' if namespace else ""
    return {
        "pod_cpu_cores": _instant(
            f'sum by(pod,namespace) (rate(container_cpu_usage_seconds_total{{container!=""{ns_filter}}}[5m]))'
        ),
        "pod_memory_bytes": _instant(
            f'sum by(pod,namespace) (container_memory_working_set_bytes{{container!=""{ns_filter}}})'
        ),
        "pod_restart_count": _instant(
            f"sum by(pod,namespace) (kube_pod_container_status_restarts_total{{{ns_filter.lstrip(',')}}})"
        ),
        "pod_oom_count": _instant(
            f'sum by(pod,namespace) (kube_pod_container_status_last_terminated_reason{{reason="OOMKilled"{ns_filter}}})'
        ),
    }


def fetch_storage_metrics() -> Dict:
    return {
        "pvc_usage_percent": _instant(
            "round(kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes * 100, 0.1)"
        ),
        "pvc_inode_percent": _instant(
            "round(kubelet_volume_stats_inodes_used / kubelet_volume_stats_inodes * 100, 0.1)"
        ),
        "ephemeral_storage_bytes": _instant('container_fs_usage_bytes{id=~"/kubepods.*",container!=""}'),
    }


# =========================================================
# TIMELINE CORRELATION (RANGE QUERIES)
# =========================================================


def fetch_timeline_correlation(lookback_minutes: int = 30) -> Dict:
    """
    Fetch metric ranges over a lookback window for anomaly correlation.
    Step is 1m for short windows, 5m for longer ones.
    """
    now = datetime.now(timezone.utc)
    start = now - timedelta(minutes=lookback_minutes)
    step = "1m" if lookback_minutes <= 60 else "5m"

    return {
        "cpu_usage_range": _range(
            'sum by(node) (rate(node_cpu_seconds_total{mode!="idle"}[5m]))',
            start,
            now,
            step,
        ),
        "memory_available_range": _range(
            "sum by(node) (node_memory_MemAvailable_bytes)",
            start,
            now,
            step,
        ),
        "disk_fill_rate": _range(
            'rate(node_filesystem_avail_bytes{mountpoint="/"}[5m])',
            start,
            now,
            step,
        ),
        "evicted_pods_range": _range(
            'sum(kube_pod_status_reason{reason="Evicted"})',
            start,
            now,
            step,
        ),
        "restart_rate_range": _range(
            "sum by(pod,namespace) (rate(kube_pod_container_status_restarts_total[5m]))",
            start,
            now,
            step,
        ),
        "pvc_fill_range": _range(
            "kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes * 100",
            start,
            now,
            step,
        ),
    }


# =========================================================
# SUMMARY FORMATTER
# =========================================================


def _top_n(results: Optional[List], label_key: str, top_n: int = 5) -> List[Tuple]:
    if not results:
        return []
    pairs = []
    for r in results:
        try:
            label = r["metric"].get(label_key) or r["metric"].get("pod") or "unknown"
            val = float(r["value"][1])
            pairs.append((label, round(val, 2)))
        except Exception:
            continue
    return sorted(pairs, key=lambda x: -x[1])[:top_n]


def summarize_metrics(metrics: Dict) -> Dict:
    """
    Convert raw Prometheus instant results into a compact LLM-friendly summary.
    Returns dict of {metric_name: [(label, value), ...]} sorted by value descending.
    """
    summary: Dict = {}
    label_hints = {
        "node": [
            "node_cpu_percent",
            "node_memory_percent",
            "node_disk_percent",
            "node_disk_pressure",
            "node_memory_pressure",
            "node_pid_pressure",
        ],
        "pod": ["pod_cpu_cores", "pod_memory_bytes", "pod_restart_count", "pod_oom_count"],
        "persistentvolumeclaim": ["pvc_usage_percent", "pvc_inode_percent"],
        "container": ["ephemeral_storage_bytes"],
    }
    key_to_label = {v: k for k, vals in label_hints.items() for v in vals}

    for key, results in metrics.items():
        label_key = key_to_label.get(key, "pod")
        summary[key] = _top_n(results, label_key)

    return summary


def summarize_timeline(timeline: Dict) -> Dict:
    """
    Convert range query results into compact spike summaries.
    Returns dict of {metric: {"peak": val, "peak_label": label, "trend": "rising|falling|stable"}}.
    """
    summary: Dict = {}
    for key, results in timeline.items():
        if not results:
            continue
        for series in results[:3]:
            label = series["metric"].get("node") or series["metric"].get("pod") or "cluster"
            values = [float(v[1]) for v in series.get("values", []) if v[1] != "NaN"]
            if not values:
                continue
            peak = round(max(values), 2)
            last = values[-1]
            first = values[0]
            trend = "rising" if last > first * 1.1 else "falling" if last < first * 0.9 else "stable"
            summary.setdefault(key, []).append(
                {
                    "label": label,
                    "peak": peak,
                    "current": round(last, 2),
                    "trend": trend,
                }
            )
    return summary
