"""Visualization Studio engine for the existing Visualizations module.

This module is intentionally additive: it wraps the current /api/viz/* chart
modules and exposes a generic query/build/export/dashboard surface without
removing the fixed gallery charts.
"""

from __future__ import annotations

import base64
import csv
import html
import io
import json
import math
import os
import re
import struct
import time
import zlib
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Tuple

import requests

import alert_correlation_matrix
import api_server_latency_histogram
import certificate_expiry_timeline
import cluster_health_radar
import config_drift_timeline
import cost_allocation_marimekko
import deployment_frequency_tracker
import dns_query_flow
import event_stream_graph
import incident_burn_rate
import namespace_cost_sunburst
import namespace_resource_donut
import namespace_topology_map
import network_flow_visualizer
import node_capacity_treemap
import node_network_matrix
import node_pressure_timeline
import pod_resource_heatmap
import pod_status_waffle
import pv_capacity_stacked_bar
import resource_utilization_gauge
import service_dependency_mapper
import topology_engine
import workload_dependency_force_graph
import workload_scaling_timeline

try:
    import prometheus_query
except Exception:  # pragma: no cover
    prometheus_query = None  # type: ignore


TOOL_INFO = {
    "name": "visualization_studio",
    "category": "Visualization",
    "description": "Creates visualizations, dashboards, topology views, correlations, forecasts, metric queries, and exports.",
}

DATA_SOURCES = [
    "kubernetes",
    "metrics-api",
    "prometheus",
    "openshift",
    "custom-backend",
    "finops",
    "incidents",
    "topology",
    "predictive",
    "existing-viz",
]

CHART_TYPES = [
    "line",
    "area",
    "bar",
    "stacked-bar",
    "grouped-bar",
    "pie",
    "donut",
    "treemap",
    "sunburst",
    "heatmap",
    "histogram",
    "box-plot",
    "violin-plot",
    "density-plot",
    "scatter-plot",
    "bubble-plot",
    "parallel-coordinates",
    "radar",
    "sankey",
    "chord",
    "dependency-graph",
    "force-graph",
    "dag",
    "network-topology",
    "kubernetes-topology",
    "openshift-topology",
    "resource-graph",
    "timeline",
    "calendar-heatmap",
    "gantt",
    "waterfall",
    "funnel",
    "gauge",
    "kpi-card",
    "table",
    "pivot-table",
    "geo-map",
    "cluster-map",
    "architecture-diagram",
    "node-link-diagram",
    "flame-graph",
    "resource-hierarchy",
]

METRICS = [
    "cpu_requests",
    "cpu_limits",
    "cpu_usage",
    "memory_usage",
    "memory_requests",
    "pod_count",
    "container_count",
    "deployment_count",
    "replica_count",
    "restart_count",
    "pvc_usage",
    "pv_usage",
    "network_traffic",
    "error_rate",
    "latency",
    "availability",
    "dora_metrics",
    "cost_metrics",
    "namespace_metrics",
    "custom_metrics",
]

FORMULAS = [
    "sum",
    "avg",
    "min",
    "max",
    "count",
    "rate",
    "increase",
    "histogram_quantile",
    "percentile",
    "moving_average",
    "forecast",
    "anomaly_score",
    "custom_expression",
]

TIME_RANGES = ["last_hour", "last_24h", "last_week", "last_month", "custom"]
COMPARE_RANGES = ["none", "today_vs_yesterday", "this_week_vs_last_week", "this_month_vs_last_month"]

TOPOLOGY_TYPES = [
    "cluster-topology",
    "namespace-topology",
    "workload-dependency-graph",
    "service-dependency-graph",
    "ingress-flow",
    "route-flow",
    "pod-communication-graph",
    "network-policy-graph",
    "pvc-dependency-graph",
    "storage-flow",
    "opentelemetry-trace-graph",
    "kafka-topic-graph",
    "airflow-dag",
    "argocd-application-graph",
    "helm-dependency-graph",
    "operator-dependency-graph",
    "openshift-route-graph",
]

TEMPLATES: Dict[str, Dict[str, Any]] = {
    "kubernetes-capacity": {
        "name": "Kubernetes Capacity",
        "data_source": "kubernetes",
        "metric": "cpu_requests",
        "chart_type": "treemap",
        "tags": ["kubernetes", "capacity"],
    },
    "openshift-capacity": {
        "name": "OpenShift Capacity",
        "data_source": "openshift",
        "metric": "namespace_metrics",
        "chart_type": "treemap",
        "tags": ["openshift", "capacity"],
    },
    "finops": {
        "name": "FinOps",
        "data_source": "finops",
        "metric": "cost_metrics",
        "chart_type": "sunburst",
        "tags": ["cost"],
    },
    "dora": {
        "name": "DORA",
        "data_source": "existing-viz",
        "metric": "deployment_count",
        "chart_type": "line",
        "tags": ["ci/cd", "dora"],
    },
    "sre": {
        "name": "SRE",
        "data_source": "incidents",
        "metric": "availability",
        "chart_type": "gauge",
        "tags": ["slo"],
    },
    "networking": {
        "name": "Networking",
        "data_source": "topology",
        "metric": "network_traffic",
        "chart_type": "force-graph",
        "tags": ["network"],
    },
    "observability": {
        "name": "Observability",
        "data_source": "prometheus",
        "metric": "latency",
        "chart_type": "histogram",
        "tags": ["metrics"],
    },
    "security": {
        "name": "Security",
        "data_source": "existing-viz",
        "metric": "namespace_metrics",
        "chart_type": "sunburst",
        "tags": ["rbac"],
    },
    "cicd": {
        "name": "CI/CD",
        "data_source": "existing-viz",
        "metric": "deployment_count",
        "chart_type": "timeline",
        "tags": ["delivery"],
    },
    "gitops": {
        "name": "GitOps",
        "data_source": "topology",
        "metric": "deployment_count",
        "chart_type": "dag",
        "tags": ["gitops"],
    },
    "kafka": {
        "name": "Kafka",
        "data_source": "topology",
        "metric": "network_traffic",
        "chart_type": "sankey",
        "tags": ["messaging"],
    },
    "airflow": {
        "name": "Airflow",
        "data_source": "topology",
        "metric": "deployment_count",
        "chart_type": "dag",
        "tags": ["workflow"],
    },
    "opentelemetry": {
        "name": "OpenTelemetry",
        "data_source": "topology",
        "metric": "latency",
        "chart_type": "dependency-graph",
        "tags": ["traces"],
    },
    "dynatrace": {
        "name": "Dynatrace",
        "data_source": "prometheus",
        "metric": "availability",
        "chart_type": "radar",
        "tags": ["observability"],
    },
    "jaeger": {
        "name": "Jaeger",
        "data_source": "topology",
        "metric": "latency",
        "chart_type": "dependency-graph",
        "tags": ["tracing"],
    },
    "prometheus": {
        "name": "Prometheus",
        "data_source": "prometheus",
        "metric": "cpu_usage",
        "chart_type": "line",
        "tags": ["metrics"],
    },
    "storage": {
        "name": "Storage",
        "data_source": "kubernetes",
        "metric": "pvc_usage",
        "chart_type": "stacked-bar",
        "tags": ["storage"],
    },
    "namespace-health": {
        "name": "Namespace Health",
        "data_source": "kubernetes",
        "metric": "namespace_metrics",
        "chart_type": "donut",
        "tags": ["health"],
    },
    "platform-health": {
        "name": "Platform Health",
        "data_source": "kubernetes",
        "metric": "availability",
        "chart_type": "radar",
        "tags": ["health"],
    },
    "cluster-health": {
        "name": "Cluster Health",
        "data_source": "kubernetes",
        "metric": "availability",
        "chart_type": "radar",
        "tags": ["health"],
    },
}

_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_CACHE_TTL = int(os.environ.get("VIZ_STUDIO_CACHE_TTL", "45"))


def _store_path() -> Path:
    explicit = os.environ.get("VIZ_STUDIO_STORE")
    if explicit:
        return Path(explicit)
    data = Path("/data")
    if data.exists() and os.access(str(data), os.W_OK):
        return data / "visualization_dashboards.json"
    return Path(__file__).with_name("visualization_dashboards.json")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return text or "visualization"


def _deep_get(payload: Any, keys: Iterable[str]) -> Any:
    if payload is None:
        return None
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            if key in payload:
                return payload[key]
        for value in payload.values():
            nested = _deep_get(value, keys)
            if nested not in (None, [], {}):
                return nested
    return None


def _rows(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        rows = payload
    else:
        rows = (
            _deep_get(payload, ("cells", "rows", "items", "bars", "buckets", "timeline", "data", "values", "series"))
            or []
        )
    normalized: List[Dict[str, Any]] = []
    if isinstance(rows, list):
        for i, item in enumerate(rows[:100000]):
            if isinstance(item, dict):
                normalized.append(dict(item))
            elif isinstance(item, (list, tuple)):
                normalized.append({"index": i, "label": str(item[0]) if item else str(i), "value": _num(item[-1]) or 0})
            else:
                normalized.append({"index": i, "label": str(i), "value": _num(item) or 0})
    if not normalized and isinstance(payload, dict):
        for k, v in payload.items():
            if isinstance(v, (int, float, str)):
                normalized.append({"label": k, "value": _num(v) or 0})
    return normalized


def _num(value: Any) -> float | None:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)) and math.isfinite(float(value)):
        return float(value)
    try:
        text = str(value).strip()
        if text.endswith("%"):
            text = text[:-1]
        return float(text)
    except Exception:
        return None


def _first_numeric_key(rows: List[Dict[str, Any]], preferred: str = "") -> str:
    if preferred and any(_num(r.get(preferred)) is not None for r in rows):
        return preferred
    for row in rows:
        for key, value in row.items():
            if _num(value) is not None and key not in ("index",):
                return key
    return "value"


def _label_key(rows: List[Dict[str, Any]], preferred: str = "") -> str:
    if preferred and any(preferred in r for r in rows):
        return preferred
    candidates = (
        "namespace",
        "node",
        "pod",
        "deployment",
        "workload",
        "service",
        "name",
        "label",
        "type",
        "status",
        "id",
    )
    for key in candidates:
        if any(key in row for row in rows):
            return key
    return "label"


def _cache_key(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, default=str)[:4000]


def _sample_rows(metric: str, time_range: str = "last_24h") -> List[Dict[str, Any]]:
    namespaces = ["platform", "payments", "checkout", "observability", "security", "data", "ai"]
    now = datetime.now(timezone.utc)
    if metric in (
        "cpu_usage",
        "memory_usage",
        "error_rate",
        "latency",
        "network_traffic",
        "availability",
        "cost_metrics",
    ):
        rows = []
        for h in range(48):
            ts = now - timedelta(hours=47 - h)
            for i, ns in enumerate(namespaces[:5]):
                base = (i + 1) * 8 + h % 9
                rows.append(
                    {
                        "ts": ts.isoformat(timespec="minutes"),
                        "namespace": ns,
                        "value": round(base + math.sin(h / 4 + i) * 5, 2),
                        "cpu_usage": round(base * 0.8, 2),
                        "memory_usage": round(base * 96, 2),
                        "latency": round(40 + base * 2.4, 2),
                        "error_rate": round((i + 1) * 0.08 + (h % 5) * 0.03, 3),
                        "cost": round(base * 3.2, 2),
                    }
                )
        return rows
    return [
        {
            "namespace": ns,
            "value": (i + 1) * 12,
            "pod_count": (i + 2) * 3,
            "restart_count": i * 2,
            "cpu_requests": round((i + 1) * 0.8, 2),
            "memory_requests": (i + 1) * 256,
            "replica_count": i + 2,
        }
        for i, ns in enumerate(namespaces)
    ]


def _has_payload_data(data: Any) -> bool:
    if data is None:
        return False
    if isinstance(data, list):
        return len(data) > 0
    if not isinstance(data, dict):
        return True
    if data.get("nodes") or data.get("edges") or data.get("links"):
        return True
    if _rows(data):
        return True
    children = data.get("children")
    if isinstance(children, list) and children:
        return True
    for key in ("cells", "rows", "items", "bars", "buckets", "timeline", "data", "values", "series", "columns"):
        value = data.get(key)
        if isinstance(value, list) and value:
            return True
    return any(not isinstance(v, (dict, list)) and v not in (None, "", 0) for v in data.values())


def _namespace_graph(tree: Dict[str, Any], namespace: str) -> Dict[str, Any]:
    """Expose the real hierarchy to both the graph and the tree renderers."""
    groups = [
        group
        for group in tree.get("children", [])
        if group.get("name") and (not namespace or group["name"] == namespace)
    ]
    nodes, edges = [], []
    if groups:
        nodes.append({"id": "cluster", "name": tree.get("name") or "cluster", "kind": "cluster"})
    for group in groups:
        ns = group["name"]
        parent = f"namespace/{ns}"
        nodes.append({"id": parent, "name": ns, "kind": "namespace", "namespace": ns, "pods": group.get("pods")})
        edges.append({"source": "cluster", "target": parent, "type": "contains"})
        for workload in group.get("children", []):
            name = workload.get("name")
            if not name:
                continue
            wid = f"workload/{ns}/{name}"
            nodes.append(
                {**workload, "id": wid, "namespace": ns, "kind": "workload", "color": workload.get("health_color")}
            )
            edges.append({"source": parent, "target": wid, "type": "contains"})
    return {**tree, "children": groups, "nodes": nodes, "edges": edges}


def _topology_graph(raw: Dict[str, Any], kind: str, namespace: str = "") -> Dict[str, Any]:
    """Restrict the view to its selected resources and discard links with missing endpoints."""
    if "children" in raw and "nodes" not in raw:
        raw = _namespace_graph(raw, namespace)
    nodes = {}
    for row in raw.get("nodes") or []:
        key = row.get("id") or row.get("name")
        if not key or (namespace and row.get("namespace") != namespace and row.get("kind") != "cluster"):
            continue
        name = row.get("name") or row.get("label") or key
        nodes[key] = {
            **row,
            "id": key,
            "name": name,
            "label": row.get("label") or name,
            "kind": row.get("kind") or row.get("type") or "resource",
        }
    edges = []
    for row in raw.get("edges") or raw.get("links") or []:
        source, target = row.get("source") or row.get("from"), row.get("target") or row.get("to")
        if source in nodes and target in nodes:
            edges.append({**row, "source": source, "target": target})
    focus = {
        "pvc-dependency-graph": {"pvc", "persistentvolumeclaim"},
        "storage-flow": {"pvc", "persistentvolumeclaim", "persistentvolume", "storageclass"},
        "ingress-flow": {"ingress"},
        "route-flow": {"ingress", "route", "virtualservice"},
        "openshift-route-graph": {"route"},
        "kafka-topic-graph": {"kafkatopic"},
        "airflow-dag": {"dag"},
        "argocd-application-graph": {"application"},
        "helm-dependency-graph": {"helmrelease"},
        "operator-dependency-graph": {"clusterserviceversion", "subscription"},
    }.get(kind)
    if kind == "network-policy-graph":
        edges = [edge for edge in edges if edge.get("policy")]
        visible = {edge[key] for edge in edges for key in ("source", "target")}
        nodes = {key: row for key, row in nodes.items() if key in visible}
    elif focus or kind == "opentelemetry-trace-graph":
        if focus:
            selected = {
                key for key, row in nodes.items() if {row["kind"].lower(), str(row.get("type", "")).lower()} & focus
            }
        else:
            selected = {key for key, row in nodes.items() if (row.get("trace_count") or 0) > 0}
        edges = [edge for edge in edges if edge["source"] in selected or edge["target"] in selected]
        visible = selected | {edge[key] for edge in edges for key in ("source", "target")}
        nodes = {key: row for key, row in nodes.items() if key in visible}
    return {**raw, "nodes": list(nodes.values()), "edges": edges, "links": edges, "topology_type": kind}


def _source_payload(
    source: str, metric: str, topology_type: str = "", refresh: bool = False, namespace: str = ""
) -> Tuple[Any, Dict[str, Any]]:
    key = _cache_key({"source": source, "metric": metric, "topology_type": topology_type, "namespace": namespace})
    if not refresh and key in _CACHE and time.time() - _CACHE[key][0] < _CACHE_TTL:
        cached = deepcopy(_CACHE[key][1])
        return cached.get("data"), cached.get("summary", {})

    summary: Dict[str, Any] = {}
    data: Any = None
    try:
        if source in ("kubernetes", "metrics-api", "openshift", "existing-viz"):
            if metric in (
                "memory_usage",
                "cpu_usage",
                "cpu_requests",
                "memory_requests",
                "restart_count",
                "pod_count",
                "container_count",
            ):
                analyzed = pod_resource_heatmap.analyze()
                data = pod_resource_heatmap.get_heatmap() or analyzed.get("heatmap")
                summary = pod_resource_heatmap.get_summary() or analyzed.get("summary", {})
            elif metric in ("pvc_usage", "pv_usage"):
                analyzed = pv_capacity_stacked_bar.analyze()
                data = pv_capacity_stacked_bar.get_stacked_bar() or analyzed
                summary = pv_capacity_stacked_bar.get_summary() or analyzed.get("summary", {})
            elif metric in ("deployment_count", "dora_metrics"):
                analyzed = deployment_frequency_tracker.analyze()
                data = {"timeline": deployment_frequency_tracker.get_timeline() or analyzed.get("timeline", [])}
                summary = deployment_frequency_tracker.get_summary() or analyzed.get("summary", {})
            elif metric in ("availability", "namespace_metrics"):
                analyzed = cluster_health_radar.analyze()
                data = cluster_health_radar.get_radar() or analyzed.get("radar")
                summary = cluster_health_radar.get_summary() or analyzed.get("summary", {})
            else:
                analyzed = node_capacity_treemap.analyze()
                data = node_capacity_treemap.get_treemap() or analyzed.get("treemap")
                summary = node_capacity_treemap.get_summary() or analyzed.get("summary", {})
        elif source == "finops":
            analyzed = namespace_cost_sunburst.analyze()
            data = namespace_cost_sunburst.get_sunburst() or analyzed.get("sunburst")
            summary = namespace_cost_sunburst.get_summary() or analyzed.get("summary", {})
        elif source == "incidents":
            analyzed = incident_burn_rate.analyze()
            data = incident_burn_rate.get_burn_rate() or analyzed.get("burn_rate")
            summary = incident_burn_rate.get_summary() or analyzed.get("summary", {})
        elif source == "topology":
            if topology_type in ("namespace-topology", "resource-hierarchy"):
                analyzed = namespace_topology_map.analyze()
                data = analyzed.get("circle_pack") or {}
                summary = analyzed.get("summary") or {}
                if namespace:
                    summary = {}
            elif topology_type in (
                "service-dependency-graph",
                "workload-dependency-graph",
                "network-policy-graph",
                "pod-communication-graph",
            ):
                analyzer = {
                    "service-dependency-graph": service_dependency_mapper,
                    "workload-dependency-graph": workload_dependency_force_graph,
                    "network-policy-graph": network_flow_visualizer,
                    "pod-communication-graph": network_flow_visualizer,
                }[topology_type]
                analyzed = analyzer.analyze()
                data = analyzed.get("graph") or {}
                if not namespace and topology_type != "network-policy-graph":
                    summary = analyzed.get("summary") or {}
                if topology_type in ("network-policy-graph", "pod-communication-graph"):
                    summary = {
                        **summary,
                        "source": "Kubernetes endpoints and policy selectors",
                        "observed_traffic": False,
                    }
            else:
                data = topology_engine.build_live_topology("", True, True, 500, "5m")
                summary = {"source": "live-topology"}
        elif source == "prometheus" and prometheus_query:
            prom = prometheus_query.fetch_pod_metrics()
            rows = []
            for name, series in (prom or {}).items():
                for item in series or []:
                    metric_labels = item.get("metric", {})
                    value = item.get("value", [None, 0])[-1]
                    rows.append(
                        {
                            "metric": name,
                            "namespace": metric_labels.get("namespace", ""),
                            "pod": metric_labels.get("pod", ""),
                            "value": _num(value) or 0,
                        }
                    )
            data = rows
            summary = {"prometheus_available": prometheus_query.is_available(), "series": len(rows)}
        elif source == "predictive":
            analyzed = workload_scaling_timeline.analyze()
            data = workload_scaling_timeline.get_timelines() or analyzed
            summary = workload_scaling_timeline.get_summary() or analyzed.get("summary", {})
    except Exception as exc:
        summary = {"warning": f"{source} unavailable: {exc.__class__.__name__}"}

    if source == "topology":
        data = _topology_graph(data or {}, topology_type, namespace)
        summary = {**summary, "nodes": len(data["nodes"]), "edges": len(data["edges"])}
        if not data["nodes"]:
            name = (topology_type or "topology").replace("-", " ")
            summary.setdefault("warning", f"No matching resources available for {name}. Check scope and data sources.")
    elif not _has_payload_data(data):
        data = _sample_rows(metric)
        summary = {**summary, "fallback": True, "points": len(_rows(data))}
    _CACHE[key] = (time.time(), {"data": deepcopy(data), "summary": deepcopy(summary)})
    return data, summary


def _aggregate(rows: List[Dict[str, Any]], group_by: str, value_key: str, aggregation: str) -> List[Dict[str, Any]]:
    if not rows:
        return []
    group_by = group_by or _label_key(rows)
    value_key = value_key or _first_numeric_key(rows)
    buckets: Dict[str, List[float]] = {}
    for row in rows:
        label = str(row.get(group_by) or row.get("label") or row.get("name") or "unknown")
        value = _num(row.get(value_key))
        if value is None:
            value = _num(row.get("value")) or 0
        buckets.setdefault(label, []).append(value)
    out = []
    for label, values in buckets.items():
        if aggregation == "avg":
            value = sum(values) / len(values)
        elif aggregation == "min":
            value = min(values)
        elif aggregation == "max":
            value = max(values)
        elif aggregation == "count":
            value = len(values)
        else:
            value = sum(values)
        out.append(
            {
                group_by: label,
                "label": label,
                "value": round(value, 4),
                value_key: round(value, 4),
                "count": len(values),
            }
        )
    return sorted(out, key=lambda r: r["value"], reverse=True)


def _apply_formula(
    rows: List[Dict[str, Any]], formula: str, value_key: str
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    formula = (formula or "").strip().lower()
    if not formula:
        return rows, {}
    values = [_num(r.get(value_key)) if _num(r.get(value_key)) is not None else _num(r.get("value")) for r in rows]
    values = [v for v in values if v is not None]
    if not values:
        return rows, {"formula": formula, "warning": "no numeric values"}
    if formula.startswith(("sum", "avg", "min", "max", "count", "percentile", "histogram_quantile")):
        if formula.startswith("avg"):
            value = sum(values) / len(values)
        elif formula.startswith("min"):
            value = min(values)
        elif formula.startswith("max"):
            value = max(values)
        elif formula.startswith("count"):
            value = len(values)
        elif formula.startswith(("percentile", "histogram_quantile")):
            pct = 0.95
            m = re.search(r"\((0?\.\d+|\d+)", formula)
            if m:
                pct = min(1, max(0, float(m.group(1))))
            values_sorted = sorted(values)
            value = values_sorted[min(len(values_sorted) - 1, int(round((len(values_sorted) - 1) * pct)))]
        else:
            value = sum(values)
        return [{"label": formula.split("(")[0], "value": round(value, 4), value_key: round(value, 4)}], {
            "formula": formula
        }
    if formula.startswith("increase"):
        value = values[-1] - values[0] if len(values) > 1 else 0
        return [{"label": "increase", "value": round(value, 4), value_key: round(value, 4)}], {"formula": formula}
    if formula.startswith("rate"):
        value = (values[-1] - values[0]) / max(1, len(values) - 1) if len(values) > 1 else 0
        return [{"label": "rate", "value": round(value, 4), value_key: round(value, 4)}], {"formula": formula}
    if "moving" in formula:
        window = 5
        out = []
        for i, row in enumerate(rows):
            subset = values[max(0, i - window + 1) : i + 1]
            item = dict(row)
            item["moving_average"] = round(sum(subset) / len(subset), 4)
            out.append(item)
        return out, {"formula": formula, "window": window}
    if "forecast" in formula:
        out = list(rows)
        trend = (values[-1] - values[0]) / max(1, len(values) - 1) if len(values) > 1 else 0
        base = values[-1]
        for i in range(1, 13):
            out.append(
                {
                    "label": f"forecast+{i}",
                    "ts": (datetime.now(timezone.utc) + timedelta(hours=i)).isoformat(timespec="minutes"),
                    "value": round(max(0, base + trend * i), 4),
                    value_key: round(max(0, base + trend * i), 4),
                    "forecast": True,
                }
            )
        return out, {"formula": formula, "periods": 12}
    if "anomaly" in formula:
        mean = sum(values) / len(values)
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        std = math.sqrt(variance) or 1
        out = []
        for row in rows:
            value = _num(row.get(value_key)) or _num(row.get("value")) or 0
            item = dict(row)
            item["anomaly_score"] = round(abs(value - mean) / std, 3)
            out.append(item)
        return out, {"formula": formula, "mean": round(mean, 4)}
    return rows, {"formula": formula, "mode": "custom_expression_passthrough"}


def _renderer_kind(chart_type: str) -> str:
    chart_type = (chart_type or "").lower()
    if chart_type in ("line", "area", "timeline", "density-plot"):
        return "timeline"
    if chart_type in ("bar", "stacked-bar", "grouped-bar", "histogram", "waterfall", "funnel"):
        return "bar"
    if chart_type in ("pie", "donut"):
        return "donut"
    if chart_type in ("treemap", "resource-hierarchy", "flame-graph"):
        return "treemap"
    if chart_type == "sunburst":
        return "sunburst"
    if chart_type in ("heatmap", "calendar-heatmap"):
        return "heatmap"
    if chart_type in ("scatter-plot", "bubble-plot", "box-plot", "violin-plot"):
        return "scatter"
    if chart_type in ("radar",):
        return "radar"
    if (
        "graph" in chart_type
        or "topology" in chart_type
        or chart_type
        in ("dag", "sankey", "chord", "architecture-diagram", "node-link-diagram", "cluster-map", "geo-map")
    ):
        return "graph"
    if chart_type in ("gauge", "kpi-card"):
        return "gauge"
    return "fallback"


def _chart_data(
    chart_type: str, rows: List[Dict[str, Any]], raw: Any, label_key: str, value_key: str, topology_type: str = ""
) -> Any:
    kind = _renderer_kind(chart_type)
    if kind == "graph":
        if isinstance(raw, dict) and (raw.get("nodes") or raw.get("edges") or raw.get("links")):
            return raw
        return _topology_graph({}, topology_type or chart_type)
    if kind in ("treemap", "sunburst"):
        if isinstance(raw, dict) and raw.get("children"):
            return {"name": raw.get("name") or "root", "children": raw["children"]}
        return {
            "name": "root",
            "children": [
                {
                    "name": str(r.get("label") or r.get(label_key)),
                    "value": _num(r.get(value_key)) or _num(r.get("value")) or 1,
                }
                for r in rows[:100]
            ],
        }
    if kind == "heatmap":
        return {
            "cells": [
                {
                    "node": r.get("node") or r.get("namespace") or r.get("label"),
                    "pod": r.get("pod") or r.get("label") or str(i),
                    "value": _num(r.get(value_key)) or _num(r.get("value")) or 0,
                    "intensity": _num(r.get(value_key)) or _num(r.get("value")) or 0,
                }
                for i, r in enumerate(rows[:1000])
            ]
        }
    if kind == "radar":
        return {
            "axes": [
                {
                    "axis": str(r.get("label") or r.get(label_key)),
                    "value": _num(r.get(value_key)) or _num(r.get("value")) or 0,
                }
                for r in rows[:12]
            ]
        }
    if kind == "gauge":
        return [
            {
                "name": str(r.get("label") or r.get(label_key)),
                "value": _num(r.get(value_key)) or _num(r.get("value")) or 0,
                "max": max(100, _num(r.get(value_key)) or _num(r.get("value")) or 0),
            }
            for r in rows[:8]
        ]
    return rows


def catalog() -> Dict[str, Any]:
    return {
        "tool": TOOL_INFO,
        "data_sources": DATA_SOURCES,
        "chart_types": CHART_TYPES,
        "metrics": METRICS,
        "formulas": FORMULAS,
        "time_ranges": TIME_RANGES,
        "compare_ranges": COMPARE_RANGES,
        "topology_types": TOPOLOGY_TYPES,
        "templates": TEMPLATES,
        "pipeline": ["Data Sources", "Query Layer", "Transformation Engine", "Visualization Engine", "Chart Renderer"],
    }


def build_definition(payload: Dict[str, Any]) -> Dict[str, Any]:
    template_id = str(payload.get("template") or "")
    template = dict(TEMPLATES.get(template_id, {}))
    definition = {
        "id": payload.get("id") or f"viz-{int(time.time())}",
        "title": payload.get("title") or template.get("name") or "Custom Visualization",
        "description": payload.get("description") or "Built in Visualization Studio.",
        "data_source": payload.get("data_source") or template.get("data_source") or "kubernetes",
        "metric": payload.get("metric") or template.get("metric") or "cpu_usage",
        "chart_type": payload.get("chart_type") or template.get("chart_type") or "bar",
        "filters": payload.get("filters") or {},
        "aggregation": payload.get("aggregation") or "sum",
        "group_by": payload.get("group_by") or "namespace",
        "time_range": payload.get("time_range") or "last_24h",
        "compare_range": payload.get("compare_range") or "none",
        "formula": payload.get("formula") or "",
        "topology_type": payload.get("topology_type") or "",
        "refresh_rate": payload.get("refresh_rate") or "60s",
        "owner": payload.get("owner") or "platform",
        "tags": payload.get("tags") or template.get("tags") or [],
        "created_date": payload.get("created_date") or _now(),
        "config": payload.get("config") or {},
    }
    definition["query"] = {
        "source": definition["data_source"],
        "metric": definition["metric"],
        "filters": definition["filters"],
        "aggregation": definition["aggregation"],
        "group_by": definition["group_by"],
        "time_range": definition["time_range"],
        "formula": definition["formula"],
    }
    return definition


def query(payload: Dict[str, Any]) -> Dict[str, Any]:
    definition = build_definition(payload)
    key = _cache_key({"query": definition, "refresh": bool(payload.get("refresh"))})
    if not payload.get("refresh") and key in _CACHE and time.time() - _CACHE[key][0] < _CACHE_TTL:
        return deepcopy(_CACHE[key][1])

    filters = definition.get("filters")
    namespace = str(filters.get("namespace") or "").strip() if isinstance(filters, dict) else ""
    raw, source_summary = _source_payload(
        definition["data_source"],
        definition["metric"],
        definition.get("topology_type") or "",
        refresh=bool(payload.get("refresh")),
        namespace=namespace if definition["data_source"] == "topology" else "",
    )
    rows = raw["nodes"] if definition["data_source"] == "topology" else _rows(raw)
    label_key = definition.get("group_by") or _label_key(rows)
    value_key = payload.get("value_field") or _first_numeric_key(rows, definition["metric"])
    if definition["data_source"] != "topology" and _renderer_kind(definition["chart_type"]) not in (
        "graph",
        "treemap",
        "sunburst",
        "radar",
    ):
        transformed = _aggregate(rows, label_key, value_key, definition["aggregation"])
    else:
        transformed = rows[:50000]
    transformed, formula_meta = _apply_formula(transformed, definition.get("formula", ""), value_key)
    chart_data = _chart_data(
        definition["chart_type"], transformed, raw, label_key, value_key, definition.get("topology_type") or ""
    )
    response = {
        "ok": True,
        "definition": definition,
        "data": chart_data,
        "rows": transformed[:50000],
        "raw": raw if payload.get("include_raw") else None,
        "summary": {
            **(source_summary if isinstance(source_summary, dict) else {}),
            "row_count": len(transformed),
            "source_row_count": len(rows),
            "chart_type": definition["chart_type"],
            "renderer": _renderer_kind(definition["chart_type"]),
        },
        "metadata": {
            "title": definition["title"],
            "description": definition["description"],
            "query": definition["query"],
            "data_source": definition["data_source"],
            "refresh_rate": definition["refresh_rate"],
            "owner": definition["owner"],
            "created_date": definition["created_date"],
            "tags": definition["tags"],
        },
        "renderer": {
            "kind": _renderer_kind(definition["chart_type"]),
            "supports": [
                "zoom",
                "pan",
                "brush",
                "cross-filter",
                "drill-down",
                "highlight",
                "search",
                "grouping",
                "export",
                "comparison",
            ],
        },
        "drilldown": _drilldown(definition, transformed),
        "performance": {
            "max_points": 100000,
            "returned_points": len(transformed),
            "virtualization": len(transformed) > 1000,
            "cache_ttl_seconds": _CACHE_TTL,
        },
        "formula": formula_meta,
    }
    _CACHE[key] = (time.time(), deepcopy(response))
    return response


def build(payload: Dict[str, Any]) -> Dict[str, Any]:
    mode = str(payload.get("mode") or "").lower()
    if mode == "correlation":
        return correlation(payload)
    if mode == "forecast":
        return forecast(payload)
    return query(payload)


def _drilldown(definition: Dict[str, Any], rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    path = ["Namespace", "Deployment", "ReplicaSet", "Pod", "Container"]
    selected = rows[:25]
    return {
        "path": path,
        "current_level": definition.get("group_by") or "namespace",
        "items": [
            {
                "label": r.get("label") or r.get(definition.get("group_by", "namespace")) or f"item-{i}",
                "value": r.get("value", 0),
                "next_level": path[min(1, len(path) - 1)],
            }
            for i, r in enumerate(selected)
        ],
    }


def correlation(payload: Dict[str, Any]) -> Dict[str, Any]:
    left = query({**payload, "metric": payload.get("metric_x") or "cpu_usage", "chart_type": "bar"})
    right = query({**payload, "metric": payload.get("metric_y") or "memory_usage", "chart_type": "bar"})
    left_map = {str(r.get("label")): r for r in left.get("rows", [])}
    right_map = {str(r.get("label")): r for r in right.get("rows", [])}
    keys = sorted(set(left_map) | set(right_map))
    points = []
    for key in keys:
        x = _num(left_map.get(key, {}).get("value")) or 0
        y = _num(right_map.get(key, {}).get("value")) or 0
        points.append({"label": key, "x": x, "y": y, "value": round((x + y) / 2, 4)})
    definition = build_definition(
        {
            **payload,
            "title": payload.get("title") or f"{payload.get('metric_x', 'CPU')} vs {payload.get('metric_y', 'Memory')}",
            "chart_type": payload.get("chart_type") or "scatter-plot",
        }
    )
    return {
        "ok": True,
        "definition": definition,
        "data": points,
        "rows": points,
        "summary": {
            "points": len(points),
            "metric_x": payload.get("metric_x") or "cpu_usage",
            "metric_y": payload.get("metric_y") or "memory_usage",
        },
        "metadata": {
            "title": definition["title"],
            "description": "Correlation analysis",
            "query": definition["query"],
            "data_source": definition["data_source"],
            "refresh_rate": definition["refresh_rate"],
            "owner": definition["owner"],
            "created_date": definition["created_date"],
            "tags": ["correlation"],
        },
        "renderer": {
            "kind": "scatter",
            "supports": ["zoom", "pan", "brush", "cross-filter", "drill-down", "highlight", "export"],
        },
    }


def forecast(payload: Dict[str, Any]) -> Dict[str, Any]:
    base = query(
        {
            **payload,
            "formula": "forecast()",
            "chart_type": payload.get("chart_type") or "line",
            "data_source": payload.get("data_source") or "predictive",
        }
    )
    base["definition"]["title"] = payload.get("title") or f"{base['definition']['metric']} forecast"
    base["summary"]["forecast"] = True
    base["metadata"]["tags"] = list(dict.fromkeys((base["metadata"].get("tags") or []) + ["forecast", "predictive"]))
    return base


def _deterministic_ai(prompt: str) -> Dict[str, Any]:
    text = (prompt or "").lower()
    payload: Dict[str, Any] = {
        "title": prompt[:80] or "AI Visualization",
        "data_source": "kubernetes",
        "metric": "cpu_usage",
        "chart_type": "bar",
        "aggregation": "sum",
        "group_by": "namespace",
    }
    if "memory" in text:
        payload["metric"] = "memory_usage"
    if "restart" in text:
        payload.update({"metric": "restart_count", "chart_type": "heatmap"})
    if "deployment frequency" in text or "dora" in text:
        payload.update(
            {"metric": "deployment_count", "chart_type": "line", "data_source": "existing-viz", "template": "dora"}
        )
    if "cost" in text or "finops" in text:
        payload.update(
            {"metric": "cost_metrics", "chart_type": "sunburst", "data_source": "finops", "template": "finops"}
        )
    if "route" in text and "topology" in text:
        payload.update(
            {
                "data_source": "topology",
                "metric": "network_traffic",
                "chart_type": "openshift-topology",
                "topology_type": "openshift-route-graph",
            }
        )
    elif "topology" in text or "dependency" in text or "traffic flow" in text or "kafka" in text:
        payload.update(
            {
                "data_source": "topology",
                "metric": "network_traffic",
                "chart_type": "force-graph",
                "topology_type": "kafka-topic-graph" if "kafka" in text else "workload-dependency-graph",
            }
        )
    if "forecast" in text or "predict" in text or "growth" in text:
        payload.update({"data_source": "predictive", "chart_type": "line", "formula": "forecast()"})
    if "heatmap" in text:
        payload["chart_type"] = "heatmap"
    if "pie" in text:
        payload["chart_type"] = "pie"
    if "donut" in text:
        payload["chart_type"] = "donut"
    if "scatter" in text or " vs " in text:
        payload.update(
            {"mode": "correlation", "chart_type": "scatter-plot", "metric_x": "cpu_usage", "metric_y": "memory_usage"}
        )
    return payload


def _ollama_suggest(prompt: str, baseline: Dict[str, Any]) -> Dict[str, Any]:
    base = (os.getenv("OLLAMA_BASE_URL") or os.getenv("OLLAMA_URL", "http://localhost:11434")).rstrip("/")
    if "/api/" in base:
        base = base.rsplit("/api/", 1)[0]
    model = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    request = (
        "Return JSON only for a visualization definition. Allowed chart_types="
        + json.dumps(CHART_TYPES)
        + "; allowed metrics="
        + json.dumps(METRICS)
        + "; allowed data_sources="
        + json.dumps(DATA_SOURCES)
        + "; baseline="
        + json.dumps(baseline)
        + "; prompt="
        + prompt[:2000]
    )
    try:
        resp = requests.post(
            f"{base}/api/generate",
            json={"model": model, "prompt": request, "stream": False, "options": {"temperature": 0}},
            timeout=5,
        )
        resp.raise_for_status()
        text = str(resp.json().get("response") or "")
        match = re.search(r"\{.*\}", text, re.S)
        if not match:
            return {}
        data = json.loads(match.group(0))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        return {"ai_error": f"Ollama unavailable or timed out: {exc.__class__.__name__}"}


def ai(payload: Dict[str, Any]) -> Dict[str, Any]:
    prompt = str(payload.get("prompt") or payload.get("question") or "")
    baseline = _deterministic_ai(prompt)
    advice = {}
    if payload.get("use_ai", True):
        advice = _ollama_suggest(prompt, baseline)
    merged = dict(baseline)
    for key in (
        "title",
        "description",
        "data_source",
        "metric",
        "chart_type",
        "aggregation",
        "group_by",
        "time_range",
        "formula",
        "topology_type",
        "mode",
        "metric_x",
        "metric_y",
    ):
        value = advice.get(key)
        if value:
            if key == "chart_type" and value not in CHART_TYPES:
                continue
            if key == "metric" and value not in METRICS:
                continue
            if key == "data_source" and value not in DATA_SOURCES:
                continue
            merged[key] = value
    result = build(merged)
    result["ai"] = {
        "prompt": prompt,
        "source": "ollama+deterministic" if advice and not advice.get("ai_error") else "deterministic",
        "suggestion": merged,
        "error": advice.get("ai_error"),
    }
    return result


def _csv_text(rows: List[Dict[str, Any]]) -> str:
    if not rows:
        return ""
    fields = list(dict.fromkeys(k for row in rows for k in row.keys()))
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def _report_scene(result, rows):
    """Build a bounded diagram or a labelled numeric summary from data, never supplied markup."""
    definition = result.get("definition") or {}
    data = result.get("data") or {}
    title = str(definition.get("title") or "Visualization")[:72]
    if (result.get("summary") or {}).get("fallback"):
        title = "Sample data - " + title
    scene = [("rect", "#101827", 0, 0, 1000, 680), ("text", "#f1f5f9", 30, 37, title)]
    if isinstance(data, dict) and "nodes" in data:
        nodes = data.get("nodes") or []
        if not nodes:
            raise ValueError("No graph nodes are available to export.")
        positions = {str(node["id"]): (32 + 240 * (i % 4), 88 + 96 * (i // 4)) for i, node in enumerate(nodes[:24])}
        edges = data.get("edges") or data.get("links") or []
        connected = 0
        for edge in edges[:500]:
            start = positions.get(str(edge.get("source", edge.get("from"))))
            end = positions.get(str(edge.get("target", edge.get("to"))))
            if start and end:
                scene.append(("line", "#8299b8", start[0] + 103, start[1] + 25, end[0] + 103, end[1] + 25))
                connected += 1
        scene.append(
            (
                "text",
                "#93c5fd",
                30,
                62,
                f"Showing {len(positions)} of {len(nodes)} resources and {connected} of {len(edges)} links",
            )
        )
        for node in nodes[:24]:
            x, y = positions[str(node["id"])]
            label = str(node.get("label") or node.get("name") or node["id"])[:18]
            kind = node.get("kind") or node.get("type") or "resource"
            detail = "/".join(filter(None, [str(node.get("namespace") or ""), str(kind)]))
            scene.extend(
                [
                    ("rect", "#213550", x, y, 206, 55),
                    ("rect", "#2dd4bf", x, y, 4, 55),
                    ("text", "#f1f5f9", x + 12, y + 20, label),
                    ("text", "#93c5fd", x + 12, y + 42, detail[:18]),
                ]
            )
    else:
        sample = [row for row in rows[:1000] if isinstance(row, dict)]
        key = _first_numeric_key(sample, definition.get("metric") or "value")
        label_key = _label_key(sample, definition.get("group_by") or "")
        points = [(row, _num(row.get(key))) for row in sample]
        points = [(row, value) for row, value in points if value is not None and math.isfinite(value)][:16]
        if not points:
            raise ValueError("No numeric values are available to export. Choose JSON or CSV for raw records.")
        scale = max(abs(value) for _, value in points) or 1
        negative = any(value < 0 for _, value in points)
        origin = 550 if negative else 300
        scene.append(("text", "#93c5fd", 30, 64, f"{key[:35]} - showing {len(points)} of {len(rows)} rows"))
        scene.append(("line", "#8299b8", origin, 85, origin, 85 + 36 * len(points)))
        for index, (row, value) in enumerate(points):
            y = 90 + index * 36
            label = str(row.get("label") or row.get(label_key) or index + 1)
            length = round(value / scale * (250 if negative else 500))
            scene.extend(
                [
                    ("text", "#f1f5f9", 30, y + 16, label[:25]),
                    ("rect", "#fbbf24" if value < 0 else "#2dd4bf", origin + min(0, length), y, abs(length), 22),
                    ("text", "#f1f5f9", 820, y + 16, f"{value:.6g}"),
                ]
            )
    return scene


def _report_svg(scene):
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="680" viewBox="0 0 1000 680">']
    for action, color, x, y, *args in scene:
        if action == "text":
            label = html.escape("".join(c if c.isprintable() else " " for c in args[0]))
            parts.append(f'<text x="{x}" y="{y}" fill="{color}" font-family="monospace" font-size="15">{label}</text>')
        elif action == "rect":
            parts.append(f'<rect x="{x}" y="{y}" width="{args[0]}" height="{args[1]}" fill="{color}"/>')
        else:
            parts.append(f'<line x1="{x}" y1="{y}" x2="{args[0]}" y2="{args[1]}" stroke="{color}"/>')
    return "".join(parts) + "</svg>"


def _report_pdf(scene):
    """A one-page vector report. Only fixed drawing commands and literal text are emitted."""
    commands = []
    for action, color, x, y, *args in scene:
        rgb = " ".join(f"{c / 255:.3f}" for c in bytes.fromhex(color[1:]))
        if action == "text":
            label = "".join(c if 32 <= ord(c) <= 126 else "?" for c in args[0])
            label = label.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            commands.append(f"{rgb} rg BT /F1 15 Tf {x} {680 - y} Td ({label}) Tj ET")
        elif action == "rect":
            commands.append(f"{rgb} rg {x} {680 - y - args[1]} {args[0]} {args[1]} re f")
        else:
            commands.append(f"{rgb} RG {x} {680 - y} m {args[0]} {680 - args[1]} l S")
    stream = "\n".join(commands).encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1000 680] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out.extend(b"%d 0 obj\n" % index + obj + b"\nendobj\n")
    xref = len(out)
    out.extend(b"xref\n0 6\n0000000000 65535 f \n")
    for offset in offsets:
        out.extend(b"%010d 00000 n \n" % offset)
    out.extend(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n" % xref + b"%%EOF\n")
    return bytes(out)


# Four-bit rows of a small bitmap alphabet for the slim runtime, which has no font stack.
_REPORT_FONT = dict(
    zip(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:-_/+?()[]=",
        "699f9 e9e9e 78887 e999e f8e8f f8e88 78b97 99f99 e444e 11196 9aca9 8888f 9ff99 9db99 69996 e9e88 699b7 e9ea9 7861e f4444 99996 999a4 99ff9 99699 99644 f124f 69996 4c44e e168f e161e 99f11 f8e1e 68e96 f1244 69696 69716 00000 00004 00048 04040 00e00 0000f 11248 04e40 e1244 48884 42224 e888e e222e 0e0e0".split(),
    )
)


def _report_png(scene):
    from platform_blueprint_studio.backend.diagram_engine import _draw_line, _png_chunk

    width, height = 1000, 680
    pixels = bytearray(3 * width * height)
    for action, color, x, y, *args in scene:
        rgb = bytes.fromhex(color[1:])
        if action == "line":
            _draw_line(pixels, width, height, x, y, *args, tuple(rgb))
        elif action == "rect":
            strip = rgb * args[0]
            for yy in range(y, y + args[1]):
                offset = (yy * width + x) * 3
                pixels[offset : offset + len(strip)] = strip
        else:
            for char in args[0].upper()[: (width - x) // 10]:
                for row, mask in enumerate(_REPORT_FONT.get(char, _REPORT_FONT["?"])):
                    for col in range(4):
                        if int(mask, 16) & (8 >> col):
                            for dy in (0, 1):
                                offset = ((y - 10 + row * 2 + dy) * width + x + col * 2) * 3
                                pixels[offset : offset + 6] = rgb * 2
                x += 10
    stride = width * 3
    raw = b"".join(b"\0" + pixels[i : i + stride] for i in range(0, len(pixels), stride))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(raw))
        + _png_chunk(b"IEND", b"")
    )


def export(payload: Dict[str, Any]) -> Dict[str, Any]:
    fmt = str(payload.get("format") or "json").lower()
    result = payload.get("result") if isinstance(payload.get("result"), dict) else build(payload)
    rows = result["rows"] if isinstance(result.get("rows"), list) else _rows(result.get("data"))
    title = _slug((result.get("definition") or {}).get("title") or "visualization")
    if fmt == "csv":
        content = _csv_text(rows)
        return {"ok": True, "format": fmt, "filename": f"{title}.csv", "mime": "text/csv", "content": content}
    if fmt in ("excel", "xlsx"):
        fields = list(dict.fromkeys(k for row in rows for k in row.keys()))
        head = "".join(f"<th>{html.escape(str(f))}</th>" for f in fields)
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(row.get(f, '')))}</td>" for f in fields) + "</tr>" for row in rows
        )
        content = f"<html><body><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></body></html>"
        return {
            "ok": True,
            "format": fmt,
            "filename": f"{title}.xls",
            "mime": "application/vnd.ms-excel",
            "content": content,
        }
    if fmt == "dashboard-json":
        content = json.dumps(payload.get("dashboard") or result, indent=2)
        return {
            "ok": True,
            "format": fmt,
            "filename": f"{title}-dashboard.json",
            "mime": "application/json",
            "content": content,
        }
    if fmt in ("svg", "png", "pdf"):
        try:
            scene = _report_scene(result, rows)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
            return {
                "ok": False,
                "format": fmt,
                "error": str(exc) if isinstance(exc, ValueError) else "Invalid chart data.",
            }
        meta = {"ok": True, "format": fmt, "filename": f"{title}.{fmt}"}
        if fmt == "svg":
            return {**meta, "mime": "image/svg+xml", "content": _report_svg(scene)}
        mime, binary = ("image/png", _report_png(scene)) if fmt == "png" else ("application/pdf", _report_pdf(scene))
        return {**meta, "mime": mime, "content_base64": base64.b64encode(binary).decode("ascii")}
    if fmt != "json":
        return {"ok": False, "format": fmt, "error": "Unsupported visualization export format."}
    return {
        "ok": True,
        "format": "json",
        "filename": f"{title}.json",
        "mime": "application/json",
        "content": json.dumps(result, indent=2),
    }


def list_saved() -> Dict[str, Any]:
    path = _store_path()
    if not path.exists():
        return {"ok": True, "dashboards": []}
    try:
        return {"ok": True, "dashboards": json.loads(path.read_text(encoding="utf-8"))}
    except Exception:
        return {"ok": True, "dashboards": []}


def save_dashboard(payload: Dict[str, Any]) -> Dict[str, Any]:
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    dashboards = list_saved().get("dashboards", [])
    dashboard = dict(payload.get("dashboard") or payload)
    dashboard["title"] = dashboard.get("title") or dashboard.get("name") or "Custom Dashboard"
    dashboard["id"] = dashboard.get("id") or f"dash-{_slug(dashboard['title'])}-{int(time.time())}"
    dashboard["created_date"] = dashboard.get("created_date") or _now()
    dashboard["updated_date"] = _now()
    dashboard["owner"] = dashboard.get("owner") or payload.get("owner") or "platform"
    dashboard["widgets"] = dashboard.get("widgets") or payload.get("widgets") or []
    dashboard["tags"] = dashboard.get("tags") or payload.get("tags") or []
    dashboard["pinned"] = bool(dashboard.get("pinned"))
    dashboards = [d for d in dashboards if d.get("id") != dashboard["id"]]
    dashboards.insert(0, dashboard)
    path.write_text(json.dumps(dashboards[:200], indent=2), encoding="utf-8")
    return {"ok": True, "dashboard": dashboard, "dashboards": dashboards[:200]}


def delete_dashboard(dashboard_id: str) -> Dict[str, Any]:
    path = _store_path()
    dashboards = [d for d in list_saved().get("dashboards", []) if d.get("id") != dashboard_id]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dashboards, indent=2), encoding="utf-8")
    return {"ok": True, "dashboards": dashboards}
