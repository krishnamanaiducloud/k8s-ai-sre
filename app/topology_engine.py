"""
Service topology collection.

This module keeps topology concerns out of api.py and returns stable, typed
graph IDs so services, workloads, and pods do not collapse into the same
namespace/name node.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

import kubectl_tool


TOPOLOGY_POD_NODE_LIMIT = 250


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _id(kind: str, namespace: str, name: str) -> str:
    return f"{kind}:{namespace}/{name}"


def _split_id(node_id: str) -> Tuple[str, str, str]:
    kind = "workload"
    value = node_id
    if ":" in node_id:
        kind, value = node_id.split(":", 1)
    if "/" in value:
        namespace, name = value.split("/", 1)
    else:
        namespace, name = "", value
    return kind, namespace, name


def _labels_match(selector: Dict[str, str], labels: Dict[str, str]) -> bool:
    if not selector:
        return False
    return all(labels.get(k) == v for k, v in selector.items())


def _app_version_from_labels(labels: Dict[str, str], fallback: str = "") -> Tuple[str, str]:
    app = (
        labels.get("app.kubernetes.io/name")
        or labels.get("app")
        or labels.get("app.kubernetes.io/instance")
        or labels.get("service.istio.io/canonical-name")
        or fallback
    )
    version = (
        labels.get("app.kubernetes.io/version")
        or labels.get("version")
        or labels.get("service.istio.io/canonical-revision")
        or ""
    )
    return app, version


def _owner_workload(pod: Dict[str, Any]) -> Tuple[str, str]:
    for ref in pod.get("metadata", {}).get("ownerReferences", []) or []:
        kind = ref.get("kind", "")
        name = ref.get("name", "")
        if not name:
            continue
        if kind == "ReplicaSet":
            return "Deployment", name.rsplit("-", 1)[0]
        if kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}:
            return kind, name
    labels = pod.get("metadata", {}).get("labels", {}) or {}
    fallback = labels.get("app.kubernetes.io/name") or labels.get("app") or pod.get("metadata", {}).get("name", "")
    return "PodGroup", fallback


def _pod_health(pod: Dict[str, Any]) -> Tuple[str, str, int, bool]:
    status = pod.get("status", {}) or {}
    phase = status.get("phase", "Unknown")
    conditions = {c.get("type"): c.get("status") for c in status.get("conditions", []) or []}
    container_statuses = (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or [])
    restarts = sum(int(c.get("restartCount", 0) or 0) for c in container_statuses)
    # Completed init containers need not stay Ready. Pod readiness also includes readiness gates.
    ready = phase == "Running" and conditions.get("Ready") == "True"
    reason = ""
    error_reasons = {
        "CrashLoopBackOff",
        "Error",
        "OOMKilled",
        "ImagePullBackOff",
        "ErrImagePull",
        "InvalidImageName",
        "CreateContainerConfigError",
        "RunContainerError",
    }

    for c in container_statuses:
        waiting = (c.get("state") or {}).get("waiting") or {}
        terminated = (c.get("state") or {}).get("terminated") or {}
        reason = waiting.get("reason") or terminated.get("reason") or reason
        if reason:
            break

    has_error = any(
        ((c.get("state") or {}).get("waiting") or {}).get("reason") in error_reasons
        or ((c.get("state") or {}).get("terminated") or {}).get("reason") in {"Error", "OOMKilled"}
        for c in container_statuses
    )

    if has_error or phase == "Failed":
        return "error", reason or phase, restarts, ready
    if ready:
        return "ok", "", restarts, ready
    if phase == "Succeeded":
        return "ok", "Completed", restarts, False
    if phase == "Pending":
        return "warn", reason or "Pending", restarts, ready
    if conditions.get("Ready") != "True":
        return "warn", reason or "NotReady", restarts, ready
    return "warn", reason or phase, restarts, ready


def _workload_health(workload: Dict[str, Any]) -> Tuple[str, str]:
    status = workload.get("status", {}) or {}
    spec = workload.get("spec", {}) or {}
    if "jobTemplate" in spec:
        return "ok", "Suspended" if spec.get("suspend") else "Scheduled"
    if workload.get("kind") == "Job":
        for cond in status.get("conditions") or []:
            if cond.get("status") == "True" and cond.get("type") == "Failed":
                return "error", cond.get("reason") or "Failed"
        if status.get("active") or status.get("completionTime"):
            return "ok", "Active" if status.get("active") else "Completed"
    if status.get("desiredNumberScheduled") is not None:
        desired = int(status.get("desiredNumberScheduled", 0) or 0)
        ready = int(status.get("numberReady", 0) or 0)
        available = int(status.get("numberAvailable", ready) or 0)
    else:
        desired = int(spec.get("replicas", 1) or 0)
        ready = int(status.get("readyReplicas", status.get("succeeded", 0)) or 0)
        available = int(status.get("availableReplicas", ready) or 0)
    reason = ""
    for cond in status.get("conditions", []) or []:
        ctype = cond.get("type", "")
        cstatus = cond.get("status", "")
        if ctype in {"Available", "Ready", "Progressing"} and cstatus == "False":
            reason = cond.get("reason") or cond.get("message") or ctype
            return "error", reason
    if desired and ready < desired:
        return "warn", f"{ready}/{desired} ready"
    if desired and available < desired:
        return "warn", f"{available}/{desired} available"
    return "ok", ""


def _add_node(nodes: Dict[str, Dict[str, Any]], node: Dict[str, Any]) -> Dict[str, Any]:
    existing = nodes.get(node["id"])
    if existing:
        existing.update({k: v for k, v in node.items() if v not in (None, "", [], {})})
        return existing
    nodes[node["id"]] = node
    return node


def _add_edge(edges: Dict[str, Dict[str, Any]], edge: Dict[str, Any]) -> None:
    if not edge.get("source") or not edge.get("target") or edge["source"] == edge["target"]:
        return
    key = edge.get("id") or f"{edge['source']}->{edge['target']}:{edge.get('type', 'traffic')}"
    existing = edges.get(key)
    if existing:
        for metric in ("rps", "error_rps"):
            if metric in existing or metric in edge:
                existing[metric] = round(float(existing.get(metric) or 0) + float(edge.get(metric) or 0), 3)
        if edge.get("latency_ms") is not None:
            existing["latency_ms"] = max(float(existing.get("latency_ms", 0) or 0), float(edge["latency_ms"]))
        if edge.get("confidence"):
            existing["confidence"] = max(float(existing.get("confidence", 0) or 0), float(edge["confidence"]))
        if edge.get("evidence"):
            current = existing.get("evidence")
            current_list = current if isinstance(current, list) else ([current] if current else [])
            incoming = edge.get("evidence")
            incoming_list = incoming if isinstance(incoming, list) else [incoming]
            for item in incoming_list:
                if item and item not in current_list:
                    current_list.append(item)
            existing["evidence"] = current_list[:8]
        total = float(existing.get("rps", 0) or 0)
        if total and "error_rps" in existing:
            existing["error_rate"] = round(existing["error_rps"] / total * 100, 2)
        return
    edge["id"] = key
    edges[key] = edge


def _get_json(args: Iterable[str], timeout: int = 15) -> Dict[str, Any]:
    return kubectl_tool.run_json(list(args), timeout=timeout) or {"items": []}


def _prometheus_available() -> bool:
    try:
        import prometheus_query as prom_mod

        if bool(prom_mod.is_available()):
            return True
        # Some Prometheus proxies do not expose /-/healthy, but still allow API
        # queries. Service graphing only needs the query API.
        return prom_mod._instant("up") is not None
    except Exception:
        return False


def _prometheus_url() -> str:
    try:
        import prometheus_query as prom_mod

        return str(getattr(prom_mod, "PROMETHEUS_URL", "") or "")
    except Exception:
        return os.environ.get("PROMETHEUS_URL", "")


def _instant(promql: str) -> List[Dict[str, Any]]:
    try:
        import prometheus_query as prom_mod

        return prom_mod._instant(promql) or []
    except Exception:
        return []


def _range(promql: str, start: datetime, end: datetime, step: str) -> List[Dict[str, Any]]:
    try:
        import prometheus_query as prom_mod

        return prom_mod._range(promql, start, end, step) or []
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Distributed tracing overlay (OTEL / Jaeger / Tempo)
# ---------------------------------------------------------------------------
# The topology already overlays Prometheus/Istio request metrics onto *edges*.
# This overlays span-derived latency/error metrics from the configured trace
# backend onto *nodes*, so services light up with real p95/p99 + error rate
# even in meshes without Istio telemetry. Fully passive: a no-op when neither
# JAEGER_URL, TEMPO_URL, nor OTEL_COLLECTOR_URL is configured.


def _tracing_backend() -> str:
    try:
        import trace_client

        return str(trace_client.get_backend_name()) if trace_client.is_available() else ""
    except Exception:
        return ""


def _trace_service_stats(lookback_minutes: int = 60) -> Dict[str, Dict[str, Any]]:
    try:
        import trace_client

        if not trace_client.is_available():
            return {}
        return trace_client.aggregate_traces_by_service(lookback_minutes=lookback_minutes, limit=300) or {}
    except Exception:
        return {}


def _trace_status(p95_ms: float, error_rate: float) -> str:
    if error_rate > 5 or p95_ms > 1000:
        return "error"
    if error_rate > 1 or p95_ms > 500:
        return "warn"
    return "ok"


def _qualified_trace_names(namespace: str, name: str) -> List[str]:
    return [f"{namespace}/{name}", f"{name}.{namespace}", f"{name}.{namespace}.svc", f"{name}.{namespace}.svc.cluster.local"]


def _detail_trace_name(namespace: str, name: str, traced_services: Iterable[str]) -> str:
    """A bare service.name is safe only when its Kubernetes scope is unambiguous."""
    index = {service.strip().lower(): service for service in traced_services if service}
    for key in _qualified_trace_names(namespace, name):
        if key in index:
            return index[key]
    if name not in index:
        return ""
    matches = _get_json(
        [
            "get", "services,deployments,statefulsets,daemonsets,jobs,cronjobs", "-A",
            "--field-selector", f"metadata.name={name}",
        ],
        timeout=15,
    ).get("items") or []
    scopes = {
        row["metadata"].get("namespace") for row in matches if (row.get("metadata") or {}).get("name") == name
    }
    return index[name] if scopes == {namespace} else ""


def _overlay_trace_metrics(nodes: Dict[str, Dict[str, Any]], lookback_minutes: int = 60) -> Dict[str, Any]:
    """Attach span-derived metrics + a trace_status to matching service/workload
    nodes. Returns diagnostics describing coverage. Health is only escalated
    (never downgraded) so it composes with the Istio/pod health already set."""
    stats = _trace_service_stats(lookback_minutes)
    diag: Dict[str, Any] = {
        "backend": _tracing_backend(),
        "lookback_minutes": lookback_minutes,
        "traced_services": len(stats),
        "matched_nodes": 0,
        "unmatched_services": [],
    }
    if not stats:
        return diag

    # Prefer namespace-qualified identities. A bare service name is ambiguous when
    # two namespaces have the same service, so never attach those spans to both.
    index = {str(key).strip().lower(): row for key, row in stats.items() if key}
    scopes: Dict[str, Set[str]] = {}
    for node in nodes.values():
        if node.get("type") in {"workload", "service"}:
            scopes.setdefault(node["name"].lower(), set()).add(node["namespace"].lower())
    matched_keys: Set[str] = set()
    for node in nodes.values():
        if node.get("type") not in {"workload", "service"}:
            continue
        name = node["name"].strip().lower()
        namespace = node["namespace"].lower()
        keys = _qualified_trace_names(namespace, name)
        if len(scopes[name]) == 1:
            keys.append(name)
        matched_key = next((key for key in keys if key in index), None)
        if not matched_key:
            continue
        s = index[matched_key]
        matched_keys.add(matched_key)
        diag["matched_nodes"] += 1
        node["trace_service"] = matched_key
        total = int(s.get("total_traces", 0) or 0)
        err_count = int(s.get("error_count", 0) or 0)
        p95 = round(float(s.get("p95_ms", 0) or 0), 1)
        error_rate = round(err_count / total * 100, 1) if total else 0.0
        tstatus = _trace_status(p95, error_rate)
        node.update(
            {
                "trace_p95_ms": p95,
                "trace_p99_ms": round(float(s.get("p99_ms", 0) or 0), 1),
                "trace_max_ms": round(float(s.get("max_duration_ms", 0) or 0), 1),
                "trace_count": total,
                "trace_span_count": int(s.get("span_count", 0) or 0),
                "trace_error_count": err_count,
                "trace_error_rate": error_rate,
                "trace_status": tstatus,
                "recent_trace_ids": (s.get("recent_trace_ids") or [])[:5],
            }
        )
        if tstatus == "error" and node.get("health") != "error":
            node["health"] = "error"
            node.setdefault("reason", f"traces: {error_rate}% errors / p95 {p95}ms")
        elif tstatus == "warn" and node.get("health") == "ok":
            node["health"] = "warn"
            node.setdefault("reason", f"traces: p95 {p95}ms")

    diag["unmatched_services"] = sorted(
        k for k in {str(s).strip().lower() for s in stats} if k and k not in matched_keys
    )[:20]
    return diag


_HOST_TOKEN_RE = re.compile(
    r"\b([a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?){0,6})(?::\d+)?\b",
    re.IGNORECASE,
)
_URL_TOKEN_RE = re.compile(r"https?://[^\s,\"'<>]+", re.IGNORECASE)
_IGNORED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
_INFRA_CONTAINER_NAMES = {"istio-proxy", "linkerd-proxy", "envoy-sidecar"}
_INFRA_IMAGE_MARKERS = (
    "/proxyv2:",
    "/pilot:",
    "istio/proxy",
    "linkerd/proxy",
    "envoyproxy/envoy",
)


def _dedupe(items: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        value = str(item or "").strip()
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _normal_host(host: str) -> str:
    return str(host or "").strip().strip("[]").strip(".").lower()


def _extract_hosts_from_value(value: Any) -> List[str]:
    """Find Kubernetes service hostnames in URL-ish config values."""
    if not isinstance(value, str):
        return []
    text = value.strip()
    if not text or len(text) > 4096:
        return []

    hosts: List[str] = []
    for match in _URL_TOKEN_RE.finditer(text):
        parsed = urlparse(match.group(0))
        if parsed.hostname:
            hosts.append(_normal_host(parsed.hostname))

    # Also support bare service names and Kubernetes DNS names in env values,
    # for example OLLAMA_HOST=ollama or service.namespace.svc.
    without_urls = _URL_TOKEN_RE.sub(" ", text)
    for match in _HOST_TOKEN_RE.finditer(without_urls):
        host = _normal_host(match.group(1))
        if host and not re.fullmatch(r"\d+(?:\.\d+){3}", host):
            hosts.append(host)

    return [h for h in _dedupe(hosts) if h not in _IGNORED_HOSTS]


def _service_ref_candidates(host: str, default_namespace: str) -> List[Tuple[str, str]]:
    """Return possible (namespace, service) targets for a hostname."""
    host = _normal_host(host)
    if not host or host in _IGNORED_HOSTS:
        return []

    candidates: List[Tuple[str, str]] = []
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and parts[2] == "svc":
        candidates.append((parts[1], parts[0]))
    elif len(parts) >= 2 and parts[1] == "svc":
        candidates.append((default_namespace, parts[0]))
    elif len(parts) >= 2:
        candidates.append((parts[1], parts[0]))
    elif default_namespace:
        candidates.append((default_namespace, parts[0]))
    return list(dict.fromkeys(candidates))


def _configmap_data(namespace: str = "") -> Dict[Tuple[str, str], Dict[str, str]]:
    ns_args = ["-n", namespace] if namespace else ["-A"]
    data: Dict[Tuple[str, str], Dict[str, str]] = {}
    try:
        for item in _get_json(["get", "configmaps", *ns_args], timeout=15).get("items", []) or []:
            meta = item.get("metadata", {}) or {}
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            if ns and name:
                data[(ns, name)] = {str(k): str(v) for k, v in ((item.get("data") or {}).items()) if v is not None}
    except Exception:
        return {}
    return data


def _pod_template_spec(item: Dict[str, Any], kind: str) -> Dict[str, Any]:
    spec = item.get("spec", {}) or {}
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return (spec.get("template") or {}).get("spec") or {}


def _is_infra_container(container: Dict[str, Any]) -> bool:
    name = str(container.get("name") or "").strip().lower()
    image = str(container.get("image") or "").strip().lower()
    return name in _INFRA_CONTAINER_NAMES or any(marker in image for marker in _INFRA_IMAGE_MARKERS)


def _app_containers(pod_spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        c
        for c in ((pod_spec.get("initContainers") or []) + (pod_spec.get("containers") or []))
        if not _is_infra_container(c)
    ]


def _container_signature_refs(pod_spec: Dict[str, Any]) -> List[Dict[str, str]]:
    """Known image-level service dependencies when runtime config has no URL."""
    refs: List[Dict[str, str]] = []
    for container in _app_containers(pod_spec):
        image = str(container.get("image") or "").lower()
        cname = container.get("name") or "container"
        if "examples-bookinfo-productpage" in image:
            refs.extend(
                [
                    {
                        "value": "http://details:9080",
                        "evidence": f"{cname} image bookinfo productpage -> details",
                        "source": "application-signature",
                        "confidence": 0.82,
                    },
                    {
                        "value": "http://reviews:9080",
                        "evidence": f"{cname} image bookinfo productpage -> reviews",
                        "source": "application-signature",
                        "confidence": 0.82,
                    },
                ]
            )
        if "examples-bookinfo-reviews-v2" in image or "examples-bookinfo-reviews-v3" in image:
            refs.append(
                {
                    "value": "http://ratings:9080",
                    "evidence": f"{cname} image bookinfo reviews -> ratings",
                    "source": "application-signature",
                    "confidence": 0.82,
                }
            )
    return refs


def _container_reference_values(
    pod_spec: Dict[str, Any],
    namespace: str,
    configmaps: Dict[Tuple[str, str], Dict[str, str]],
) -> List[Dict[str, str]]:
    refs: List[Dict[str, str]] = []
    for container in _app_containers(pod_spec):
        cname = container.get("name") or "container"
        for value in (container.get("command") or []) + (container.get("args") or []):
            if isinstance(value, str):
                refs.append(
                    {
                        "value": value,
                        "evidence": f"{cname} command/args",
                        "source": "kubernetes-config",
                        "confidence": 0.78,
                    }
                )

        for env in container.get("env", []) or []:
            env_name = env.get("name") or "env"
            if env.get("value") is not None:
                refs.append(
                    {
                        "value": str(env.get("value")),
                        "evidence": f"{cname} env {env_name}",
                        "source": "kubernetes-config",
                        "confidence": 0.78,
                    }
                )
                continue

            cm_ref = (env.get("valueFrom") or {}).get("configMapKeyRef") or {}
            cm_name, key = cm_ref.get("name"), cm_ref.get("key")
            if cm_name and key:
                value = (configmaps.get((namespace, cm_name)) or {}).get(key)
                if value is not None:
                    refs.append(
                        {
                            "value": value,
                            "evidence": f"configmap/{cm_name}:{key} via {env_name}",
                            "source": "kubernetes-config",
                            "confidence": 0.78,
                        }
                    )

        for env_from in container.get("envFrom", []) or []:
            cm_name = (env_from.get("configMapRef") or {}).get("name") or ""
            if not cm_name:
                continue
            for key, value in (configmaps.get((namespace, cm_name)) or {}).items():
                refs.append(
                    {
                        "value": value,
                        "evidence": f"configmap/{cm_name}:{key} via envFrom",
                        "source": "kubernetes-config",
                        "confidence": 0.78,
                    }
                )

    return refs


def _float_value(item: Dict[str, Any], default: float = 0.0) -> float:
    try:
        value = float(item["value"][1])
        return value if math.isfinite(value) else default
    except (TypeError, ValueError, IndexError, KeyError):
        return default


def _safe_prom_window(window: str, default: str = "5m") -> str:
    value = str(window or "").strip()
    return value if re.fullmatch(r"[1-9]\d{0,4}[smhd]", value) else default


def _window_delta(window: str, default: str = "30m") -> timedelta:
    value = _safe_prom_window(window, default)
    amount = int(value[:-1])
    unit = value[-1]
    if unit == "s":
        return timedelta(seconds=amount)
    if unit == "h":
        return timedelta(hours=amount)
    if unit == "d":
        return timedelta(days=amount)
    return timedelta(minutes=amount)


def _metric_key(metric: Dict[str, Any], src: bool) -> str:
    ns_key = "source_workload_namespace" if src else "destination_workload_namespace"
    name_key = "source_workload" if src else "destination_workload"
    ns = metric.get(ns_key, "")
    name = metric.get(name_key, "")
    if not ns or not name or name in {"unknown", "PassthroughCluster"}:
        return ""
    return _id("workload", ns, name)


_UNKNOWN_METRIC_VALUES = {
    "",
    "unknown",
    "unknown_service",
    "PassthroughCluster",
    "BlackHoleCluster",
}


def _known_metric_value(value: Any) -> bool:
    text = str(value or "").strip()
    return bool(text) and text not in _UNKNOWN_METRIC_VALUES and not text.startswith("unknown|")


def _metric_label(metric: Dict[str, Any], *names: str) -> str:
    for name in names:
        value = str(metric.get(name, "") or "").strip()
        if _known_metric_value(value):
            return value
    return ""


def _destination_service(metric: Dict[str, Any]) -> Tuple[str, str]:
    ns = _metric_label(metric, "destination_service_namespace", "destination_workload_namespace")
    name = _metric_label(metric, "destination_service_name")
    full = str(metric.get("destination_service", "") or "").strip()
    if not name and _known_metric_value(full):
        parts = full.split(".")
        name = parts[0] if parts else full
        if not ns and len(parts) > 1:
            ns = parts[1]
    return ns, name


def _metric_node(metric: Dict[str, Any], side: str) -> Tuple[str, str, str, str]:
    """Return (id, type, namespace, name) for an Istio traffic metric endpoint."""
    if side == "source":
        ns = _metric_label(metric, "source_workload_namespace", "source_namespace")
        name = _metric_label(metric, "source_workload", "source_canonical_service", "source_app")
        if name:
            return _id("workload", ns or "unknown", name), "workload", ns or "unknown", name
        return _id("external", "external", "unknown"), "external", "external", "unknown"

    ns = _metric_label(metric, "destination_workload_namespace", "destination_namespace")
    name = _metric_label(metric, "destination_workload", "destination_canonical_service", "destination_app")
    if name:
        return _id("workload", ns or "unknown", name), "workload", ns or "unknown", name

    svc_ns, svc_name = _destination_service(metric)
    if svc_name:
        return _id("service", svc_ns or "unknown", svc_name), "service", svc_ns or "unknown", svc_name

    return _id("external", "external", "unknown"), "external", "external", "unknown"


_ISTIO_TRAFFIC_GROUP = (
    "(source_workload, source_workload_namespace, source_app, source_canonical_service, "
    "destination_workload, destination_workload_namespace, destination_app, destination_canonical_service, "
    "destination_service_name, destination_service_namespace, destination_service)"
)


def _istio_selector(reporter: str = "", errors: bool = False) -> str:
    filters: List[str] = []
    if reporter:
        filters.append(f'reporter="{reporter}"')
    if errors:
        filters.append('response_code=~"[45].."')
    return "{" + ",".join(filters) + "}" if filters else ""


def _istio_rate_query(window: str, reporter: str = "", errors: bool = False) -> str:
    return f"sum(rate(istio_requests_total{_istio_selector(reporter, errors)}[{window}])) by {_ISTIO_TRAFFIC_GROUP}"


def _istio_latency_query(window: str, reporter: str = "") -> str:
    return (
        "histogram_quantile(0.95, sum(rate(istio_request_duration_milliseconds_bucket"
        f"{_istio_selector(reporter)}[{window}])) by "
        f"{_ISTIO_TRAFFIC_GROUP[:-1]}, le))"
    )


def _pvc_info(claim: Dict[str, Any]) -> Dict[str, Any]:
    meta, spec, status = (claim.get(key) or {} for key in ("metadata", "spec", "status"))
    name, ns = meta["name"], meta["namespace"]
    phase = status.get("phase") or "Unknown"
    return {
        "id": _id("pvc", ns, name),
        "name": name,
        "namespace": ns,
        "type": "pvc",
        "kind": "PersistentVolumeClaim",
        "phase": phase,
        "storage_class": spec.get("storageClassName") or "",
        "capacity": (status.get("capacity") or {}).get("storage", ""),
        "requested": ((spec.get("resources") or {}).get("requests") or {}).get("storage", ""),
        "access_modes": spec.get("accessModes") or [],
        "volume_name": spec.get("volumeName") or "",
        "health": {"Bound": "ok", "Pending": "warn", "Lost": "error"}.get(phase, "unknown"),
        "reason": "" if phase == "Bound" else phase,
    }


def _claim_names(spec: Dict[str, Any]) -> Set[str]:
    return {
        ref["claimName"]
        for volume in spec.get("volumes") or []
        if (ref := volume.get("persistentVolumeClaim") or {}).get("claimName")
    }


def _service_endpoints(ns_args: List[str], sources: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """Use ready EndpointSlices per service, with legacy Endpoints for older clusters."""
    result: Dict[str, List[Dict[str, Any]]] = {}
    slices = _get_json(["get", "endpointslices", *ns_args], timeout=15).get("items") or []
    if slices:
        sources.append("kubernetes-endpointslices")
    for item in slices:
        meta = item.get("metadata") or {}
        service = (meta.get("labels") or {}).get("kubernetes.io/service-name")
        if not service or not meta.get("namespace"):
            continue
        addresses = result.setdefault(_id("service", meta["namespace"], service), [])
        for endpoint in item.get("endpoints") or []:
            conditions = endpoint.get("conditions") or {}
            if conditions.get("ready") is False or conditions.get("terminating"):
                continue
            for ip in endpoint.get("addresses") or []:
                addresses.append({**endpoint, "ip": ip})
    endpoints = _get_json(["get", "endpoints", *ns_args], timeout=15).get("items") or []
    if endpoints:
        sources.append("kubernetes-endpoints")
    for endpoint in endpoints:
        meta = endpoint.get("metadata") or {}
        sid = _id("service", meta.get("namespace", ""), meta.get("name", ""))
        if sid not in result:
            result[sid] = [a for subset in endpoint.get("subsets") or [] for a in subset.get("addresses") or []]
    return result


def build_live_topology(
    namespace: str = "",
    include_pods: bool = True,
    include_idle: bool = True,
    pod_limit: int = TOPOLOGY_POD_NODE_LIMIT,
    traffic_window: str = "5m",
) -> Dict[str, Any]:
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: Dict[str, Dict[str, Any]] = {}
    sources: List[str] = []
    service_selectors: Dict[str, Dict[str, str]] = {}
    service_ids_by_key: Dict[Tuple[str, str], str] = {}
    workload_selectors: Dict[str, Dict[str, str]] = {}
    workload_refs: Dict[str, List[Dict[str, str]]] = {}
    workload_to_services: Dict[str, Set[str]] = {}
    pod_infos: Dict[str, Dict[str, Any]] = {}
    claim_users: Dict[str, Set[str]] = {}

    ns_args = ["-n", namespace] if namespace else ["-A"]
    traffic_window = _safe_prom_window(traffic_window)

    configmaps = _configmap_data(namespace)
    if configmaps:
        sources.append("kubernetes-configmaps")

    for claim in _get_json(["get", "persistentvolumeclaims", *ns_args], timeout=15).get("items") or []:
        meta = claim.get("metadata") or {}
        if meta.get("namespace") and meta.get("name"):
            _add_node(nodes, _pvc_info(claim))
            if "kubernetes-persistentvolumeclaims" not in sources:
                sources.append("kubernetes-persistentvolumeclaims")

    services = _get_json(["get", "services", *ns_args], timeout=20).get("items", [])
    if services:
        sources.append("kubernetes-services")
    for svc in services:
        meta = svc.get("metadata", {}) or {}
        spec = svc.get("spec", {}) or {}
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if not ns or not name:
            continue
        labels = meta.get("labels", {}) or {}
        app_label, version_label = _app_version_from_labels(labels, name)
        sid = _id("service", ns, name)
        selector = spec.get("selector") or {}
        service_selectors[sid] = selector
        service_ids_by_key[(ns, name)] = sid
        _add_node(
            nodes,
            {
                "id": sid,
                "name": name,
                "namespace": ns,
                "type": "service",
                "kind": "service",
                "health": "ok",
                "app": app_label,
                "version": version_label,
                "labels": labels,
                "svc_type": spec.get("type", ""),
                "endpoint_count": 0,
                "selector": selector,
                "ports": [
                    {
                        "port": p.get("port"),
                        "targetPort": p.get("targetPort"),
                        "protocol": p.get("protocol", "TCP"),
                        "name": p.get("name", ""),
                    }
                    for p in (spec.get("ports") or [])[:8]
                ],
            },
        )

    for resource, kind in [
        ("deployments", "Deployment"),
        ("statefulsets", "StatefulSet"),
        ("daemonsets", "DaemonSet"),
        ("jobs", "Job"),
        ("cronjobs", "CronJob"),
    ]:
        data = _get_json(["get", resource, *ns_args], timeout=20)
        for item in data.get("items", []) or []:
            meta = item.get("metadata", {}) or {}
            spec = item.get("spec", {}) or {}
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            if not ns or not name:
                continue
            labels = meta.get("labels", {}) or {}
            template_spec = _pod_template_spec(item, kind)
            if kind == "CronJob":
                template_meta = (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get(
                    "metadata"
                ) or {}
            else:
                template_meta = (spec.get("template") or {}).get("metadata") or {}
            template_labels = template_meta.get("labels") or {}
            app_label, version_label = _app_version_from_labels({**template_labels, **labels}, name)
            selector = (spec.get("selector") or {}).get("matchLabels") or {}
            status, reason = _workload_health(item)
            wid = _id("workload", ns, name)
            workload_selectors[wid] = template_labels or selector
            for claim in _claim_names(template_spec):
                claim_users.setdefault(_id("pvc", ns, claim), set()).add(wid)
            workload_refs.setdefault(wid, []).extend(_container_reference_values(template_spec, ns, configmaps))
            workload_refs.setdefault(wid, []).extend(_container_signature_refs(template_spec))
            _add_node(
                nodes,
                {
                    "id": wid,
                    "name": name,
                    "namespace": ns,
                    "type": "workload",
                    "kind": kind,
                    "health": status,
                    "reason": reason,
                    "app": app_label,
                    "version": version_label,
                    "labels": labels,
                    "selector": selector,
                    "desired_replicas": (item.get("status") or {}).get(
                        "desiredNumberScheduled", spec.get("replicas", 1)
                    ),
                    "ready_replicas": (item.get("status") or {}).get(
                        "numberReady", (item.get("status") or {}).get("readyReplicas", 0)
                    ),
                },
            )
        if data.get("items"):
            sources.append(f"kubernetes-{resource}")

    for wid, selector in workload_selectors.items():
        _, workload_ns, _ = _split_id(wid)
        for sid, service_selector in service_selectors.items():
            if sid.startswith(f"service:{workload_ns}/") and _labels_match(service_selector, selector):
                workload_to_services.setdefault(wid, set()).add(sid)
                _add_edge(edges, {"source": sid, "target": wid, "type": "serves", "animated": True})

    service_backends = _service_endpoints(ns_args, sources)
    pods = _get_json(["get", "pods", *ns_args], timeout=25).get("items", [])
    if pods:
        sources.append("kubernetes-pods")
    for pod in pods:
        meta = pod.get("metadata", {}) or {}
        spec = pod.get("spec", {}) or {}
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if not ns or not name:
            continue
        labels = meta.get("labels", {}) or {}
        status, reason, restarts, ready = _pod_health(pod)
        owner_kind, owner_name = _owner_workload(pod)
        app_label, version_label = _app_version_from_labels(labels, owner_name)
        wid = _id("workload", ns, owner_name)
        pid = _id("pod", ns, name)
        containers = [c.get("name", "") for c in spec.get("containers", []) or []]
        has_sidecar = any(c in {"istio-proxy", "linkerd-proxy", "envoy-sidecar"} for c in containers)
        pod_infos[pid] = {
            "id": pid,
            "name": name,
            "namespace": ns,
            "type": "pod",
            "kind": "pod",
            "health": status,
            "reason": reason,
            "app": app_label,
            "version": version_label,
            "labels": labels,
            "owner_id": wid,
            "owner_kind": owner_kind,
            "has_sidecar": has_sidecar,
            "node": spec.get("nodeName", ""),
            "ready": ready,
            "restarts": restarts,
            "ip": (pod.get("status") or {}).get("podIP", ""),
        }
        if wid not in nodes:
            _add_node(
                nodes,
                {
                    "id": wid,
                    "name": owner_name,
                    "namespace": ns,
                    "type": "workload",
                    "kind": owner_kind,
                    "health": status,
                    "reason": reason,
                    "app": app_label,
                    "version": version_label,
                    "labels": labels,
                    "has_sidecar": has_sidecar,
                },
            )
        else:
            if app_label and not nodes[wid].get("app"):
                nodes[wid]["app"] = app_label
            if version_label and not nodes[wid].get("version"):
                nodes[wid]["version"] = version_label
            if has_sidecar:
                nodes[wid]["has_sidecar"] = True
            if status == "error" or (status == "warn" and nodes[wid].get("health") == "ok"):
                nodes[wid]["health"] = status
                nodes[wid]["reason"] = reason
        if include_pods and len(pod_infos) <= pod_limit:
            _add_node(nodes, pod_infos[pid])
            _add_edge(edges, {"source": wid, "target": pid, "type": "owns", "animated": False})

        for claim in _claim_names(spec):
            claim_users.setdefault(_id("pvc", ns, claim), set()).update((pid, wid))
        workload_refs.setdefault(wid, []).extend(_container_reference_values(spec, ns, configmaps))
        workload_refs.setdefault(wid, []).extend(_container_signature_refs(spec))

        for sid, selector in service_selectors.items():
            if sid.startswith(f"service:{ns}/") and _labels_match(selector, labels):
                workload_to_services.setdefault(wid, set()).add(sid)
                _add_edge(edges, {"source": sid, "target": wid, "type": "serves", "animated": True})
                if sid in service_backends or not ready or meta.get("deletionTimestamp"):
                    continue
                if include_pods and pid in nodes:
                    _add_edge(edges, {"source": sid, "target": pid, "type": "endpoint", "animated": True})
                nodes[sid]["endpoint_count"] = int(nodes[sid].get("endpoint_count", 0) or 0) + 1

    for cid, users in claim_users.items():
        if cid not in nodes:
            # A missing claim or restricted PVC access must not look like a bound volume.
            _, ns, name = _split_id(cid)
            claim = _pvc_info({"metadata": {"name": name, "namespace": ns}})
            claim["reason"] = "Referenced claim not visible"
            _add_node(nodes, claim)
        for user in users:
            if user in nodes:
                _add_edge(edges, {"source": user, "target": cid, "type": "mounts", "animated": False})

    for sid, addresses in service_backends.items():
        if sid not in nodes:
            continue
        ns = nodes[sid]["namespace"]
        seen_targets = set()
        for addr in addresses:
            ref = addr.get("targetRef") or {}
            ref_kind = str(ref.get("kind") or "").lower()
            ref_name = ref.get("name") or addr.get("ip") or addr.get("nodeName")
            if not ref_name:
                continue
            if ref_kind == "pod":
                target_id = _id("pod", ref.get("namespace") or ns, ref_name)
                owner = pod_infos.get(target_id, {}).get("owner_id")
                if owner and owner in nodes:
                    workload_to_services.setdefault(owner, set()).add(sid)
                    _add_edge(edges, {"source": sid, "target": owner, "type": "serves", "animated": True})
            else:
                node_endpoint = ref_kind == "node"
                target_id = _id(
                    "external", ns, "node-" + ref_name if node_endpoint else str(ref_name).replace("/", "-")
                )
                _add_node(
                    nodes,
                    {
                        "id": target_id,
                        "name": ref_name,
                        "namespace": ns,
                        "type": "external",
                        "kind": "node-endpoint" if node_endpoint else "endpoint",
                        "health": "ok",
                        "ip": addr.get("ip", ""),
                    },
                )
            if target_id not in seen_targets:
                seen_targets.add(target_id)
                if target_id in nodes:
                    _add_edge(edges, {"source": sid, "target": target_id, "type": "endpoint", "animated": True})
        nodes[sid]["endpoint_count"] = len(seen_targets)

    for sid, selector in service_selectors.items():
        if (selector or sid in service_backends) and not nodes[sid]["endpoint_count"]:
            nodes[sid].update(health="warn", reason="No ready endpoints")

    inferred_traffic_edges = 0
    inferred_edge_pairs: Set[Tuple[str, str]] = set()
    seen_inferred: Set[Tuple[str, str, str]] = set()
    for wid, refs in workload_refs.items():
        _, src_ns, _ = _split_id(wid)
        source_ids = sorted(workload_to_services.get(wid) or [])
        if not source_ids and wid in nodes:
            source_ids = [wid]
        source_service_ids = set(workload_to_services.get(wid) or [])
        for ref in refs:
            evidence = ref.get("evidence", "runtime config")
            traffic_source = ref.get("source", "kubernetes-config")
            confidence = float(ref.get("confidence", 0.78) or 0.78)
            for host in _extract_hosts_from_value(ref.get("value")):
                for target_ns, target_name in _service_ref_candidates(host, src_ns):
                    target_sid = service_ids_by_key.get((target_ns, target_name))
                    if not target_sid or target_sid not in nodes:
                        continue
                    if target_sid in source_service_ids:
                        continue
                    for source_id in source_ids:
                        if source_id == target_sid or source_id not in nodes:
                            continue
                        dedupe_key = (source_id, target_sid, host)
                        if dedupe_key in seen_inferred:
                            continue
                        seen_inferred.add(dedupe_key)
                        _add_edge(
                            edges,
                            {
                                "source": source_id,
                                "target": target_sid,
                                "type": "inferred_traffic",
                                "traffic_source": traffic_source,
                                "evidence": [evidence],
                                "confidence": confidence,
                                "animated": True,
                            },
                        )
                        inferred_edge_pairs.add((source_id, target_sid))
                        inferred_traffic_edges = len(inferred_edge_pairs)
    if inferred_traffic_edges:
        sources.append("kubernetes-config-flow")

    ingresses = _get_json(["get", "ingresses", *ns_args], timeout=15).get("items", [])
    if ingresses:
        sources.append("kubernetes-ingresses")
    for ing in ingresses:
        meta = ing.get("metadata", {}) or {}
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if not ns or not name:
            continue
        iid = _id("ingress", ns, name)
        _add_node(
            nodes, {"id": iid, "name": name, "namespace": ns, "type": "ingress", "kind": "ingress", "health": "ok"}
        )
        default_service = (((ing.get("spec") or {}).get("defaultBackend") or {}).get("service") or {}).get("name")
        if default_service:
            _add_edge(
                edges,
                {"source": iid, "target": _id("service", ns, default_service), "type": "routes", "animated": True},
            )
        for rule in (ing.get("spec") or {}).get("rules", []) or []:
            for path in (rule.get("http") or {}).get("paths") or []:
                svc = ((path.get("backend") or {}).get("service") or {}).get("name") or ""
                if svc:
                    _add_edge(
                        edges, {"source": iid, "target": _id("service", ns, svc), "type": "routes", "animated": True}
                    )

    virtual_services = _get_json(["get", "virtualservices.networking.istio.io", *ns_args], timeout=10).get("items", [])
    if virtual_services:
        sources.append("istio-virtualservices")
    for vs in virtual_services:
        meta = vs.get("metadata", {}) or {}
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if not ns or not name:
            continue
        vid = _id("virtualservice", ns, name)
        _add_node(
            nodes,
            {
                "id": vid,
                "name": name,
                "namespace": ns,
                "type": "virtualservice",
                "kind": "virtualservice",
                "health": "ok",
            },
        )
        for host in (vs.get("spec") or {}).get("hosts", []) or []:
            if host and host != "*":
                for target_ns, target_name in _service_ref_candidates(host, ns):
                    _add_edge(
                        edges,
                        {
                            "source": vid,
                            "target": _id("service", target_ns, target_name),
                            "type": "host",
                            "animated": False,
                        },
                    )
        for http in (vs.get("spec") or {}).get("http", []) or []:
            for route in http.get("route", []) or []:
                dest = (route.get("destination") or {}).get("host") or ""
                if not dest:
                    continue
                parts = dest.split(".")
                target_ns = parts[1] if len(parts) > 1 else ns
                target_name = parts[0]
                _add_edge(
                    edges,
                    {
                        "source": vid,
                        "target": _id("service", target_ns, target_name),
                        "type": "configured_traffic",
                        "weight": route.get("weight", 100),
                        "animated": True,
                    },
                )

    prometheus_available = _prometheus_available()
    observed_traffic_edges = 0
    traffic_reporter = ""
    traffic_diagnostics: Dict[str, Any] = {
        "window": traffic_window,
        "prometheus_url": _prometheus_url(),
        "prometheus_available": prometheus_available,
        "metric": "istio_requests_total",
        "query_attempts": [],
    }
    if prometheus_available:
        for reporter in ("destination", "source", ""):
            query = _istio_rate_query(traffic_window, reporter)
            raw_traffic = _instant(query)
            traffic = [item for item in (raw_traffic or []) if _float_value(item) > 0]
            traffic_diagnostics["query_attempts"].append(
                {
                    "reporter": reporter or "any",
                    "series": len(raw_traffic or []),
                    "positive_series": len(traffic),
                }
            )
            if not traffic:
                continue

            errors = _instant(_istio_rate_query(traffic_window, reporter, errors=True))
            latency = _instant(_istio_latency_query(traffic_window, reporter))
            err_map: Dict[Tuple[str, str], float] = {}
            lat_map: Dict[Tuple[str, str], float] = {}

            for item in errors:
                metric = item.get("metric", {}) or {}
                src, _, _, _ = _metric_node(metric, "source")
                dst, _, _, _ = _metric_node(metric, "destination")
                if src != dst:
                    err_map[(src, dst)] = err_map.get((src, dst), 0.0) + _float_value(item)

            for item in latency:
                metric = item.get("metric", {}) or {}
                src, _, _, _ = _metric_node(metric, "source")
                dst, _, _, _ = _metric_node(metric, "destination")
                sample = _float_value(item, math.nan)
                if src != dst and math.isfinite(sample) and sample >= 0:
                    lat_map[(src, dst)] = max(lat_map.get((src, dst), 0.0), sample)

            # Several label series can refer to the same typed source/destination pair.
            # Sum their rates first so the pair's error numerator is used only once.
            pairs: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for item in traffic:
                metric = item.get("metric", {}) or {}
                src, _, src_ns, _ = _metric_node(metric, "source")
                dst, _, dst_ns, _ = _metric_node(metric, "destination")
                if src == dst or (namespace and src_ns != namespace and dst_ns != namespace):
                    continue
                pair = pairs.setdefault((src, dst), {"metric": metric, "rps": 0.0})
                pair["rps"] += _float_value(item)

            reporter_edges = 0
            for pair in sorted(pairs.values(), key=lambda row: -row["rps"])[:500]:
                metric = pair["metric"]
                src, src_type, src_ns, src_name = _metric_node(metric, "source")
                dst, dst_type, dst_ns, dst_name = _metric_node(metric, "destination")
                src_app = _metric_label(metric, "source_app", "source_canonical_service", "source_workload") or src_name
                dst_app = (
                    _metric_label(metric, "destination_app", "destination_canonical_service", "destination_workload")
                    or dst_name
                )
                rps = pair["rps"]

                for node_id, node_type, ns, name in (
                    (src, src_type, src_ns, src_name),
                    (dst, dst_type, dst_ns, dst_name),
                ):
                    if node_id not in nodes:
                        app_label = src_app if node_id == src else dst_app
                        _add_node(
                            nodes,
                            {
                                "id": node_id,
                                "name": name,
                                "namespace": ns,
                                "type": node_type,
                                "kind": node_type,
                                "health": "ok",
                                "app": app_label,
                                "version": "",
                                "traffic_source": "prometheus-istio",
                            },
                        )

                error_rps = err_map.get((src, dst), 0.0)
                error_rate = round(error_rps / rps * 100, 2) if rps else 0
                latency_ms = round(lat_map.get((src, dst), 0.0), 1)
                if error_rate > 5:
                    nodes[dst]["health"] = "error"
                    nodes[dst]["reason"] = f"{error_rate}% request errors"
                elif error_rate > 1 and nodes[dst].get("health") == "ok":
                    nodes[dst]["health"] = "warn"
                    nodes[dst]["reason"] = f"{error_rate}% request errors"
                elif latency_ms > 1000 and nodes[dst].get("health") == "ok":
                    nodes[dst]["health"] = "warn"
                    nodes[dst]["reason"] = f"p95 {latency_ms}ms"

                _add_edge(
                    edges,
                    {
                        "source": src,
                        "target": dst,
                        "type": "observed_traffic",
                        "rps": round(rps, 3),
                        "error_rps": round(error_rps, 3),
                        "error_rate": error_rate,
                        **({"latency_ms": latency_ms} if (src, dst) in lat_map else {}),
                        "reporter": reporter or "any",
                        "animated": True,
                    },
                )
                reporter_edges += 1

            if reporter_edges:
                observed_traffic_edges = reporter_edges
                traffic_reporter = reporter or "any"
                sources.append(f"prometheus-istio-{traffic_reporter}")
                break

    prometheus_traffic = observed_traffic_edges > 0
    inferred_traffic = inferred_traffic_edges > 0
    if prometheus_traffic:
        traffic_message = (
            f"{observed_traffic_edges} live Istio traffic edges from Prometheus ({traffic_reporter}, {traffic_window})"
        )
    elif inferred_traffic:
        traffic_message = (
            f"{inferred_traffic_edges} dependency flow edges inferred from live pod/workload config; "
            f"no observed Istio request traffic for {traffic_window}"
        )
    elif prometheus_available:
        traffic_message = f"Prometheus is reachable, but no istio_requests_total traffic was found for {traffic_window}"
    else:
        traffic_message = "Prometheus is unavailable; configure PROMETHEUS_URL or run in-cluster"

    # Ingress and virtual-service references can outlive the target service. Never
    # send a dangling edge to the renderer or count it as activity.
    edges = {k: v for k, v in edges.items() if v["source"] in nodes and v["target"] in nodes}
    if not include_idle:
        active = set()
        for edge in edges.values():
            active.add(edge["source"])
            active.add(edge["target"])
        nodes = {k: v for k, v in nodes.items() if k in active}
        edges = {k: v for k, v in edges.items() if v["source"] in nodes and v["target"] in nodes}

    trace_overlay = _overlay_trace_metrics(nodes, 60)
    tracing_backend = str(trace_overlay.get("backend", "") or "")
    traced_node_count = int(trace_overlay.get("matched_nodes", 0) or 0)
    if not tracing_backend:
        tracing_status = "unavailable"
    elif traced_node_count:
        tracing_status = "live"
    elif trace_overlay.get("traced_services"):
        tracing_status = "no_match"
    else:
        tracing_status = "no_traces"
    if tracing_backend:
        sources.append("traces-" + tracing_backend.lower().replace(" ", "-"))

    namespaces = sorted({n.get("namespace", "") for n in nodes.values() if n.get("namespace")})
    node_list = sorted(nodes.values(), key=lambda n: (n.get("namespace", ""), n.get("type", ""), n.get("name", "")))
    edge_list = sorted(edges.values(), key=lambda e: (e.get("source", ""), e.get("target", ""), e.get("type", "")))
    return {
        "nodes": node_list,
        "edges": edge_list,
        "namespaces": namespaces,
        "node_count": len(node_list),
        "edge_count": len(edge_list),
        "ts": _now_iso(),
        "prometheus_traffic": prometheus_traffic,
        "inferred_traffic": inferred_traffic,
        "prometheus_available": prometheus_available,
        "traffic_window": traffic_window,
        "traffic_edge_count": observed_traffic_edges,
        "inferred_traffic_edge_count": inferred_traffic_edges,
        "traffic_status": "live"
        if prometheus_traffic
        else ("inferred" if inferred_traffic else ("no_traffic" if prometheus_available else "unavailable")),
        "traffic_message": traffic_message,
        "traffic_reporter": traffic_reporter,
        "traffic_diagnostics": traffic_diagnostics,
        "tracing_available": bool(tracing_backend),
        "tracing_backend": tracing_backend,
        "tracing_status": tracing_status,
        "traced_node_count": traced_node_count,
        "trace_diagnostics": trace_overlay,
        "sources": sources,
        "schema": "topology.v2",
        "capabilities": {
            "typed_ids": True,
            "workload_graph": True,
            "service_backends": True,
            "storage_claims": any(node["type"] == "pvc" for node in node_list),
            "istio_traffic": prometheus_traffic,
            "inferred_traffic": inferred_traffic,
            "prometheus_available": prometheus_available,
            "virtual_services": bool(virtual_services),
            "distributed_tracing": bool(tracing_backend),
        },
    }


def _inbound_selector(kind: str, ns: str, name: str) -> str:
    if kind == "service":
        return f"destination_service_name={json.dumps(name)},destination_service_namespace={json.dumps(ns)}"
    if kind == "pod":
        return f'pod={json.dumps(name)},namespace={json.dumps(ns)},reporter="destination"'
    return f"destination_workload={json.dumps(name)},destination_workload_namespace={json.dumps(ns)}"


def _traffic_summary(ns: str, name: str, window: str, direction: str, kind: str = "workload") -> Dict[str, Any]:
    if direction == "inbound":
        q = (
            f"sum(rate(istio_requests_total{{{_inbound_selector(kind, ns, name)}}}[{window}])) by "
            "(source_workload, source_workload_namespace, response_code)"
        )
        peer_key = "source_workload"
        peer_ns_key = "source_workload_namespace"
    else:
        matcher = (
            f'pod={json.dumps(name)},namespace={json.dumps(ns)},reporter="source"'
            if kind == "pod"
            else f"source_workload={json.dumps(name)},source_workload_namespace={json.dumps(ns)}"
        )
        q = (
            f"sum(rate(istio_requests_total{{{matcher}}}[{window}])) by "
            "(destination_workload, destination_workload_namespace, response_code)"
        )
        peer_key = "destination_workload"
        peer_ns_key = "destination_workload_namespace"
    total = 0.0
    errors = 0.0
    peers: Dict[str, Dict[str, float]] = {}
    for item in _instant(q):
        metric = item.get("metric", {}) or {}
        val = _float_value(item)
        peer = metric.get(peer_key, "unknown")
        peer_ns = metric.get(peer_ns_key, "")
        code = str(metric.get("response_code", "200"))
        peer_id = f"{peer_ns}/{peer}" if peer_ns else peer
        total += val
        peers.setdefault(peer_id, {"rps": 0.0, "errors": 0.0})
        peers[peer_id]["rps"] += val
        if code.startswith(("4", "5")):
            errors += val
            peers[peer_id]["errors"] += val
    return {
        "rps": round(total, 2),
        "error_rate": round(errors / total * 100, 2) if total else 0,
        "edges": [
            {"name": k, "rps": round(v["rps"], 2), "errors": round(v["errors"], 2)}
            for k, v in sorted(peers.items(), key=lambda item: -item[1]["rps"])[:10]
        ],
    }


def _latency(ns: str, name: str, window: str, quantile: float, kind: str = "workload") -> float:
    q = (
        f"histogram_quantile({quantile}, sum(rate(istio_request_duration_milliseconds_bucket"
        f"{{{_inbound_selector(kind, ns, name)}}}[{window}])) by (le))"
    )
    data = _instant(q)
    return round(_float_value(data[0]), 1) if data else 0.0


def build_node_detail(node_id: str, window: str = "5m") -> Dict[str, Any]:
    kind, ns, name = _split_id(node_id)
    window = _safe_prom_window(window)
    result: Dict[str, Any] = {
        "node_id": node_id,
        "kind": kind,
        "namespace": ns,
        "name": name,
        "window": window,
        "inbound": {"rps": 0, "error_rate": 0, "p50": 0, "p95": 0, "p99": 0, "edges": []},
        "outbound": {"rps": 0, "error_rate": 0, "edges": []},
        "traces": {"available": False},
        "health": "unknown",
        "pods": [],
        "events": [],
        "services": [],
    }

    if kind in {"workload", "pod", "service"} and _prometheus_available():
        result["inbound"].update(_traffic_summary(ns, name, window, "inbound", kind))
        if kind != "service":
            result["outbound"].update(_traffic_summary(ns, name, window, "outbound", kind))
        result["inbound"]["p50"] = _latency(ns, name, window, 0.5, kind)
        result["inbound"]["p95"] = _latency(ns, name, window, 0.95, kind)
        result["inbound"]["p99"] = _latency(ns, name, window, 0.99, kind)
        if result["inbound"]["error_rate"] > 5 or result["inbound"]["p95"] > 1000:
            result["health"] = "error"
        elif result["inbound"]["error_rate"] > 1 or result["inbound"]["p95"] > 500:
            result["health"] = "warn"
        elif result["inbound"]["rps"] > 0:
            result["health"] = "ok"

    if kind in {"workload", "service"}:
        try:
            import trace_client

            traced_name = _detail_trace_name(ns, name, trace_client.get_services()) if trace_client.is_available() else ""
            if traced_name:
                slow = trace_client.get_slow_traces(
                    traced_name, lookback_minutes=60, limit=5, min_duration_ms=0, exact_service=True
                ) or []
                errs = trace_client.get_error_traces(traced_name, lookback_minutes=60, limit=5, exact_service=True) or []
                bn = trace_client.find_bottleneck(traced_name, lookback_minutes=60, exact_service=True) or {}
                result["traces"] = {
                    "available": True,
                    "service": traced_name,
                    "backend": trace_client.get_backend_name(),
                    "sampled": len(slow),
                    "error_trace_count": len(errs),
                    "bottleneck_operation": bn.get("bottleneck_operation", ""),
                    "bottleneck_p99_ms": bn.get("p99_ms", 0),
                    "slowest": [
                        {
                            "trace_id": t.get("trace_id", ""),
                            "operation": t.get("root_operation", ""),
                            "duration_ms": t.get("duration_ms", 0),
                            "span_count": t.get("span_count", 0),
                            "has_errors": t.get("has_errors", False),
                            "url": t.get("trace_url", ""),
                        }
                        for t in slow[:5]
                    ],
                    "errors": [
                        {
                            "trace_id": t.get("trace_id", ""),
                            "operation": t.get("root_operation", ""),
                            "duration_ms": t.get("duration_ms", 0),
                            "url": t.get("trace_url", ""),
                        }
                        for t in errs[:5]
                    ],
                }
                if errs and result["health"] in {"unknown", "ok"}:
                    result["health"] = "warn"
        except Exception:
            pass

    pods = _get_json(["get", "pods", "-n", ns], timeout=15).get("items", []) if ns else []
    services = (
        _get_json(["get", "services", "-n", ns], timeout=15).get("items", [])
        if ns and kind in {"workload", "service"}
        else []
    )
    selector = {}
    endpoint_pods = set()
    if kind == "service" and ns:
        svc = next((s for s in services if (s.get("metadata") or {}).get("name") == name), None)
        selector = ((svc or {}).get("spec") or {}).get("selector") or {}
        if svc and not selector:
            for address in _service_endpoints(["-n", ns], []).get(node_id, []):
                ref = address.get("targetRef") or {}
                if ref.get("kind") == "Pod" and ref.get("namespace", ns) == ns:
                    endpoint_pods.add(ref.get("name"))
    if kind == "pvc" and ns:
        claims = _get_json(["get", "persistentvolumeclaims", "-n", ns], timeout=15).get("items") or []
        for claim in claims:
            meta = claim.get("metadata") or {}
            if meta.get("namespace") == ns and meta.get("name") == name:
                result["claim"] = _pvc_info(claim)
                result["health"] = result["claim"]["health"]
                break
    for pod in pods:
        meta = pod.get("metadata", {}) or {}
        labels = meta.get("labels", {}) or {}
        owner_kind, owner_name = _owner_workload(pod)
        pod_name = meta.get("name", "")
        include = False
        if kind == "pod":
            include = pod_name == name
        elif kind == "workload":
            include = owner_name == name
        elif kind == "service":
            include = _labels_match(selector, labels) or pod_name in endpoint_pods
        elif kind == "pvc":
            include = name in _claim_names(pod.get("spec") or {})
        if include:
            status, reason, restarts, ready = _pod_health(pod)
            result["pods"].append(
                {
                    "name": pod_name,
                    "phase": (pod.get("status") or {}).get("phase", "Unknown"),
                    "health": status,
                    "reason": reason,
                    "ready": ready,
                    "restarts": restarts,
                    "ip": (pod.get("status") or {}).get("podIP", ""),
                    "node": (pod.get("spec") or {}).get("nodeName", ""),
                    "started": (pod.get("status") or {}).get("startTime", ""),
                    "owner_kind": owner_kind,
                    "owner": owner_name,
                }
            )

    if kind == "workload":
        for svc in services:
            meta = svc.get("metadata", {}) or {}
            selector = (svc.get("spec") or {}).get("selector") or {}
            matched = False
            for pod in pods:
                owner_kind, owner_name = _owner_workload(pod)
                if owner_name == name and _labels_match(selector, (pod.get("metadata") or {}).get("labels", {}) or {}):
                    matched = True
                    break
            if matched:
                result["services"].append(
                    {"name": meta.get("name", ""), "type": (svc.get("spec") or {}).get("type", "")}
                )

    try:
        events = _get_json(["get", "events", "-n", ns], timeout=10).get("items", []) if ns else []
        for ev in events[-50:]:
            involved = (ev.get("involvedObject") or {}).get("name", "")
            if involved and involved != name and not any(p["name"] == involved for p in result["pods"]):
                continue
            result["events"].append(
                {
                    "type": ev.get("type", "Normal"),
                    "reason": ev.get("reason", ""),
                    "message": (ev.get("message", "") or "")[:300],
                    "ts": ev.get("lastTimestamp")
                    or ev.get("eventTime")
                    or ev.get("metadata", {}).get("creationTimestamp", ""),
                }
            )
    except Exception:
        pass

    if kind != "pvc" and result["health"] != "error":
        pod_health = {p.get("health") for p in result["pods"]}
        if "error" in pod_health:
            result["health"] = "error"
        elif "warn" in pod_health:
            result["health"] = "warn"
        elif result["pods"] and result["health"] == "unknown":
            result["health"] = "ok"
        elif kind == "service" and selector and not result["pods"]:
            result["health"] = "warn"

    return result


def build_timeseries(node_id: str, metric: str = "rps", window: str = "30m", step: str = "30s") -> Dict[str, Any]:
    kind, ns, name = _split_id(node_id)
    window = _safe_prom_window(window, default="30m")
    step = _safe_prom_window(step, default="30s")
    if kind not in {"workload", "pod", "service"} or not _prometheus_available():
        return {"node_id": node_id, "metric": metric, "window": window, "points": []}
    labels = _inbound_selector(kind, ns, name)
    rate = f"sum(rate(istio_requests_total{{{labels}}}[1m]))"
    if metric == "rps":
        q = rate
    elif metric == "error_rate":
        q = f'sum(rate(istio_requests_total{{{labels},response_code=~"[45].."}}[1m])) / {rate} * 100'
    else:
        q = f"histogram_quantile(0.95, sum(rate(istio_request_duration_milliseconds_bucket{{{labels}}}[1m])) by (le))"
    end = datetime.now(timezone.utc)
    start = end - _window_delta(window, default="30m")
    points = []
    data = _range(q, start, end, step)
    if data:
        for sample in data[0].get("values", []) or []:
            try:
                ts, value = sample
                value = float(value)
                if math.isfinite(value) and math.isfinite(float(ts)):
                    points.append({"ts": ts, "v": value})
            except (TypeError, ValueError):
                continue
    return {"node_id": node_id, "metric": metric, "window": window, "points": points}
