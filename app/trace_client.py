"""
Distributed trace client — queries Jaeger or Grafana Tempo HTTP API for
trace data, slow spans, and error spans.

Passive: if JAEGER_URL / TEMPO_URL is not set, all functions return empty results.
"""

import hashlib
import json
import logging
import math
import os
import requests
import subprocess
import time

import kubectl_tool as _kubectl_tool
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

JAEGER_URL = os.environ.get("JAEGER_URL", "")  # e.g. http://jaeger-query.tracing:16686
TEMPO_URL = os.environ.get("TEMPO_URL", "")  # e.g. http://tempo.monitoring:3200
OTEL_URL = os.environ.get("OTEL_COLLECTOR_URL", "")  # e.g. http://otel-collector.monitoring:4318
_TIMEOUT = 20


def is_available() -> bool:
    return bool(JAEGER_URL or TEMPO_URL or OTEL_URL)


def get_backend_name() -> str:
    """Human-readable backend name for status display."""
    if JAEGER_URL:
        return "Jaeger"
    if TEMPO_URL:
        return "Grafana Tempo"
    if OTEL_URL:
        return "OpenTelemetry Collector"
    return "none"


def _backend() -> Tuple[str, str]:
    """Returns (backend_type, base_url). Jaeger > Tempo > OTEL."""
    if JAEGER_URL:
        return ("jaeger", JAEGER_URL.rstrip("/"))
    if TEMPO_URL:
        return ("tempo", TEMPO_URL.rstrip("/"))
    return ("otel", OTEL_URL.rstrip("/"))


# ---------------------------------------------------------------------------
# Jaeger API helpers
# ---------------------------------------------------------------------------


def _jaeger_services(base: str, timeout: int) -> Tuple[int, Optional[List[str]]]:
    """Older query servers use /api/services. Recent Jaeger servers expose v3."""
    resp = requests.get(f"{base}/api/services", timeout=timeout)
    if resp.status_code in (404, 405):
        resp = requests.get(f"{base}/api/v3/services", timeout=timeout)
    if resp.status_code != 200:
        return resp.status_code, None
    body = resp.json()
    services = body.get("data", body)
    if isinstance(services, dict):
        services = services.get("services")
    if not isinstance(services, list):
        return resp.status_code, None
    return resp.status_code, sorted(s for s in services if isinstance(s, str) and s)


def _jaeger_get_services() -> List[str]:
    """Return list of services discovered by the backend."""
    backend, base = _backend()
    if backend == "jaeger":
        try:
            return _jaeger_services(base, _TIMEOUT)[1] or []
        except requests.Timeout:
            log.warning("trace_client: timeout fetching Jaeger services")
        except Exception as exc:
            log.warning("trace_client: failed to fetch Jaeger services: %s", exc)
    else:
        # Tempo: derive services from recent traces
        try:
            traces = _tempo_search("*", limit=50)
            services = list(set(t.get("root_service") for t in traces if t.get("root_service")))
            return services
        except Exception as exc:
            log.warning("trace_client: failed to derive Tempo services: %s", exc)
    return []


def _otlp_attributes(items: List[Dict]) -> Dict:
    attributes = {}
    for item in items or []:
        value = item.get("value") or {}
        for field in ("stringValue", "intValue", "boolValue", "doubleValue"):
            if item.get("key") and field in value:
                attributes[item["key"]] = value[field]
                break
    return attributes


def _jaeger_v3_traces(response) -> List[Dict]:
    """Group streamed OTLP resource batches into the existing Jaeger trace format."""
    traces = {}
    seen = set()
    for line in response.iter_lines():
        if not line.strip():
            continue
        envelope = json.loads(line)
        if "error" in envelope:
            raise ValueError("Jaeger returned a trace stream error")
        for batch in envelope.get("result", envelope).get("resourceSpans", []):
            resource = _otlp_attributes(batch.get("resource", {}).get("attributes", []))
            service = resource.get("service.name", "")
            for scope in batch.get("scopeSpans", []):
                for span in scope.get("spans", []):
                    tid, sid = span.get("traceId"), span.get("spanId")
                    if not tid or not sid or (tid, sid) in seen:
                        continue
                    try:
                        start, end = int(span["startTimeUnixNano"]), int(span["endTimeUnixNano"])
                    except (KeyError, ValueError, TypeError):
                        continue
                    if start <= 0 or end < start:
                        continue
                    seen.add((tid, sid))
                    trace = traces.setdefault(tid, {"traceID": tid, "spans": [], "processes": {}})
                    trace["processes"][sid] = {
                        "serviceName": service,
                        "tags": [{"key": k, "value": v} for k, v in resource.items()],
                    }
                    tags = _otlp_attributes(span.get("attributes", []))
                    if "http.response.status_code" in tags:
                        tags["http.status_code"] = tags["http.response.status_code"]
                    tags.setdefault("span.kind", {1: "internal", 2: "server", 3: "client",
                                                  4: "producer", 5: "consumer"}.get(span.get("kind"), ""))
                    code = (span.get("status") or {}).get("code")
                    tags["error"] = code in (2, "2", "STATUS_CODE_ERROR") or str(tags.get("error")).lower() == "true"
                    parent = span.get("parentSpanId")
                    trace["spans"].append({
                        "spanID": sid, "processID": sid, "operationName": span.get("name", ""),
                        "startTime": start // 1000, "duration": (end - start) // 1000,
                        "references": [{"refType": "CHILD_OF", "spanID": parent}] if parent else [],
                        "tags": [{"key": k, "value": v} for k, v in tags.items()],
                    })
    return list(traces.values())


def _jaeger_v3_search(url, service, operation, lookback_minutes, limit, min_duration_us, tags):
    now = datetime.now(timezone.utc)
    # Some query servers ignore error tag predicates. Filter a bounded sample
    # against the selected service's actual span status before applying the limit.
    errors_only = (tags or {}).get("error") == "true"
    params = {
        "query.service_name": service,
        "query.start_time_min": (now - timedelta(minutes=lookback_minutes)).isoformat(),
        "query.start_time_max": now.isoformat(),
        "query.search_depth": min(1000, max(limit, 100 if errors_only else 1)),
    }
    if operation:
        params["query.operation_name"] = operation
    if min_duration_us:
        params["query.duration_min"] = f"{min_duration_us / 1_000_000:.6f}s"
    resp = requests.get(f"{url}/api/v3/traces", params=params, timeout=_TIMEOUT)
    resp.raise_for_status()
    matches = []
    for trace in _jaeger_v3_traces(resp):
        for span in trace["spans"]:
            if trace["processes"][span["processID"]]["serviceName"] != service:
                continue
            if operation and span["operationName"] != operation:
                continue
            if min_duration_us and span["duration"] < min_duration_us:
                continue
            if errors_only and not any(t["key"] == "error" and t["value"] for t in span["tags"]):
                continue
            matches.append(trace)
            break
    return matches[:limit]


def _jaeger_get_traces(
    service: str,
    operation: Optional[str] = None,
    lookback_minutes: int = 60,
    limit: int = 20,
    min_duration_us: Optional[int] = None,
    tags: Optional[Dict] = None,
) -> List[Dict]:
    backend, url = _backend()
    if backend != "jaeger":
        return []
    try:
        import requests

        params: Dict = {
            "service": service,
            "limit": limit,
            "lookback": f"{lookback_minutes}m",
        }
        if operation:
            params["operation"] = operation
        if min_duration_us:
            params["minDuration"] = f"{min_duration_us}us"
        if tags:
            params["tags"] = json.dumps(tags)

        resp = requests.get(f"{url}/api/traces", params=params, timeout=_TIMEOUT)
        if resp.status_code in (404, 405):
            return _jaeger_v3_search(url, service, operation, lookback_minutes, limit, min_duration_us, tags)
        resp.raise_for_status()
        return resp.json().get("data", [])
    except Exception as exc:
        log.debug("trace_client._jaeger_get_traces error: %s", exc)
        return []


def _jaeger_get_trace(trace_id: str) -> Optional[Dict]:
    backend, url = _backend()
    if backend != "jaeger":
        return None
    try:
        import requests

        resp = requests.get(f"{url}/api/traces/{trace_id}", timeout=_TIMEOUT)
        if resp.status_code in (404, 405):
            resp = requests.get(f"{url}/api/v3/traces/{trace_id}", timeout=_TIMEOUT)
            resp.raise_for_status()
            return next((t for t in _jaeger_v3_traces(resp) if t["traceID"] == trace_id), None)
        resp.raise_for_status()
        data = resp.json().get("data", [])
        return data[0] if data else None
    except Exception as exc:
        log.debug("trace_client._jaeger_get_trace error: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Tempo API helpers
# ---------------------------------------------------------------------------


def _tempo_search(
    service: str,
    lookback_minutes: int = 60,
    limit: int = 20,
    min_duration_ms: Optional[int] = None,
    tags: Optional[Dict] = None,
) -> List[Dict]:
    backend, url = _backend()
    if backend != "tempo":
        return []
    try:
        import requests

        now = datetime.now(timezone.utc)
        start = now - timedelta(minutes=lookback_minutes)
        params: Dict = {
            "start": int(start.timestamp()),
            "end": int(now.timestamp()),
            "limit": limit,
            "q": "{}" if service in ("", "*") else f'{{resource.service.name="{service}"}}',
        }
        if min_duration_ms:
            params["minDuration"] = f"{min_duration_ms}ms"
        if tags:
            for k, v in tags.items():
                params["q"] += f' {k}="{v}"'

        resp = requests.get(f"{url}/api/search", params=params, timeout=_TIMEOUT)
        resp.raise_for_status()
        return resp.json().get("traces", [])
    except Exception as exc:
        log.debug("trace_client._tempo_search error: %s", exc)
        return []


def _service_aliases(service: str, exact: bool = False) -> List[str]:
    """Return likely trace service.name aliases for a UI/Kubernetes service value."""
    raw = (service or "").strip()
    aliases = []
    if raw:
        aliases.append(raw)
        if exact:
            return aliases
        if "/" in raw:
            aliases.append(raw.split("/", 1)[1])
        if "." in raw:
            aliases.append(raw.split(".", 1)[0])
    result = []
    for alias in aliases:
        if alias and alias not in result:
            result.append(alias)
    return result


def _jaeger_query_names(service: str, exact: bool):
    """Try an unqualified Kubernetes name only when its owner is unambiguous."""
    names = _service_aliases(service, exact)
    if not names:
        return
    requested = names[0]
    yield requested
    if len(names) == 1:
        return
    # No matching slow/error spans for a registered service is a valid result.
    # A search for another service would turn that empty result into a false hit.
    registered = set(_jaeger_get_services())
    if requested in registered:
        return
    if "/" in requested:
        namespace, bare = requested.split("/", 1)
    else:
        bare, namespace, *_ = requested.split(".")
    qualified = f"{namespace}/{bare}"
    fq = f"{bare}.{namespace}"
    for alias in (qualified, fq, f"{fq}.svc", f"{fq}.svc.cluster.local"):
        if alias in registered:
            yield alias
            return
    if bare in registered:
        owners = {name for name in kubectl_get_services() if name.endswith(f"/{bare}")}
        if owners == {qualified}:
            yield bare


def _tempo_get_trace(trace_id: str) -> Optional[Dict]:
    backend, url = _backend()
    if backend != "tempo":
        return None
    try:
        import requests

        resp = requests.get(f"{url}/api/traces/{trace_id}", timeout=_TIMEOUT)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        log.debug("trace_client._tempo_get_trace error: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Public API (backend-agnostic)
# ---------------------------------------------------------------------------


def get_services() -> List[str]:
    """List all traced services."""
    if not is_available():
        return []
    backend, _ = _backend()
    if backend == "jaeger":
        return _jaeger_get_services()
    if backend == "tempo":
        try:
            traces = _tempo_search("*", limit=100)
            return sorted(set(t.get("root_service", "") for t in traces if t.get("root_service")))
        except Exception:
            return []
    # OTEL Collector: derive services from trace search
    try:
        _, url = _backend()
        resp = requests.post(
            f"{url}/v1/traces/search",
            json={"limit": 100},
            timeout=_TIMEOUT,
        )
        if resp.status_code == 200:
            traces = resp.json().get("traces", [])
            return sorted(set(t.get("rootServiceName", "") for t in traces if t.get("rootServiceName")))
    except Exception as exc:
        log.debug("trace_client.get_services (otel) error: %s", exc)
    return []


def get_slow_traces(
    service: str,
    lookback_minutes: int = 60,
    limit: int = 10,
    min_duration_ms: int = 500,
    *,
    exact_service: bool = False,
) -> List[Dict]:
    """
    Fetch the slowest traces for a service.
    Returns normalized list of trace summary dicts.
    """
    if not is_available():
        return []
    backend, _ = _backend()
    if backend == "jaeger":
        for alias in _jaeger_query_names(service, exact_service):
            raw = _jaeger_get_traces(
                alias,
                lookback_minutes=lookback_minutes,
                limit=limit,
                min_duration_us=min_duration_ms * 1000,
            )
            traces = [_normalize_jaeger_trace(t) for t in raw]
            if traces:
                for trace in traces:
                    trace["matched_service"] = alias
                return traces
        return []
    if backend == "tempo":
        for alias in _service_aliases(service, exact_service):
            raw = _tempo_search(
                alias,
                lookback_minutes=lookback_minutes,
                limit=limit,
                min_duration_ms=min_duration_ms,
            )
            traces = [_normalize_tempo_trace(t) for t in raw]
            if traces:
                return traces
        return []
    # OTEL Collector Tempo-compatible search
    try:
        _, url = _backend()
        now = datetime.now(timezone.utc)
        start = now - timedelta(minutes=lookback_minutes)
        resp = requests.get(
            f"{url}/api/search",
            params={
                "service.name": service,
                "limit": limit,
                "start": int(start.timestamp()),
                "end": int(now.timestamp()),
                "minDuration": f"{min_duration_ms}ms",
            },
            timeout=_TIMEOUT,
        )
        if resp.status_code == 200:
            return [_normalize_tempo_trace(t) for t in resp.json().get("traces", [])]
    except Exception as exc:
        log.debug("trace_client.get_slow_traces (otel) error: %s", exc)
    return []


def get_error_traces(
    service: str,
    lookback_minutes: int = 60,
    limit: int = 10,
    *,
    exact_service: bool = False,
) -> List[Dict]:
    """Fetch traces containing errors for a service."""
    if not is_available():
        return []
    backend, _ = _backend()
    if backend == "jaeger":
        for alias in _jaeger_query_names(service, exact_service):
            raw = _jaeger_get_traces(
                alias,
                lookback_minutes=lookback_minutes,
                limit=limit,
                tags={"error": "true"},
            )
            traces = [_normalize_jaeger_trace(t) for t in raw]
            if traces:
                return traces
        return []
    if backend == "tempo":
        for alias in _service_aliases(service, exact_service):
            raw = _tempo_search(
                alias,
                lookback_minutes=lookback_minutes,
                limit=limit,
                tags={"error": "true"},
            )
            traces = [_normalize_tempo_trace(t) for t in raw]
            if traces:
                return traces
        return []
    # OTEL Collector
    try:
        _, url = _backend()
        now = datetime.now(timezone.utc)
        start = now - timedelta(minutes=lookback_minutes)
        resp = requests.get(
            f"{url}/api/search",
            params={
                "service.name": service,
                "limit": limit,
                "start": int(start.timestamp()),
                "end": int(now.timestamp()),
                "tags": "error=true",
            },
            timeout=_TIMEOUT,
        )
        if resp.status_code == 200:
            return [_normalize_tempo_trace(t) for t in resp.json().get("traces", [])]
    except Exception as exc:
        log.debug("trace_client.get_error_traces (otel) error: %s", exc)
    return []


def get_trace(trace_id: str) -> Optional[Dict]:
    """Fetch a single trace by ID and return a normalized summary."""
    if not is_available():
        return None
    backend, _ = _backend()
    if backend == "jaeger":
        raw = _jaeger_get_trace(trace_id)
        return _normalize_jaeger_trace(raw) if raw else None
    else:
        raw = _tempo_get_trace(trace_id)
        return _normalize_tempo_trace(raw) if raw else None


def get_trace_url(trace_id: str) -> str:
    if not trace_id or not is_available():
        return ""
    backend, url = _backend()
    if backend == "jaeger":
        return f"{url}/trace/{trace_id}"
    if backend == "tempo":
        return f"{url}/api/traces/{trace_id}"
    return ""


def diagnose_tracing(lookback_minutes: int = 60, service_limit: int = 20) -> Dict:
    """Return actionable diagnostics for connected tracing backends with no traces."""
    status = test_connection()
    backend, url = _backend() if is_available() else ("none", "")
    result = {
        "available": bool(status.get("available")),
        "backend": backend,
        "backend_name": get_backend_name(),
        "url": url,
        "status": status,
        "services": [],
        "service_count": 0,
        "sample_trace_count": 0,
        "lookback_minutes": lookback_minutes,
        "findings": [],
        "recommended_fixes": [],
    }

    if not is_available():
        result["findings"].append("No tracing backend URL is configured for the API.")
        if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
            result["findings"].append(
                "OTEL_EXPORTER_OTLP_ENDPOINT is set, but that is an ingest/export endpoint, not a trace query API."
            )
            result["recommended_fixes"].append(
                "Keep OTEL_EXPORTER_OTLP_ENDPOINT for sending spans, and also set JAEGER_URL or TEMPO_URL for querying/viewing traces."
            )
        result["recommended_fixes"].append("Set JAEGER_URL or TEMPO_URL on the API deployment and restart it.")
        return result

    if not status.get("available"):
        result["findings"].append(status.get("reason") or "Tracing backend is configured but not reachable.")
        result["recommended_fixes"].append(
            "Check the backend service DNS, port, network policy, and API pod environment variables."
        )
        return result

    services = get_services()
    kubernetes_services = kubectl_get_services()
    result["services"] = services[:service_limit]
    result["service_count"] = len(services)
    result["kubernetes_service_count"] = len(kubernetes_services)
    result["kubernetes_services"] = kubernetes_services[:service_limit]
    result["fallback_source"] = "kubectl" if kubernetes_services else ""

    if not services:
        result["findings"].append("Tracing backend is reachable, but it returned zero services.")
        if kubernetes_services:
            result["findings"].append(
                f"Kubernetes service discovery found {len(kubernetes_services)} service(s); UI trace tabs will use kubectl service-map fallback until spans arrive."
            )
        result["recommended_fixes"].append(
            "Verify application instrumentation sets service.name and exports spans to the collector/backend."
        )
        result["recommended_fixes"].append(
            "For Istio, enable Telemetry tracing and configure MeshConfig extensionProviders for Jaeger/OTel."
        )
        result["recommended_fixes"].append(
            "Generate traffic after enabling tracing; Jaeger services appear only after spans are received."
        )
        return result

    sample_ids = set()
    sample_count = 0
    sampled_services = []
    for svc in services[:service_limit]:
        traces = get_slow_traces(svc, lookback_minutes=lookback_minutes, limit=3, min_duration_ms=0, exact_service=True)
        if traces:
            for trace in traces:
                if trace.get("trace_id"):
                    sample_ids.add(trace["trace_id"])
                else:
                    sample_count += 1
            sampled_services.append(
                {"service": svc, "traces": len(traces), "sample_trace_id": traces[0].get("trace_id", "")}
            )
    sample_count += len(sample_ids)
    result["sample_trace_count"] = sample_count
    result["sampled_services"] = sampled_services

    if sample_count <= 0:
        result["findings"].append(
            f"Tracing backend has {len(services)} service(s), but no traces were found in the last {lookback_minutes} minutes."
        )
        result["recommended_fixes"].append(
            "Increase the lookback window or generate fresh request traffic through the instrumented services."
        )
        result["recommended_fixes"].append(
            "Check sampling. If sampling is 0% or very low, Jaeger may show services but no recent traces."
        )
        result["recommended_fixes"].append(
            "Confirm the service selected in the UI exactly matches the backend service.name."
        )
    else:
        result["findings"].append(
            f"Tracing backend returned {sample_count} sample trace(s) across {len(sampled_services)} service(s)."
        )
        result["recommended_fixes"].append("Use the Trace Detail tab to inspect waterfall spans and bottlenecks.")

    return result


def aggregate_traces_by_service(lookback_minutes: int = 60, limit: int = 200) -> Dict[str, Dict]:
    """
    Pull recent traces from the configured backend (Jaeger/Tempo/OTEL) and
    aggregate per root_service. Used by the Service Map view so that real
    span counts, latencies, error counts, and trace IDs replace the kubectl
    synthetic estimates whenever a tracing backend is reachable.

    Returns:
      {
        service_name: {
          "total_traces":     int,    # # of traces sampled
          "span_count":       int,    # sum of spans across those traces
          "max_duration_ms":  float,
          "p95_ms":           float,
          "p99_ms":           float,
          "error_count":      int,    # # of traces that contained errors
          "recent_trace_ids": [
            {"trace_id": str, "duration_ms": float,
             "span_count": int, "has_errors": bool},
            ...   # up to 10, sorted slowest-first
          ],
        },
        ...
      }
    Returns {} if no backend is configured or the query fails.
    """
    if not is_available():
        return {}
    backend, _ = _backend()

    raw_traces: List[Dict] = []
    try:
        if backend == "jaeger":
            services = _jaeger_get_services()
            if services:
                # Cap per-service to keep total ~limit
                per_svc = max(5, limit // max(len(services), 1))
                for svc in services:
                    raw_traces.extend(
                        _normalize_jaeger_trace(t)
                        for t in _jaeger_get_traces(
                            svc,
                            lookback_minutes=lookback_minutes,
                            limit=per_svc,
                        )
                    )
        elif backend == "tempo":
            raw_traces = [
                _normalize_tempo_trace(t) for t in _tempo_search("*", lookback_minutes=lookback_minutes, limit=limit)
            ]
        else:
            # OTEL Collector (Tempo-compatible search)
            try:
                _, url = _backend()
                now = datetime.now(timezone.utc)
                start = now - timedelta(minutes=lookback_minutes)
                resp = requests.get(
                    f"{url}/api/search",
                    params={"limit": limit, "start": int(start.timestamp()), "end": int(now.timestamp())},
                    timeout=_TIMEOUT,
                )
                if resp.status_code == 200:
                    raw_traces = [_normalize_tempo_trace(t) for t in resp.json().get("traces", [])]
            except Exception as exc:
                log.debug("aggregate_traces_by_service (otel) error: %s", exc)
    except Exception as exc:
        log.debug("aggregate_traces_by_service: %s", exc)
        return {}

    by_service: Dict[str, Dict] = {}
    seen_trace_ids = set()
    for t in raw_traces:
        svc = (t.get("root_service") or "").strip()
        if not svc:
            continue
        # Querying each participating service can return the same complete trace.
        if t.get("trace_id"):
            if t["trace_id"] in seen_trace_ids:
                continue
            seen_trace_ids.add(t["trace_id"])
        b = by_service.setdefault(
            svc,
            {
                "total_traces": 0,
                "span_count": 0,
                "max_duration_ms": 0.0,
                "_durations": [],
                "error_count": 0,
                "recent_trace_ids": [],
            },
        )
        dur = float(t.get("duration_ms") or 0)
        spc = int(t.get("span_count") or 0)
        has_err = bool(t.get("has_errors"))
        b["total_traces"] += 1
        b["span_count"] += spc
        b["_durations"].append(dur)
        if dur > b["max_duration_ms"]:
            b["max_duration_ms"] = dur
        if has_err:
            b["error_count"] += 1
        if t.get("trace_id"):
            b["recent_trace_ids"].append(
                {
                    "trace_id": t["trace_id"],
                    "duration_ms": round(dur, 1),
                    "span_count": spc,
                    "has_errors": has_err,
                }
            )

    # Compute percentiles, drop the working list, sort recent traces slowest-first.
    for b in by_service.values():
        durs = sorted(b.pop("_durations"))
        if durs:
            i95 = math.ceil(len(durs) * 0.95) - 1
            i99 = math.ceil(len(durs) * 0.99) - 1
            b["p95_ms"] = round(durs[i95], 1)
            b["p99_ms"] = round(durs[i99], 1)
        else:
            b["p95_ms"] = 0.0
            b["p99_ms"] = 0.0
        b["max_duration_ms"] = round(b["max_duration_ms"], 1)
        b["recent_trace_ids"].sort(key=lambda x: -x["duration_ms"])
        b["recent_trace_ids"] = b["recent_trace_ids"][:10]

    return by_service


def find_bottleneck(service: str, lookback_minutes: int = 60, *, exact_service: bool = False) -> Dict:
    """
    Identify the slowest operation / downstream service for a given service.
    Returns {service, bottleneck_operation, avg_duration_ms, p99_ms, sample_trace_id}.
    """
    if not is_available():
        return {"available": False}

    traces = get_slow_traces(service, lookback_minutes=lookback_minutes, limit=20, exact_service=exact_service)
    if not traces:
        return {"available": True, "service": service, "error": "No traces found"}

    # Jaeger returns complete traces. Restrict each sample to the requested
    # service and its downstream work, even when children arrive out of order.
    ops = {}
    for trace in traces:
        matched = trace.get("matched_service", service)
        children = {}
        pending = []
        for span in trace.get("spans", []):
            if span.get("service") == matched:
                pending.append(span)
            elif span.get("parent_id"):
                children.setdefault(span["parent_id"], []).append(span)
        while pending:
            span = pending.pop()
            pending.extend(children.pop(span.get("span_id"), []))
            key = (span.get("service"), span.get("operation", "unknown"))
            ops.setdefault(key, []).append((span.get("duration_ms", 0), trace.get("trace_id")))

    if not ops:
        return {"available": True, "service": service, "error": "No span data"}

    def p99(samples):
        return sorted(duration for duration, _ in samples)[math.ceil(len(samples) * 0.99) - 1]

    (op_service, op_name), samples = max(ops.items(), key=lambda item: p99(item[1]))
    durations = [duration for duration, _ in samples]

    return {
        "available": True,
        "service": service,
        "bottleneck_service": op_service,
        "bottleneck_operation": op_name,
        "avg_duration_ms": round(sum(durations) / len(durations), 1),
        "p99_ms": round(p99(samples), 1),
        "sample_count": len(durations),
        "sample_trace_id": max(samples, key=lambda sample: sample[0])[1],
    }


def test_connection() -> Dict:
    if not is_available():
        return {
            "available": False,
            "reason": "JAEGER_URL, TEMPO_URL, and OTEL_COLLECTOR_URL are not set",
        }
    backend, url = _backend()
    try:
        if backend == "jaeger":
            status, services = _jaeger_services(url, 10)
            return {
                "available": services is not None, "backend": backend, "backend_name": get_backend_name(),
                "url": url, "status_code": status, "service_count": len(services) if services is not None else None,
            }
        elif backend == "tempo":
            endpoint = f"{url}/ready"
        else:  # otel
            endpoint = f"{url}/v1/traces"  # HEAD check — returns 405 but proves reachability
        resp = requests.get(endpoint, timeout=10)
        return {
            "available": resp.status_code in (200, 204, 405),
            "backend": backend,
            "backend_name": get_backend_name(),
            "url": url,
            "status_code": resp.status_code,
            "service_count": None,
        }
    except Exception as exc:
        return {"available": False, "backend": backend, "backend_name": get_backend_name(), "reason": str(exc)}


# ---------------------------------------------------------------------------
# Normalizers
# ---------------------------------------------------------------------------


def _normalize_jaeger_trace(raw: Dict) -> Dict:
    """Flatten a Jaeger trace into a concise summary dict."""
    if not raw:
        return {}
    spans_raw = raw.get("spans", [])
    processes = raw.get("processes", {})

    # Clock skew may put a child before its parent in the returned batches.
    spans_sorted = sorted(spans_raw, key=lambda s: s.get("startTime", 0))
    first = spans_sorted[0] if spans_sorted else {}
    root = next((s for s in spans_sorted if not s.get("references")), first)
    trace_start_us = int(first.get("startTime", 0) or 0)
    trace_end_us = max(
        (int(s.get("startTime", 0) or 0) + int(s.get("duration", 0) or 0) for s in spans_raw),
        default=trace_start_us,
    )

    total_dur_us = max(int(root.get("duration", 0) or 0), trace_end_us - trace_start_us)

    parent_by_span = {}
    for s in spans_raw:
        span_id = s.get("spanID", "")
        parent_id = ""
        for ref in s.get("references", []) or []:
            if ref.get("refType") in {"CHILD_OF", "FOLLOWS_FROM"}:
                parent_id = ref.get("spanID", "")
                break
        parent_by_span[span_id] = parent_id

    depth_cache: Dict[str, int] = {}

    def span_depth(span_id: str) -> int:
        if not span_id:
            return 0
        if span_id in depth_cache:
            return depth_cache[span_id]
        visited = {span_id}
        parent = parent_by_span.get(span_id)
        while parent and parent not in visited and len(visited) <= 12:
            visited.add(parent)
            parent = parent_by_span.get(parent)
        depth_cache[span_id] = len(visited) - 1
        return depth_cache[span_id]

    spans: List[Dict] = []
    for s in spans_sorted:
        proc_id = s.get("processID", "")
        process = processes.get(proc_id) or {}
        svc_name = process.get("serviceName", proc_id)
        tags_dict = {t["key"]: t["value"] for t in (s.get("tags") or [])}
        process_tags = {t["key"]: t["value"] for t in (process.get("tags") or []) if t.get("key")}
        start_us = int(s.get("startTime", 0) or 0)
        duration_us = int(s.get("duration", 0) or 0)
        span_id = s.get("spanID", "")
        parent_id = parent_by_span.get(span_id, "")
        spans.append(
            {
                "span_id": span_id,
                "parent_id": parent_id,
                "operation": s.get("operationName", ""),
                "service": svc_name,
                "start_time_us": start_us,
                "relative_start_ms": round(max(0, start_us - trace_start_us) / 1000, 2),
                "duration_ms": round(duration_us / 1000, 2),
                "depth": span_depth(span_id),
                "error": str(tags_dict.get("error", False)).lower() == "true",
                "http_status": tags_dict.get("http.status_code"),
                "http_method": tags_dict.get("http.method") or tags_dict.get("http.request.method"),
                "http_url": tags_dict.get("http.url", ""),
                "span_kind": tags_dict.get("span.kind", ""),
                "peer_service": tags_dict.get("peer.service", ""),
                "process_tags": process_tags,
            }
        )

    error_count = sum(span["error"] for span in spans)
    return {
        "trace_id": raw.get("traceID", ""),
        "root_operation": root.get("operationName", ""),
        "root_service": (processes.get(root.get("processID", "")) or {}).get("serviceName", ""),
        "duration_ms": round(total_dur_us / 1000, 2),
        "start_time_us": trace_start_us,
        "span_count": len(spans_raw),
        "error_count": error_count,
        "has_errors": error_count > 0,
        "spans": spans,
        "trace_url": get_trace_url(raw.get("traceID", "")),
        "backend": get_backend_name(),
    }


def _normalize_tempo_trace(raw: Dict) -> Dict:
    """Flatten a Tempo trace summary."""
    if not raw:
        return {}
    dur_ms = 0
    dur_str = raw.get("durationMs") or raw.get("duration", "0ms")
    try:
        dur_ms = float(str(dur_str).replace("ms", "").replace("s", "000"))
    except Exception:
        pass
    return {
        "trace_id": raw.get("traceID", raw.get("traceId", "")),
        "root_operation": raw.get("rootSpanName", raw.get("rootName", "")),
        "root_service": raw.get("rootServiceName", ""),
        "duration_ms": dur_ms,
        "span_count": raw.get("spanSets", [{}])[0].get("matched", 0) if raw.get("spanSets") else 0,
        "has_errors": raw.get("spanSets", [{}])[0].get("spans", [{}])[0].get("attributes", {})
        if raw.get("spanSets")
        else False,
        "spans": [],
        "trace_url": get_trace_url(raw.get("traceID", raw.get("traceId", ""))),
        "backend": get_backend_name(),
    }


# ---------------------------------------------------------------------------
# LLM summary builder
# ---------------------------------------------------------------------------


def build_trace_summary(service: str, lookback_minutes: int = 60) -> str:
    """
    Build a concise text block of tracing data for LLM injection.
    Covers slow traces, error traces, and bottleneck operation.
    """
    if not is_available():
        return "Distributed tracing: JAEGER_URL and TEMPO_URL not configured."

    lines = [f"Distributed Traces for service: {service}  (last {lookback_minutes}min)"]

    # Bottleneck
    bn = find_bottleneck(service, lookback_minutes=lookback_minutes)
    if bn.get("bottleneck_operation"):
        lines.append(
            f"  Bottleneck: {bn['bottleneck_operation']}  "
            f"avg={bn['avg_duration_ms']}ms  P99={bn['p99_ms']}ms  "
            f"(n={bn['sample_count']})"
        )

    # Slowest traces
    slow = get_slow_traces(service, lookback_minutes=lookback_minutes, limit=5)
    if slow:
        lines.append(f"\n  Slowest traces ({len(slow)}):")
        for t in slow:
            err_flag = " [ERROR]" if t.get("has_errors") else ""
            lines.append(
                f"    {t['trace_id'][:16]}  {t['root_operation']}  "
                f"{t['duration_ms']:.0f}ms  spans={t['span_count']}{err_flag}"
            )

    # Error traces
    errors = get_error_traces(service, lookback_minutes=lookback_minutes, limit=5)
    if errors:
        lines.append(f"\n  Error traces ({len(errors)}):")
        for t in errors:
            lines.append(
                f"    {t['trace_id'][:16]}  {t['root_operation']}  {t['duration_ms']:.0f}ms  errors={t['error_count']}"
            )
        # Show spans for worst error trace
        worst = errors[0]
        if worst.get("spans"):
            lines.append("\n  Span breakdown (worst error trace):")
            for sp in worst["spans"][:8]:
                err = " ← ERROR" if sp.get("error") else ""
                status = f" HTTP={sp['http_status']}" if sp.get("http_status") else ""
                lines.append(f"    {sp['service']:<25} {sp['operation']:<35} {sp['duration_ms']:.0f}ms{status}{err}")

    if len(lines) == 1:
        lines.append("  No trace data found in window.")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Kubectl-based fallback — service discovery + synthetic trace generation
# ---------------------------------------------------------------------------


def _kubectl_json(cmd: str) -> Optional[Dict]:
    """Run a kubectl command and return parsed JSON output."""
    return _kubectl_tool.run_json(cmd, timeout=15)


def _k8s_api_fallback():
    """Try to initialise the Kubernetes Python client (in-cluster or kubeconfig)."""
    try:
        from kubernetes import client, config

        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()
        return client.CoreV1Api(), client.AppsV1Api()
    except Exception as exc:
        log.debug("trace_client._k8s_api_fallback: %s", exc)
    return None, None


def kubectl_get_services() -> List[str]:
    """Discover services across all namespaces via kubectl or Python K8s client."""
    skip_ns = {"kube-system", "kube-node-lease", "kube-public", "local-path-storage"}

    data = _kubectl_json("kubectl get services --all-namespaces -o json")
    if data:
        services = []
        for item in data.get("items", []):
            ns = item.get("metadata", {}).get("namespace", "")
            name = item.get("metadata", {}).get("name", "")
            if ns in skip_ns or name == "kubernetes":
                continue
            services.append(f"{ns}/{name}")
        return sorted(services)

    # Fallback: Python kubernetes client
    core, _ = _k8s_api_fallback()
    if core:
        try:
            svc_list = core.list_service_for_all_namespaces()
            services = []
            for svc in svc_list.items:
                ns = svc.metadata.namespace
                name = svc.metadata.name
                if ns in skip_ns or name == "kubernetes":
                    continue
                services.append(f"{ns}/{name}")
            return sorted(services)
        except Exception as exc:
            log.debug("trace_client.kubectl_get_services python-api error: %s", exc)
    return []


def _probe_service(svc_item: Dict) -> Optional[Dict]:
    """Probe a single K8s service endpoint to measure latency."""
    meta = svc_item.get("metadata", {})
    spec = svc_item.get("spec", {})
    ns = meta.get("namespace", "")
    name = meta.get("name", "")
    cluster_ip = spec.get("clusterIP", "")
    ports = spec.get("ports", [])

    if not cluster_ip or cluster_ip == "None" or not ports:
        return None

    port = ports[0].get("port", 80)
    protocol = ports[0].get("protocol", "TCP")
    port_name = ports[0].get("name", "")
    target_port = ports[0].get("targetPort", port)

    # Use kubectl exec to probe from inside the cluster
    probe_url = f"http://{cluster_ip}:{port}/"
    start = time.time()
    try:
        result = subprocess.run(
            [
                "kubectl",
                "run",
                f"probe-{name[:20]}-{int(time.time()) % 10000}",
                "--image=busybox",
                "--restart=Never",
                "--rm",
                "-i",
                "--quiet",
                f"--namespace={ns}",
                "--",
                "wget",
                "--timeout=3",
                "--spider",
                "-q",
                probe_url,
            ],
            capture_output=True,
            text=True,
            timeout=8,
        )
        latency_ms = round((time.time() - start) * 1000, 1)
        reachable = result.returncode == 0
    except Exception:
        latency_ms = round((time.time() - start) * 1000, 1)
        reachable = False

    return {
        "service": f"{ns}/{name}",
        "namespace": ns,
        "name": name,
        "cluster_ip": cluster_ip,
        "port": port,
        "port_name": port_name,
        "target_port": target_port,
        "protocol": protocol,
        "latency_ms": latency_ms,
        "reachable": reachable,
    }


def kubectl_discover_topology() -> List[Dict]:
    """
    Discover service-to-service relationships using K8s endpoints, services,
    and pod labels. Returns a list of service info with endpoint details.
    Tries kubectl subprocess first, then Python Kubernetes API.
    """
    skip_ns = {"kube-system", "kube-node-lease", "kube-public", "local-path-storage"}

    svc_data = _kubectl_json("kubectl get services --all-namespaces -o json")
    ep_data = _kubectl_json("kubectl get endpoints --all-namespaces -o json")

    # If kubectl failed, try Python API
    if not svc_data:
        core, _ = _k8s_api_fallback()
        if not core:
            return []
        try:
            svc_list = core.list_service_for_all_namespaces()
            svc_data = {"items": []}
            for svc in svc_list.items:
                ports = []
                for p in svc.spec.ports or []:
                    ports.append(
                        {
                            "port": p.port,
                            "name": p.name or "",
                            "protocol": p.protocol or "TCP",
                            "targetPort": p.target_port,
                        }
                    )
                svc_data["items"].append(
                    {
                        "metadata": {"namespace": svc.metadata.namespace, "name": svc.metadata.name},
                        "spec": {
                            "type": svc.spec.type or "ClusterIP",
                            "clusterIP": svc.spec.cluster_ip or "",
                            "ports": ports,
                            "selector": svc.spec.selector or {},
                        },
                    }
                )
        except Exception as exc:
            log.debug("trace_client.kubectl_discover_topology svc python-api error: %s", exc)
            return []
        try:
            ep_list = core.list_endpoints_for_all_namespaces()
            ep_data = {"items": []}
            for ep in ep_list.items:
                subsets = []
                for ss in ep.subsets or []:
                    addrs = []
                    for addr in ss.addresses or []:
                        target_ref = addr.target_ref
                        addrs.append(
                            {
                                "ip": addr.ip or "",
                                "targetRef": {
                                    "name": target_ref.name if target_ref else "",
                                    "kind": target_ref.kind if target_ref else "",
                                },
                            }
                        )
                    subsets.append({"addresses": addrs})
                ep_data["items"].append(
                    {
                        "metadata": {"namespace": ep.metadata.namespace, "name": ep.metadata.name},
                        "subsets": subsets,
                    }
                )
        except Exception as exc:
            log.debug("trace_client.kubectl_discover_topology ep python-api error: %s", exc)
            ep_data = {"items": []}

    ep_map = {}
    if ep_data:
        for ep in ep_data.get("items", []):
            key = f"{ep['metadata']['namespace']}/{ep['metadata']['name']}"
            subsets = ep.get("subsets", [])
            addrs = []
            for ss in subsets:
                for addr in ss.get("addresses", []):
                    target = addr.get("targetRef", {})
                    addrs.append(
                        {
                            "ip": addr.get("ip", ""),
                            "pod": target.get("name", ""),
                            "kind": target.get("kind", ""),
                        }
                    )
            ep_map[key] = addrs

    results = []
    for item in svc_data.get("items", []):
        ns = item["metadata"].get("namespace", "")
        name = item["metadata"].get("name", "")
        if ns in skip_ns or name == "kubernetes":
            continue

        spec = item.get("spec", {})
        svc_key = f"{ns}/{name}"
        ports = spec.get("ports", [])
        endpoints = ep_map.get(svc_key, [])

        results.append(
            {
                "service": svc_key,
                "namespace": ns,
                "name": name,
                "type": spec.get("type", "ClusterIP"),
                "cluster_ip": spec.get("clusterIP", ""),
                "ports": [
                    {
                        "port": p.get("port"),
                        "name": p.get("name", ""),
                        "protocol": p.get("protocol", "TCP"),
                        "targetPort": p.get("targetPort"),
                    }
                    for p in ports
                ],
                "selector": spec.get("selector", {}),
                "endpoints": endpoints,
                "pod_count": len(endpoints),
            }
        )

    return results


def kubectl_build_traces(namespace: str = "") -> List[Dict]:
    """
    Build a Service-Map view of the cluster:

    - Service topology comes from kubectl (services, endpoints, pod backing,
      recent events, pod phase/restarts).
    - When a tracing backend (Tempo/Jaeger/OTEL) is reachable, real per-service
      metrics (span_count, p95/p99/max latency, error_count) and the latest
      trace IDs are overlaid on top of the kubectl topology so the UI shows
      genuine tracing data instead of pod-derived estimates.
    - When no backend is reachable, falls back to the original synthetic
      latency/error estimates so the page still renders.
    """
    topology = kubectl_discover_topology()

    # Pull real per-service trace metrics if any backend is configured.
    backend_metrics: Dict[str, Dict] = {}
    backend_source: str = "kubectl"
    try:
        if is_available():
            backend_metrics = aggregate_traces_by_service(lookback_minutes=60, limit=200) or {}
            if backend_metrics:
                backend_source = get_backend_name().lower() or "tracing"
    except Exception as exc:
        log.debug("kubectl_build_traces: backend aggregate skipped: %s", exc)
        backend_metrics = {}
    # Resolve bare names against the complete inventory before narrowing the view.
    service_scopes = {}
    for svc in topology:
        service_scopes.setdefault(svc["name"], set()).add(svc["namespace"])
    if namespace:
        topology = [s for s in topology if s["namespace"] == namespace]

    # Get events for context
    ev_cmd = "kubectl get events --all-namespaces -o json"
    if namespace:
        ev_cmd = f"kubectl get events -n {namespace} -o json"
    events_data = _kubectl_json(ev_cmd)
    events = events_data.get("items", []) if events_data else []

    # Get pods for restart/readiness info
    pod_cmd = "kubectl get pods --all-namespaces -o json"
    if namespace:
        pod_cmd = f"kubectl get pods -n {namespace} -o json"
    pods_data = _kubectl_json(pod_cmd)
    pods = pods_data.get("items", []) if pods_data else []

    # If kubectl didn't return pods/events, try Python API
    if not pods:
        core, _ = _k8s_api_fallback()
        if core:
            try:
                if namespace:
                    pod_list = core.list_namespaced_pod(namespace)
                else:
                    pod_list = core.list_pod_for_all_namespaces()
                for p in pod_list.items:
                    containers = []
                    for cs in p.status.container_statuses or []:
                        containers.append(
                            {
                                "restartCount": cs.restart_count or 0,
                                "ready": cs.ready or False,
                            }
                        )
                    pods.append(
                        {
                            "metadata": {"name": p.metadata.name, "namespace": p.metadata.namespace},
                            "status": {"phase": p.status.phase or "Unknown", "containerStatuses": containers},
                        }
                    )
            except Exception as exc:
                log.debug("trace_client pods python-api error: %s", exc)
            try:
                if namespace:
                    ev_list = core.list_namespaced_event(namespace)
                else:
                    ev_list = core.list_event_for_all_namespaces()
                for ev in ev_list.items:
                    obj = ev.involved_object
                    events.append(
                        {
                            "type": ev.type or "Normal",
                            "reason": ev.reason or "",
                            "message": ev.message or "",
                            "involvedObject": {
                                "namespace": obj.namespace or "" if obj else "",
                                "name": obj.name or "" if obj else "",
                            },
                        }
                    )
            except Exception as exc:
                log.debug("trace_client events python-api error: %s", exc)

    # Map events by involved object
    event_map: Dict[str, List[Dict]] = {}
    for ev in events:
        obj = ev.get("involvedObject", {})
        key = f"{obj.get('namespace', '')}/{obj.get('name', '')}"
        event_map.setdefault(key, []).append(ev)

    # Map pods by label selector
    pod_info: Dict[str, Dict] = {}
    for p in pods:
        pname = p["metadata"].get("name", "")
        pns = p["metadata"].get("namespace", "")
        containers = p.get("status", {}).get("containerStatuses", [])
        restarts = sum(c.get("restartCount", 0) for c in containers)
        ready = all(c.get("ready", False) for c in containers) if containers else False
        phase = p.get("status", {}).get("phase", "Unknown")
        pod_info[f"{pns}/{pname}"] = {
            "name": pname,
            "namespace": pns,
            "restarts": restarts,
            "ready": ready,
            "phase": phase,
        }

    traces = []
    now_iso = datetime.now(timezone.utc).isoformat()

    for svc in topology:
        svc_name = svc["service"]
        svc_ns = svc["namespace"]

        # Build spans from endpoints (each backing pod = a span)
        spans = []
        total_errors = 0
        max_latency = 0

        for ep in svc.get("endpoints", []):
            pod_key = f"{svc_ns}/{ep.get('pod', '')}"
            pi = pod_info.get(pod_key, {})
            restarts = pi.get("restarts", 0)
            ready = pi.get("ready", True)
            phase = pi.get("phase", "Running")

            # Simulate latency from restarts and readiness
            est_latency = 5 + (restarts * 50)
            if not ready:
                est_latency += 500
            if phase != "Running":
                est_latency += 1000

            has_error = not ready or restarts > 3 or phase not in ("Running", "Succeeded")
            if has_error:
                total_errors += 1

            spans.append(
                {
                    "operation": f"pod/{ep.get('pod', 'unknown')}",
                    "service": svc["name"],
                    "duration_ms": round(est_latency, 1),
                    "error": has_error,
                    "http_status": None,
                    "http_url": f"{svc['cluster_ip']}:{svc['ports'][0]['port']}" if svc.get("ports") else "",
                    "pod": ep.get("pod", ""),
                    "ip": ep.get("ip", ""),
                    "restarts": restarts,
                    "ready": ready,
                    "phase": phase,
                }
            )
            max_latency = max(max_latency, est_latency)

        # Add event-based spans
        svc_events = event_map.get(svc_name, [])
        for pod_ep in svc.get("endpoints", []):
            pod_events = event_map.get(f"{svc_ns}/{pod_ep.get('pod', '')}", [])
            for ev in pod_events[-3:]:  # last 3 events per pod
                ev_type = ev.get("type", "Normal")
                reason = ev.get("reason", "")
                msg = ev.get("message", "")[:100]
                is_err = ev_type == "Warning"
                if is_err:
                    total_errors += 1
                spans.append(
                    {
                        "operation": f"event/{reason}",
                        "service": svc["name"],
                        "duration_ms": 0,
                        "error": is_err,
                        "http_status": None,
                        "http_url": "",
                        "event_type": ev_type,
                        "event_reason": reason,
                        "event_message": msg,
                    }
                )

        fq_name = f"{svc['name']}.{svc_ns}"
        keys = [svc_name, fq_name, f"{fq_name}.svc", f"{fq_name}.svc.cluster.local"]
        if len(service_scopes[svc["name"]]) == 1:
            keys.append(svc["name"])
        real = next((backend_metrics[key] for key in keys if key in backend_metrics), {})

        if real:
            # Real trace data wins over the synthetic estimates.
            trace_source = backend_source
            duration_ms = real.get("max_duration_ms", round(max_latency, 1))
            span_count = real.get("span_count", len(spans))
            error_count = real.get("error_count", total_errors)
            recent_ids = real.get("recent_trace_ids", []) or []
            head_id = recent_ids[0]["trace_id"] if recent_ids else ""
            trace_id = head_id or hashlib.md5(f"{svc_name}-{now_iso[:13]}".encode()).hexdigest()
        else:
            # No backend match — keep kubectl-synthetic shape for backward compat.
            trace_source = "kubectl"
            duration_ms = round(max_latency, 1)
            span_count = len(spans)
            error_count = total_errors
            recent_ids = []
            trace_id = hashlib.md5(f"{svc_name}-{now_iso[:13]}".encode()).hexdigest()

        trace = {
            "trace_id": trace_id,
            "root_operation": f"svc/{svc['name']}",
            "root_service": svc_name,
            "duration_ms": duration_ms,
            "span_count": span_count,
            "error_count": error_count,
            "has_errors": error_count > 0,
            "spans": spans,
            "source": trace_source,
            "service_type": svc.get("type", "ClusterIP"),
            "pod_count": svc.get("pod_count", 0),
            "cluster_ip": svc.get("cluster_ip", ""),
            "ports": svc.get("ports", []),
            # Real-trace-only fields (empty list when backend unavailable).
            "recent_trace_ids": recent_ids,
            "p95_ms": real.get("p95_ms", 0) if real else 0,
            "p99_ms": real.get("p99_ms", 0) if real else 0,
            "trace_count": real.get("total_traces", 0) if real else 0,
        }
        traces.append(trace)

    # Sort: errors first, then by latency descending
    traces.sort(key=lambda t: (-t["error_count"], -t["duration_ms"]))
    return traces


def kubectl_find_bottleneck(service: str = "") -> Dict:
    """Find the slowest service/operation from kubectl-derived traces."""
    traces = kubectl_build_traces()
    if service:
        traces = [t for t in traces if service in t["root_service"]]
    if not traces:
        return {"available": True, "source": "kubectl", "error": "No services found"}

    # Find span with highest latency
    worst_span = None
    worst_trace = None
    for t in traces:
        for s in t.get("spans", []):
            if not worst_span or s.get("duration_ms", 0) > worst_span.get("duration_ms", 0):
                worst_span = s
                worst_trace = t

    if not worst_span:
        return {"available": True, "source": "kubectl", "error": "No span data"}

    all_durations = [s["duration_ms"] for t in traces for s in t.get("spans", []) if s.get("duration_ms", 0) > 0]
    all_durations.sort()

    return {
        "available": True,
        "source": "kubectl",
        "service": worst_trace["root_service"],
        "bottleneck_operation": worst_span.get("operation", "unknown"),
        "avg_duration_ms": round(sum(all_durations) / len(all_durations), 1) if all_durations else 0,
        "p99_ms": round(all_durations[int(len(all_durations) * 0.99)], 1)
        if len(all_durations) > 1
        else (all_durations[0] if all_durations else 0),
        "sample_count": len(all_durations),
    }
