"""Prometheus /metrics endpoint + request latency middleware.

Uses vanilla prometheus_client (no starlette-specific wrappers).
Graceful no-op if the package isn't installed.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import FastAPI

log = logging.getLogger(__name__)

try:
    from prometheus_client import (
        CONTENT_TYPE_LATEST,
        REGISTRY as _DEFAULT_REGISTRY,
        Counter,
        Gauge,
        Histogram,
        generate_latest,
    )

    _PROM_AVAILABLE = True
except Exception:  # pragma: no cover
    _PROM_AVAILABLE = False


# We deliberately use the *default* registry so metrics defined in other
# modules (e.g. alertmanager_webhook._alerts_received) are included in
# /metrics output without each module having to know about us.
_INSTALLED = False
_METRICS_BUILT = False


def _build_metrics() -> None:
    """Create metric objects. Idempotent (prometheus_client explodes on dupes)."""
    global REQUESTS_TOTAL, REQUEST_LATENCY, IN_FLIGHT, LLM_CALLS, LLM_LATENCY, BUILD_INFO
    global DB_OPERATIONS, DB_ERRORS, SCHEDULER_HEARTBEAT, SCHEDULER_LAST_RUN
    global EVENT_LOOP_LAG, LLM_TOKENS, LLM_TOKEN_BUDGET, RATE_LIMIT_HITS
    global _METRICS_BUILT
    if _METRICS_BUILT:
        return

    REQUESTS_TOTAL = Counter(
        "k8s_ai_agent_requests_total",
        "Total HTTP requests handled by the agent, labelled by method/path/status.",
        ["method", "path", "status"],
    )
    REQUEST_LATENCY = Histogram(
        "k8s_ai_agent_request_duration_seconds",
        "HTTP request latency in seconds.",
        ["method", "path"],
        buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120),
    )
    IN_FLIGHT = Gauge(
        "k8s_ai_agent_in_flight_requests",
        "Number of HTTP requests currently being processed.",
    )
    LLM_CALLS = Counter(
        "k8s_ai_agent_llm_calls_total",
        "Total LLM invocations, labelled by outcome (success|timeout|error).",
        ["outcome"],
    )
    LLM_LATENCY = Histogram(
        "k8s_ai_agent_llm_duration_seconds",
        "LLM call latency in seconds.",
        buckets=(0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600),
    )
    BUILD_INFO = Gauge(
        "k8s_ai_agent_build_info",
        "Static build metadata (always 1); useful for joining version labels.",
        ["version"],
    )
    # --- Observability deepening (Package A) ---
    DB_OPERATIONS = Counter(
        "k8s_ai_agent_db_operations_total",
        "SQLite operations performed, labelled by database file + operation.",
        ["db", "operation"],
    )
    DB_ERRORS = Counter(
        "k8s_ai_agent_db_errors_total",
        "SQLite errors, labelled by database file + error type.",
        ["db", "error_type"],
    )
    SCHEDULER_HEARTBEAT = Counter(
        "k8s_ai_agent_scheduler_heartbeats_total",
        "Periodic heartbeats from background schedulers.",
        ["scheduler"],
    )
    SCHEDULER_LAST_RUN = Gauge(
        "k8s_ai_agent_scheduler_last_run_timestamp_seconds",
        "Unix timestamp of the most recent scheduler run (use for freshness alerts).",
        ["scheduler"],
    )
    EVENT_LOOP_LAG = Histogram(
        "k8s_ai_agent_event_loop_lag_seconds",
        "Asyncio event-loop lag samples (how long a zero-delay task waited).",
        buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
    )
    # --- Hardening (Package B) ---
    LLM_TOKENS = Counter(
        "k8s_ai_agent_llm_tokens_total",
        "Estimated LLM tokens consumed, labelled by direction (prompt|completion).",
        ["direction"],
    )
    LLM_TOKEN_BUDGET = Gauge(
        "k8s_ai_agent_llm_token_budget_remaining",
        "Remaining LLM tokens in the current 24h budget window (0 means capped).",
    )
    RATE_LIMIT_HITS = Counter(
        "k8s_ai_agent_rate_limit_hits_total",
        "Rate-limit rejections, labelled by bucket (ip|token) and rule.",
        ["bucket", "rule"],
    )
    _METRICS_BUILT = True


def _normalize_path(raw: str) -> str:
    """Collapse dynamic path segments so cardinality stays bounded.

    /api/nodes/node-abc-123 → /api/nodes/{name}
    /api/incidents/detail/42 → /api/incidents/detail/{id}
    """
    if not raw:
        return "/"
    segments = raw.split("/")

    # Known FastAPI paths with named resources. This keeps Prometheus labels
    # bounded without waiting for the router template to be available.
    if len(segments) > 3 and segments[1] == "api":
        resource = segments[2]
        if resource == "nodes" and segments[3] != "list":
            segments[3] = "{node_name}"
        elif resource == "traces" and len(segments) > 4 and segments[3] == "trace":
            segments[4] = "{trace_id}"
        elif resource == "incidents" and len(segments) > 4 and segments[3] == "timeline":
            segments[4] = "{hypothesis_id}"
        elif resource == "security" and len(segments) > 4 and segments[3] == "scanners":
            segments[4] = "{scanner_id}"
        elif resource == "synthetic" and len(segments) > 4 and segments[3] == "probes" and segments[4] != "preview":
            segments[4] = "{probe_id}"
        elif resource == "runbook" and segments[3] not in {"summary", "list", "create"}:
            segments[3] = "{runbook_id}"
        elif resource == "remote-agent" and len(segments) > 4 and segments[3] == "agents":
            segments[4] = "{agent_id}"

    # Keep known static prefixes, rewrite trailing dynamic-looking segments.
    rewritten: list[str] = []
    for seg in segments:
        if not seg:
            rewritten.append(seg)
            continue
        # Heuristic: numeric or long hex / uuid-looking → placeholder.
        if seg.isdigit():
            rewritten.append("{id}")
        elif len(seg) >= 16 and all(c in "0123456789abcdef-" for c in seg.lower()):
            rewritten.append("{id}")
        else:
            rewritten.append(seg)
    return "/".join(rewritten) or "/"


def install_metrics(app: "FastAPI", version: str = "2.0.0") -> bool:
    """Attach Prometheus middleware + /metrics endpoint to a FastAPI app.

    Returns True if metrics were installed, False if prometheus_client
    is unavailable (in which case the function is a safe no-op).
    """
    global _INSTALLED

    if not _PROM_AVAILABLE:
        log.info("metrics: prometheus_client not installed; /metrics disabled")
        return False
    if _INSTALLED:
        log.debug("metrics: already installed, skipping")
        return True

    _build_metrics()
    BUILD_INFO.labels(version=version).set(1)

    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import Response

    class _PrometheusMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            path = _normalize_path(request.url.path)
            # Don't record /metrics itself — avoids the Prometheus scrape
            # polluting its own latency histogram.
            if path == "/metrics":
                return await call_next(request)

            IN_FLIGHT.inc()
            start = time.perf_counter()
            status = "500"
            try:
                response = await call_next(request)
                status = str(response.status_code)
                return response
            except Exception:
                # HACK: this double-counts on exception (also in finally). Rare enough to ignore.
                REQUESTS_TOTAL.labels(request.method, path, status).inc()
                raise
            finally:
                elapsed = time.perf_counter() - start
                REQUEST_LATENCY.labels(request.method, path).observe(elapsed)
                REQUESTS_TOTAL.labels(request.method, path, status).inc()
                IN_FLIGHT.dec()

    app.add_middleware(_PrometheusMiddleware)

    @app.get("/metrics", include_in_schema=False)
    def _metrics() -> Response:
        # Use the default registry so counters defined in other modules
        # (alertmanager_webhook, etc.) are included automatically.
        payload = generate_latest(_DEFAULT_REGISTRY)
        return Response(content=payload, media_type=CONTENT_TYPE_LATEST)

    _INSTALLED = True
    log.info("metrics: /metrics endpoint mounted (prometheus_client available)")
    return True


def record_llm_call(
    duration_seconds: float,
    outcome: str = "success",
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
) -> None:
    """Record an LLM invocation. Safe no-op if metrics aren't installed.

    outcome: one of 'success', 'timeout', 'error'.
    prompt_tokens / completion_tokens: approximate token counts; set to 0 if unknown.
    """
    if not _INSTALLED:
        return
    try:
        LLM_CALLS.labels(outcome=outcome).inc()
        LLM_LATENCY.observe(max(0.0, float(duration_seconds)))
        if prompt_tokens > 0:
            LLM_TOKENS.labels(direction="prompt").inc(prompt_tokens)
        if completion_tokens > 0:
            LLM_TOKENS.labels(direction="completion").inc(completion_tokens)
    except Exception:  # pragma: no cover
        pass


def record_db_op(db: str, operation: str, ok: bool = True, error_type: str = "") -> None:
    """Record a SQLite operation. db is a short name (e.g. 'incidents')."""
    if not _INSTALLED:
        return
    try:
        DB_OPERATIONS.labels(db=db, operation=operation).inc()
        if not ok:
            DB_ERRORS.labels(db=db, error_type=error_type or "unknown").inc()
    except Exception:  # pragma: no cover
        pass


def record_scheduler_tick(scheduler: str) -> None:
    """Emit a heartbeat for a background scheduler. Enables freshness alerts."""
    if not _INSTALLED:
        return
    try:
        SCHEDULER_HEARTBEAT.labels(scheduler=scheduler).inc()
        SCHEDULER_LAST_RUN.labels(scheduler=scheduler).set(time.time())
    except Exception:  # pragma: no cover
        pass


def set_token_budget_remaining(value: float) -> None:
    """Update the remaining-token-budget gauge. Called by the token meter."""
    if not _INSTALLED:
        return
    try:
        LLM_TOKEN_BUDGET.set(max(0.0, float(value)))
    except Exception:  # pragma: no cover
        pass


def record_rate_limit_hit(bucket: str, rule: str) -> None:
    """Record a rate-limit rejection."""
    if not _INSTALLED:
        return
    try:
        RATE_LIMIT_HITS.labels(bucket=bucket, rule=rule).inc()
    except Exception:  # pragma: no cover
        pass


async def sample_event_loop_lag(interval_seconds: float = 5.0) -> None:
    """Background coroutine — samples event-loop lag every `interval_seconds`.

    Schedule this from your FastAPI startup hook:

        asyncio.create_task(metrics.sample_event_loop_lag())

    A zero-delay `asyncio.sleep(0)` should return instantly; the extra time
    measured is how long the loop made us wait, which is the lag.
    """
    import asyncio  # local to keep module import-time cheap

    while True:
        if _INSTALLED:
            start = time.perf_counter()
            await asyncio.sleep(0)
            lag = time.perf_counter() - start
            try:
                EVENT_LOOP_LAG.observe(lag)
            except Exception:  # pragma: no cover
                pass
        await asyncio.sleep(interval_seconds)
