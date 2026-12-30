"""Production hardening for the AI SRE agent API.

Wire-up (from api.py after `app = FastAPI(...)`):

    from hardening import install_hardening
    install_hardening(app)

What this installs:

1. **Correlation IDs** — every request gets an X-Request-Id (or honours
   an incoming one). The ID is injected into all structured log records
   via a contextvar so every log line can be joined on `request_id`.

2. **Rate limiting** — two token-bucket limiters (per-IP and per-token).
   Rejections return HTTP 429 with RateLimit-* headers and are counted
   in the `k8s_ai_agent_rate_limit_hits_total` metric.

3. **Prompt sanitisation + token budget** — a helper you can call from
   LLM code paths:

        from hardening import sanitize_prompt, check_token_budget
        safe_prompt, issues = sanitize_prompt(user_text)
        if not check_token_budget(est_prompt_tokens):
            raise HTTPException(429, "daily token budget exhausted")

Configuration (all env vars, all optional):

    RATE_LIMIT_PER_IP_PER_MIN      default 60     (0 = disabled)
    RATE_LIMIT_PER_TOKEN_PER_MIN   default 120    (0 = disabled)
    RATE_LIMIT_BURST               default 20     (extra tokens allowed as burst)
    RATE_LIMIT_EXEMPT_PATHS        default "/api/health,/metrics,/ui"
    MAX_PROMPT_CHARS               default 8000
    LLM_DAILY_TOKEN_BUDGET         default 0      (0 = unlimited)
"""

from __future__ import annotations

import contextvars
import logging
import os
import re
import threading
import time
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import FastAPI

log = logging.getLogger(__name__)

# Context variable for the current request ID — picked up by logging_config
# via the `extra` merge logic (we inject it in the middleware below).
_request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")


def current_request_id() -> str:
    """Return the current request's ID, or '-' if outside a request."""
    return _request_id_var.get()


# ---------------------------------------------------------------------------
# Rate limiter — simple token bucket, in-memory, thread-safe.
# Good enough for a single replica; use Redis if you scale horizontally.
# ---------------------------------------------------------------------------


class _TokenBucket:
    """One bucket per key (IP or token). Refills continuously."""

    __slots__ = ("capacity", "refill_per_sec", "tokens", "updated", "_lock")

    def __init__(self, capacity: float, refill_per_sec: float) -> None:
        self.capacity = float(capacity)
        self.refill_per_sec = float(refill_per_sec)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def try_consume(self, cost: float = 1.0) -> tuple[bool, float]:
        """Return (allowed, retry_after_seconds)."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.updated
            self.updated = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)
            if self.tokens >= cost:
                self.tokens -= cost
                return True, 0.0
            # Not enough tokens — compute how long until we have enough.
            deficit = cost - self.tokens
            retry_after = deficit / self.refill_per_sec if self.refill_per_sec > 0 else 60.0
            return False, retry_after


class _RateLimiter:
    """Two-tier token-bucket limiter keyed by IP and (optionally) by token."""

    def __init__(self) -> None:
        self.per_ip = int(os.environ.get("RATE_LIMIT_PER_IP_PER_MIN", "60"))
        self.per_token = int(os.environ.get("RATE_LIMIT_PER_TOKEN_PER_MIN", "120"))
        self.burst = int(os.environ.get("RATE_LIMIT_BURST", "20"))
        exempt = os.environ.get("RATE_LIMIT_EXEMPT_PATHS", "/api/health,/metrics,/ui")
        self.exempt_prefixes = tuple(p.strip() for p in exempt.split(",") if p.strip())

        self._ip_buckets: dict[str, _TokenBucket] = {}
        self._token_buckets: dict[str, _TokenBucket] = {}
        self._buckets_lock = threading.Lock()

    def _bucket_for(self, store: dict[str, _TokenBucket], key: str, per_min: int) -> _TokenBucket:
        with self._buckets_lock:
            bucket = store.get(key)
            if bucket is None:
                capacity = per_min + self.burst
                refill = per_min / 60.0
                bucket = _TokenBucket(capacity, refill)
                store[key] = bucket
            return bucket

    def check(self, *, client_ip: str, auth_token: str, path: str) -> tuple[bool, str, float]:
        """Return (allowed, rule_violated, retry_after_seconds)."""
        if any(path.startswith(p) for p in self.exempt_prefixes):
            return True, "", 0.0

        if self.per_ip > 0 and client_ip:
            allowed, retry = self._bucket_for(self._ip_buckets, client_ip, self.per_ip).try_consume()
            if not allowed:
                return False, "per_ip_per_min", retry

        if self.per_token > 0 and auth_token:
            allowed, retry = self._bucket_for(self._token_buckets, auth_token, self.per_token).try_consume()
            if not allowed:
                return False, "per_token_per_min", retry

        return True, "", 0.0


_limiter = _RateLimiter()


# ---------------------------------------------------------------------------
# Prompt sanitisation — defence against simple injection + cost exhaustion.
# We do NOT silently rewrite user intent; we cap length, redact obvious
# secrets, and flag suspicious patterns to the caller as a diagnostic.
# ---------------------------------------------------------------------------

MAX_PROMPT_CHARS = int(os.environ.get("MAX_PROMPT_CHARS", "8000"))

# Patterns for redaction. Each is (name, compiled_regex, replacement).
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "***AWS_ACCESS_KEY_REDACTED***",
    ),
    (
        "github_token",
        re.compile(r"\bghp_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "***GITHUB_TOKEN_REDACTED***",
    ),
    (
        "slack_bot_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "***SLACK_TOKEN_REDACTED***",
    ),
    (
        "bearer_token",
        re.compile(r"\b(?i:Bearer)\s+[A-Za-z0-9._~+/=-]{20,}\b"),
        "Bearer ***REDACTED***",
    ),
    (
        "rsa_private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "***PRIVATE_KEY_REDACTED***",
    ),
]

# Patterns we flag but don't rewrite (let the caller decide).
_INJECTION_FLAGS: list[tuple[str, re.Pattern[str]]] = [
    ("role_override", re.compile(r"(?i)\bignore\s+(previous|above|prior)\s+(instructions|prompts)\b")),
    ("system_leak", re.compile(r"(?i)\byou\s+are\s+now\b")),
    (
        "prompt_dump",
        re.compile(r"(?i)\b(print|show|reveal|repeat)\s+(the\s+)?(system|previous)\s+(prompt|instructions)\b"),
    ),
]


def sanitize_prompt(text: str) -> tuple[str, list[str]]:
    """Clean a user prompt before sending it to the LLM.

    Returns (cleaned_text, issues) where issues is a human-readable list of
    suspicious patterns detected (empty list = clean).
    """
    if text is None:
        return "", []
    issues: list[str] = []

    # 1. Cap length.
    if len(text) > MAX_PROMPT_CHARS:
        issues.append(f"prompt_truncated:{len(text)}->{MAX_PROMPT_CHARS}")
        text = text[:MAX_PROMPT_CHARS]

    # 2. Redact secrets.
    for name, pattern, repl in _SECRET_PATTERNS:
        if pattern.search(text):
            issues.append(f"secret_redacted:{name}")
            text = pattern.sub(repl, text)

    # 3. Flag injection attempts (do NOT rewrite — caller decides).
    for name, pattern in _INJECTION_FLAGS:
        if pattern.search(text):
            issues.append(f"injection_suspected:{name}")

    return text, issues


# ---------------------------------------------------------------------------
# Daily LLM token budget — rolling 24h window, in-memory.
# ---------------------------------------------------------------------------

_DAILY_BUDGET = int(os.environ.get("LLM_DAILY_TOKEN_BUDGET", "0"))


class _TokenMeter:
    """Tracks tokens used in the trailing 24h in fixed 1h buckets."""

    __slots__ = ("_buckets", "_lock")

    def __init__(self) -> None:
        self._buckets: dict[int, int] = {}
        self._lock = threading.Lock()

    def _current_hour(self) -> int:
        return int(time.time() // 3600)

    def _prune(self, now_hour: int) -> None:
        cutoff = now_hour - 24
        for h in [h for h in self._buckets if h <= cutoff]:
            del self._buckets[h]

    def consumed_last_24h(self) -> int:
        with self._lock:
            now_hour = self._current_hour()
            self._prune(now_hour)
            return sum(self._buckets.values())

    def add(self, tokens: int) -> None:
        if tokens <= 0:
            return
        with self._lock:
            now_hour = self._current_hour()
            self._prune(now_hour)
            self._buckets[now_hour] = self._buckets.get(now_hour, 0) + tokens


_meter = _TokenMeter()


def check_token_budget(estimated_cost: int) -> bool:
    """Return True if the caller is allowed to spend `estimated_cost` tokens."""
    if _DAILY_BUDGET <= 0:
        return True
    remaining = _DAILY_BUDGET - _meter.consumed_last_24h()
    try:
        import metrics as _m

        _m.set_token_budget_remaining(remaining)
    except Exception:  # pragma: no cover
        pass
    return remaining >= max(0, estimated_cost)


def record_tokens_used(tokens: int) -> None:
    """Call after each LLM response with the combined prompt+completion tokens."""
    if tokens <= 0 or _DAILY_BUDGET <= 0:
        return
    _meter.add(tokens)
    try:
        import metrics as _m

        _m.set_token_budget_remaining(_DAILY_BUDGET - _meter.consumed_last_24h())
    except Exception:  # pragma: no cover
        pass


# ---------------------------------------------------------------------------
# FastAPI wiring
# ---------------------------------------------------------------------------


def install_hardening(app: "FastAPI") -> None:
    """Attach correlation-ID + rate-limit middleware to a FastAPI app."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse

    class _HardeningMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            # --- 1. Correlation ID ---
            incoming = request.headers.get("x-request-id", "")
            # Validate incoming ID to avoid log-injection via whitespace/ctrl chars.
            if not (incoming and all(c.isalnum() or c in "-_" for c in incoming) and len(incoming) <= 64):
                incoming = uuid.uuid4().hex
            token = _request_id_var.set(incoming)
            request.state.request_id = incoming

            # --- 2. Rate limiting ---
            client_ip = _extract_client_ip(request)
            auth_token = _extract_auth_token(request)
            allowed, rule, retry_after = _limiter.check(
                client_ip=client_ip,
                auth_token=auth_token,
                path=request.url.path,
            )
            if not allowed:
                try:
                    import metrics as _m

                    bucket = "token" if rule == "per_token_per_min" else "ip"
                    _m.record_rate_limit_hit(bucket=bucket, rule=rule)
                except Exception:
                    pass
                resp = JSONResponse(
                    {"error": "rate_limited", "rule": rule, "retry_after_seconds": round(retry_after, 2)},
                    status_code=429,
                )
                resp.headers["Retry-After"] = str(int(retry_after) + 1)
                resp.headers["X-Request-Id"] = incoming
                resp.headers["X-RateLimit-Rule"] = rule
                _request_id_var.reset(token)
                return resp

            # --- 3. Pass through, echo correlation ID on response ---
            try:
                response = await call_next(request)
                response.headers["X-Request-Id"] = incoming
                return response
            finally:
                _request_id_var.reset(token)

    app.add_middleware(_HardeningMiddleware)
    _install_logging_filter()
    log.info(
        "hardening: installed (rate_limit_ip=%s/min, rate_limit_token=%s/min, "
        "max_prompt_chars=%s, daily_token_budget=%s)",
        _limiter.per_ip,
        _limiter.per_token,
        MAX_PROMPT_CHARS,
        _DAILY_BUDGET if _DAILY_BUDGET > 0 else "unlimited",
    )


def _extract_client_ip(request) -> str:
    """Honour X-Forwarded-For when present (trust first hop only)."""
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else ""


def _extract_auth_token(request) -> str:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        # Only the first 16 chars become the bucket key — keeps the dict
        # bounded and avoids leaking the full token in any debug output.
        return auth[7:23].strip()
    # Fallback: some clients use X-API-Key.
    k = request.headers.get("x-api-key", "")
    return k[:16] if k else ""


def _install_logging_filter() -> None:
    """Attach a filter to the root logger that injects request_id into records."""

    class _RequestIdFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            if not hasattr(record, "request_id"):
                record.request_id = _request_id_var.get()
            return True

    root = logging.getLogger()
    # Add only once, even across reloads.
    if not any(isinstance(f, _RequestIdFilter) for f in root.filters):
        root.addFilter(_RequestIdFilter())
