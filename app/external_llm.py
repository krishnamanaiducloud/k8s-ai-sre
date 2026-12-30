"""Optional external LLM adapters.

External LLMs are disabled by default. The deterministic RCA path and Ollama
remain the default product behavior; this module only supplies narrative polish
when explicitly enabled by configuration.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests


_TRUE_VALUES = {"1", "true", "yes", "on", "y"}
_DEFAULT_PROVIDER = "openai-compatible"
_DEFAULT_TIMEOUT = 45
_DEFAULT_MAX_TOKENS = 768
_DEFAULT_TEMPERATURE = 0.0

_session = requests.Session()
_session.headers.update({"Content-Type": "application/json"})


@dataclass(frozen=True)
class ExternalLLMConfig:
    enabled: bool
    provider: str
    base_url: str
    model: str
    api_key: str
    require_api_key: bool
    timeout: int
    max_tokens: int
    temperature: float


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in _TRUE_VALUES


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def get_config() -> ExternalLLMConfig:
    provider = os.environ.get("EXTERNAL_LLM_PROVIDER", _DEFAULT_PROVIDER).strip().lower() or _DEFAULT_PROVIDER
    return ExternalLLMConfig(
        enabled=_env_bool("EXTERNAL_LLM_ENABLED", False),
        provider=provider,
        base_url=os.environ.get("EXTERNAL_LLM_BASE_URL", "").strip(),
        model=os.environ.get("EXTERNAL_LLM_MODEL", "").strip(),
        api_key=os.environ.get("EXTERNAL_LLM_API_KEY", "").strip(),
        require_api_key=_env_bool("EXTERNAL_LLM_REQUIRE_API_KEY", True),
        timeout=_env_int("EXTERNAL_LLM_TIMEOUT", _DEFAULT_TIMEOUT),
        max_tokens=_env_int("EXTERNAL_LLM_MAX_TOKENS", _DEFAULT_MAX_TOKENS),
        temperature=_env_float("EXTERNAL_LLM_TEMPERATURE", _DEFAULT_TEMPERATURE),
    )


def is_enabled() -> bool:
    return get_config().enabled


def _is_configured(config: ExternalLLMConfig) -> bool:
    if not config.enabled:
        return False
    if not config.base_url or not config.model:
        return False
    return bool(config.api_key or not config.require_api_key)


def _safe_url(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    except Exception:
        return "<configured>"


def _redact(text: str, config: ExternalLLMConfig) -> str:
    if not text:
        return text
    redacted = text
    if config.api_key:
        redacted = redacted.replace(config.api_key, "<redacted>")
    return redacted[:500]


def _chat_url(config: ExternalLLMConfig) -> str:
    base = config.base_url.rstrip("/")
    provider = config.provider
    if provider in {"anthropic", "claude"}:
        if base.endswith("/messages"):
            return base
        if base.endswith("/v1"):
            return f"{base}/messages"
        return f"{base}/v1/messages"
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def _models_url(config: ExternalLLMConfig) -> str:
    base = config.base_url.rstrip("/")
    if config.provider in {"anthropic", "claude"}:
        return ""
    if base.endswith("/chat/completions"):
        return base[: -len("/chat/completions")] + "/models"
    return f"{base}/models"


def _headers(config: ExternalLLMConfig) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if config.api_key:
        if config.provider in {"anthropic", "claude"}:
            headers["x-api-key"] = config.api_key
            headers["anthropic-version"] = os.environ.get("EXTERNAL_LLM_ANTHROPIC_VERSION", "2023-06-01")
        else:
            headers["Authorization"] = f"Bearer {config.api_key}"
    return headers


def _parse_openai_compatible(payload: dict[str, Any]) -> str:
    choices = payload.get("choices") or []
    if not choices:
        return ""
    first = choices[0] or {}
    message = first.get("message") or {}
    content = message.get("content")
    if isinstance(content, list):
        return "".join(str(part.get("text", "")) if isinstance(part, dict) else str(part) for part in content)
    if content:
        return str(content)
    return str(first.get("text", "") or "")


def _parse_anthropic(payload: dict[str, Any]) -> str:
    content = payload.get("content") or []
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "".join(parts)
    return str(content or "")


def call_llm(
    prompt: str,
    *,
    model: str | None = None,
    max_tokens: int | None = None,
    temperature: float | None = None,
    timeout: int | None = None,
) -> str:
    config = get_config()
    if not config.enabled:
        return "ERROR: external LLM disabled"
    if not _is_configured(config):
        return "ERROR: external LLM enabled but not fully configured"

    provider = config.provider
    allow_model_override = _env_bool("EXTERNAL_LLM_ALLOW_MODEL_OVERRIDE", False)
    selected_model = model if model and allow_model_override else config.model
    selected_max_tokens = max_tokens if max_tokens is not None else config.max_tokens
    selected_temperature = temperature if temperature is not None else config.temperature
    selected_timeout = timeout if timeout is not None else config.timeout

    if provider in {"anthropic", "claude"}:
        body: dict[str, Any] = {
            "model": selected_model,
            "max_tokens": selected_max_tokens,
            "temperature": selected_temperature,
            "messages": [{"role": "user", "content": prompt}],
        }
        parser = _parse_anthropic
    else:
        body = {
            "model": selected_model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": selected_temperature,
            "max_tokens": selected_max_tokens,
            "stream": False,
        }
        parser = _parse_openai_compatible

    try:
        response = _session.post(_chat_url(config), json=body, headers=_headers(config), timeout=selected_timeout)
        response.raise_for_status()
        payload = response.json()
        text = parser(payload).strip()
        if not text:
            return "ERROR: external LLM returned empty response"
        return text
    except requests.exceptions.RequestException as exc:
        return f"ERROR: external LLM call failed -> {_redact(str(exc), config)}"
    except Exception as exc:
        return f"ERROR: external LLM response parsing failed -> {_redact(str(exc), config)}"


def status(*, check_remote: bool = False) -> dict[str, Any]:
    config = get_config()
    configured = _is_configured(config)
    result: dict[str, Any] = {
        "enabled": config.enabled,
        "provider": config.provider,
        "base_url": _safe_url(config.base_url),
        "model": config.model,
        "configured": configured,
        "requires_api_key": config.require_api_key,
        "has_api_key": bool(config.api_key),
        "status": "disabled",
        "available": False,
    }
    if not config.enabled:
        return result
    if not configured:
        result["status"] = "misconfigured"
        return result
    if not check_remote:
        result["status"] = "configured"
        result["available"] = True
        return result

    models_url = _models_url(config)
    if not models_url:
        result["status"] = "configured"
        result["available"] = True
        return result

    try:
        response = _session.get(models_url, headers=_headers(config), timeout=min(config.timeout, 10))
        result["available"] = 200 <= response.status_code < 400
        result["status"] = "connected" if result["available"] else f"http_{response.status_code}"
    except Exception as exc:
        result["available"] = False
        result["status"] = "unreachable"
        result["error"] = _redact(str(exc), config)
    return result
