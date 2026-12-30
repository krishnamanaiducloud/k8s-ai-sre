"""Multi-LLM routing and provider policy.

Selects the best enabled provider for a task, executes the LLM call, and
falls back to the next configured provider on failure.

Routing is disabled by default (LLM_ROUTING_ENABLED=false). When disabled the
module routes every call to the local Ollama endpoint, preserving existing
product behavior.
"""

from __future__ import annotations

import os
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests

_TRUE_VALUES = {"1", "true", "yes", "on", "y"}


class Provider(str, Enum):
    OLLAMA = "ollama"
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    BEDROCK = "bedrock"
    AZURE_OPENAI = "azure_openai"
    VERTEX_AI = "vertex_ai"


DEFAULT_TASK_ROUTING: dict[str, Provider] = {
    "default": Provider.OLLAMA,
    "quick_summary": Provider.OLLAMA,
    "basic_kubernetes": Provider.OLLAMA,
    "incident_rca": Provider.ANTHROPIC,
    "predictive_analysis": Provider.ANTHROPIC,
    "architecture_review": Provider.ANTHROPIC,
    "code_generation": Provider.OPENAI,
    "large_document_analysis": Provider.VERTEX_AI,
    "aws_enterprise": Provider.BEDROCK,
    "sensitive_data": Provider.OLLAMA,
}

DEFAULT_FALLBACK_ORDER: list[Provider] = [
    Provider.ANTHROPIC,
    Provider.OPENAI,
    Provider.BEDROCK,
    Provider.OLLAMA,
]

DEFAULT_TASK_PROFILE_MAP: dict[str, str] = {
    "default": "default",
    "quick_summary": "default",
    "basic_kubernetes": "operational",
    "incident_rca": "operational",
    "kubernetes_rca": "operational",
    "remediation": "operational",
    "generic": "generic",
    "rag": "rag",
    "large_document_analysis": "rag",
    "code_generation": "code",
}


@dataclass
class ProviderConfig:
    enabled: bool
    model: str
    endpoint: str
    api_key: str
    timeout: int
    max_tokens: int
    temperature: float


@dataclass
class ModelProfile:
    name: str
    provider: Provider
    model: str
    endpoint: str
    enabled: bool = True
    timeout: int = 45
    max_tokens: int = 768
    temperature: float = 0.0
    task_types: list[str] = field(default_factory=list)
    description: str = ""

    def to_provider_config(self, base_config: ProviderConfig) -> ProviderConfig:
        return ProviderConfig(
            enabled=self.enabled,
            model=self.model or base_config.model,
            endpoint=self.endpoint or base_config.endpoint,
            api_key=base_config.api_key,
            timeout=self.timeout or base_config.timeout,
            max_tokens=self.max_tokens or base_config.max_tokens,
            temperature=self.temperature,
        )


@dataclass
class FeatureFlags:
    llm_enabled: bool
    multi_provider_enabled: bool
    routing_enabled: bool
    profile_routing_enabled: bool
    routing_strategy: str
    fallback_enabled: bool
    local_only: bool
    redact_sensitive_data: bool


@dataclass
class RoutingResult:
    provider: Provider
    model: str
    reason: str
    fallback_provider: Provider | None
    fallback_model: str | None


_session = requests.Session()
_session.headers.update({"Content-Type": "application/json"})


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


def _json_env(name: str, default: Any) -> Any:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _provider_from_text(value: str | None, default: Provider = Provider.OLLAMA) -> Provider:
    normalized = (value or "").strip().lower().replace("-", "_")
    aliases = {
        "openai_compatible": Provider.OPENAI,
        "openai": Provider.OPENAI,
        "azure": Provider.AZURE_OPENAI,
        "azure_openai": Provider.AZURE_OPENAI,
        "anthropic": Provider.ANTHROPIC,
        "claude": Provider.ANTHROPIC,
        "ollama": Provider.OLLAMA,
        "bedrock": Provider.BEDROCK,
        "vertex": Provider.VERTEX_AI,
        "vertex_ai": Provider.VERTEX_AI,
    }
    return aliases.get(normalized, default)


def _safe_url(url: str) -> str:
    """Return URL with query/auth stripped for logging."""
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


def _redact(text: str, api_key: str) -> str:
    if not text or not api_key:
        return text
    return text.replace(api_key, "<redacted>")[:500]


def get_feature_flags() -> FeatureFlags:
    return FeatureFlags(
        llm_enabled=_env_bool("LLM_ENABLED", True),
        multi_provider_enabled=_env_bool("LLM_MULTI_PROVIDER_ENABLED", True),
        routing_enabled=_env_bool("LLM_ROUTING_ENABLED", False),
        profile_routing_enabled=_env_bool("LLM_PROFILE_ROUTING_ENABLED", False),
        routing_strategy=os.environ.get("LLM_ROUTING_STRATEGY", "policy"),
        fallback_enabled=_env_bool("LLM_ROUTING_FALLBACK_ENABLED", True),
        local_only=_env_bool("LLM_PRIVACY_LOCAL_ONLY", False),
        redact_sensitive_data=_env_bool("LLM_PRIVACY_REDACT_SENSITIVE_DATA", True),
    )


def is_routing_enabled() -> bool:
    flags = get_feature_flags()
    return flags.routing_enabled or flags.profile_routing_enabled


def _provider_env_prefix(provider: Provider) -> str:
    return {
        Provider.OLLAMA: "OLLAMA",
        Provider.ANTHROPIC: "ANTHROPIC",
        Provider.OPENAI: "OPENAI",
        Provider.BEDROCK: "BEDROCK",
        Provider.AZURE_OPENAI: "AZURE_OPENAI",
        Provider.VERTEX_AI: "VERTEX_AI",
    }[provider]


def get_provider_config(provider: Provider) -> ProviderConfig:
    prefix = _provider_env_prefix(provider)
    if provider == Provider.OLLAMA:
        endpoint = os.environ.get("OLLAMA_ENDPOINT") or os.environ.get("OLLAMA_URL", "http://ollama:11434/api/generate")
        model = os.environ.get("OLLAMA_MODEL") or os.environ.get("MODEL", "qwen3")
        api_key = ""
    else:
        external_provider = _provider_from_text(os.environ.get("EXTERNAL_LLM_PROVIDER"), Provider.OPENAI)
        external_matches = _env_bool("EXTERNAL_LLM_ENABLED", False) and external_provider == provider
        endpoint = os.environ.get(f"{prefix}_ENDPOINT", "")
        model = os.environ.get(f"{prefix}_MODEL", "")
        api_key = os.environ.get(f"{prefix}_API_KEY", "")
        if external_matches:
            endpoint = endpoint or os.environ.get("EXTERNAL_LLM_BASE_URL", "")
            model = model or os.environ.get("EXTERNAL_LLM_MODEL", "")
            api_key = api_key or os.environ.get("EXTERNAL_LLM_API_KEY", "")
        enabled_default = external_matches
        enabled_value = _env_bool(f"{prefix}_ENABLED", enabled_default) or external_matches
        return ProviderConfig(
            enabled=enabled_value,
            model=model,
            endpoint=endpoint,
            api_key=api_key,
            timeout=_env_int(f"{prefix}_TIMEOUT", _env_int("EXTERNAL_LLM_TIMEOUT", 45)),
            max_tokens=_env_int(f"{prefix}_MAX_TOKENS", _env_int("EXTERNAL_LLM_MAX_TOKENS", 768)),
            temperature=_env_float(f"{prefix}_TEMPERATURE", _env_float("EXTERNAL_LLM_TEMPERATURE", 0.0)),
        )
    return ProviderConfig(
        enabled=_env_bool(f"{prefix}_ENABLED", provider == Provider.OLLAMA),
        model=model,
        endpoint=endpoint,
        api_key=api_key,
        timeout=_env_int(f"{prefix}_TIMEOUT", 45),
        max_tokens=_env_int(f"{prefix}_MAX_TOKENS", 768),
        temperature=_env_float(f"{prefix}_TEMPERATURE", 0.0),
    )


def _is_provider_configured(provider: Provider, config: ProviderConfig) -> bool:
    if not config.enabled:
        return False
    if not config.endpoint or not config.model:
        return False
    # External providers need an API key; Ollama does not.
    if provider == Provider.OLLAMA:
        return True
    return bool(config.api_key)


def is_provider_available(provider: Provider) -> bool:
    return _is_provider_configured(provider, get_provider_config(provider))


def _next_available(
    order: list[Provider],
    available: list[Provider],
    exclude: set[Provider] | None = None,
) -> Provider | None:
    exclude = exclude or set()
    for provider in order:
        if provider not in exclude and provider in available:
            return provider
    return None


def _task_routing() -> dict[str, Provider]:
    """Return task->provider map. Static for now; may load from YAML/env later."""
    return dict(DEFAULT_TASK_ROUTING)


def get_model_profiles() -> dict[str, ModelProfile]:
    """Return enabled single-pod model profiles.

    Profiles are task-level model selections, not separate pods. A small kind
    deployment can map every profile to the same lightweight Ollama model,
    while production can point specific tasks at larger local or approved
    external models.
    """
    ollama = get_provider_config(Provider.OLLAMA)
    generic_model = os.environ.get("GENERIC_OLLAMA_MODEL", ollama.model)
    profiles: dict[str, ModelProfile] = {
        "default": ModelProfile(
            name="default",
            provider=Provider.OLLAMA,
            model=ollama.model,
            endpoint=ollama.endpoint,
            timeout=ollama.timeout,
            max_tokens=ollama.max_tokens,
            temperature=ollama.temperature,
            task_types=["default", "quick_summary"],
            description="Default local model profile.",
        ),
        "operational": ModelProfile(
            name="operational",
            provider=Provider.OLLAMA,
            model=ollama.model,
            endpoint=ollama.endpoint,
            timeout=ollama.timeout,
            max_tokens=ollama.max_tokens,
            temperature=0.0,
            task_types=["incident_rca", "kubernetes_rca", "remediation", "basic_kubernetes"],
            description="Evidence-grounded Kubernetes RCA and remediation narrative.",
        ),
        "generic": ModelProfile(
            name="generic",
            provider=Provider.OLLAMA,
            model=generic_model,
            endpoint=ollama.endpoint,
            timeout=_env_int("GENERIC_LLM_READ_TIMEOUT", ollama.timeout),
            max_tokens=_env_int("GENERIC_LLM_NUM_PREDICT", ollama.max_tokens),
            temperature=_env_float("GENERIC_LLM_TEMPERATURE", ollama.temperature),
            task_types=["generic"],
            description="General question answering profile.",
        ),
        "rag": ModelProfile(
            name="rag",
            provider=Provider.OLLAMA,
            model=generic_model,
            endpoint=ollama.endpoint,
            timeout=_env_int("GENERIC_LLM_READ_TIMEOUT", ollama.timeout),
            max_tokens=_env_int("GENERIC_LLM_NUM_PREDICT", ollama.max_tokens),
            temperature=0.0,
            task_types=["rag", "large_document_analysis"],
            description="RAG-grounded answer synthesis profile.",
        ),
        "code": ModelProfile(
            name="code",
            provider=Provider.OLLAMA,
            model=generic_model,
            endpoint=ollama.endpoint,
            timeout=_env_int("GENERIC_LLM_READ_TIMEOUT", ollama.timeout),
            max_tokens=_env_int("GENERIC_LLM_NUM_PREDICT", ollama.max_tokens),
            temperature=0.0,
            task_types=["code_generation"],
            description="Code, Dockerfile, Helm, and YAML assistance profile.",
        ),
    }

    raw_profiles = _json_env("LLM_MODEL_PROFILES_JSON", {})
    if isinstance(raw_profiles, dict):
        for name, raw in raw_profiles.items():
            if not isinstance(raw, dict):
                continue
            profile_name = str(name)
            provider = _provider_from_text(str(raw.get("provider", "ollama")))
            base = get_provider_config(provider)
            profiles[profile_name] = ModelProfile(
                name=profile_name,
                provider=provider,
                model=str(raw.get("model") or base.model),
                endpoint=str(raw.get("endpoint") or base.endpoint),
                enabled=bool(raw.get("enabled", True)),
                timeout=int(raw.get("timeout", base.timeout)),
                max_tokens=int(raw.get("maxTokens", raw.get("max_tokens", base.max_tokens))),
                temperature=float(raw.get("temperature", base.temperature)),
                task_types=[str(task) for task in raw.get("taskTypes", raw.get("task_types", [])) or []],
                description=str(raw.get("description", "")),
            )
    return profiles


def _task_profile_map() -> dict[str, str]:
    task_map = dict(DEFAULT_TASK_PROFILE_MAP)
    for profile in get_model_profiles().values():
        for task in profile.task_types:
            task_map[task] = profile.name
    raw_map = _json_env("LLM_TASK_PROFILE_MAP_JSON", {})
    if isinstance(raw_map, dict):
        task_map.update({str(task): str(profile) for task, profile in raw_map.items()})
    return task_map


def select_model_profile(task_type: str | None = None) -> ModelProfile | None:
    profiles = get_model_profiles()
    default_profile_name = os.environ.get("LLM_DEFAULT_PROFILE", "default")
    task_map = _task_profile_map()
    selected_name = task_map.get(task_type or "default", default_profile_name)
    selected = profiles.get(selected_name)
    if selected and selected.enabled:
        return selected
    fallback = profiles.get(default_profile_name) or profiles.get("default")
    if fallback and fallback.enabled:
        return fallback
    return None


def select_provider(
    task_type: str | None = None,
    enabled_providers: list[Provider] | None = None,
    constraints: dict[str, Any] | None = None,
) -> RoutingResult:
    """Select provider/model per policy with fallback."""
    flags = get_feature_flags()
    constraints = constraints or {}

    if not flags.llm_enabled:
        config = get_provider_config(Provider.OLLAMA)
        return RoutingResult(
            provider=Provider.OLLAMA,
            model=config.model,
            reason="LLM disabled; fallback to local Ollama",
            fallback_provider=None,
            fallback_model=None,
        )

    if enabled_providers is None:
        enabled_providers = [p for p in Provider if is_provider_available(p)]

    # Privacy/local-only overrides: never send data to an external provider.
    if flags.local_only:
        config = get_provider_config(Provider.OLLAMA)
        return RoutingResult(
            provider=Provider.OLLAMA,
            model=config.model,
            reason="local_only privacy flag forces Ollama",
            fallback_provider=None,
            fallback_model=None,
        )

    if flags.profile_routing_enabled:
        profile = select_model_profile(task_type)
        if profile:
            fallback = select_model_profile("default")
            return RoutingResult(
                provider=profile.provider,
                model=profile.model,
                reason=f"profile route '{profile.name}' for task '{task_type or 'default'}'",
                fallback_provider=fallback.provider if fallback and fallback.name != profile.name else None,
                fallback_model=fallback.model if fallback and fallback.name != profile.name else None,
            )

    if not flags.routing_enabled:
        config = get_provider_config(Provider.OLLAMA)
        return RoutingResult(
            provider=Provider.OLLAMA,
            model=config.model,
            reason="routing disabled; using local Ollama",
            fallback_provider=None,
            fallback_model=None,
        )

    # Cost/latency constraints can force cheaper/faster providers.
    if constraints.get("sensitive_data"):
        task_type = "sensitive_data"
    if constraints.get("maximum_cost_per_request") and Provider.OLLAMA in enabled_providers:
        task_type = "quick_summary"

    task_map = _task_routing()
    selected: Provider | None = None
    reason = ""

    if task_type and task_type in task_map:
        candidate = task_map[task_type]
        if candidate in enabled_providers:
            selected = candidate
            reason = f"policy route for task '{task_type}'"
        elif flags.fallback_enabled:
            selected = _next_available([candidate] + DEFAULT_FALLBACK_ORDER, enabled_providers)
            reason = f"preferred provider {candidate.value} unavailable; fallback for task '{task_type}'"

    if selected is None:
        selected = _next_available(DEFAULT_FALLBACK_ORDER, enabled_providers) or Provider.OLLAMA
        reason = reason or "default routing"

    selected_config = get_provider_config(selected)
    fallback = _next_available(DEFAULT_FALLBACK_ORDER, enabled_providers, exclude={selected})
    fallback_model = get_provider_config(fallback).model if fallback else None

    return RoutingResult(
        provider=selected,
        model=selected_config.model,
        reason=reason,
        fallback_provider=fallback,
        fallback_model=fallback_model,
    )


def _ollama_call(prompt: str, config: ProviderConfig, **kwargs: Any) -> str:
    """Direct Ollama generate call."""
    model = kwargs.get("model") or config.model
    max_tokens = kwargs.get("max_tokens") or config.max_tokens
    temperature = kwargs.get("temperature")
    if temperature is None:
        temperature = config.temperature
    body: dict[str, Any] = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {
            "num_predict": max_tokens,
            "temperature": temperature,
        },
    }
    num_ctx = kwargs.get("num_ctx")
    if num_ctx:
        body["options"]["num_ctx"] = num_ctx
    timeout = kwargs.get("timeout") or config.timeout
    try:
        response = _session.post(config.endpoint, json=body, timeout=timeout)
        response.raise_for_status()
        payload = response.json()
        return str(payload.get("response", "")).strip()
    except requests.exceptions.RequestException as exc:
        return f"ERROR: Ollama call failed -> {_redact(str(exc), config.api_key)}"


def _anthropic_messages_url(endpoint: str) -> str:
    base = endpoint.rstrip("/")
    if base.endswith("/messages"):
        return base
    if base.endswith("/v1"):
        return f"{base}/messages"
    return f"{base}/v1/messages"


def _openai_chat_url(endpoint: str) -> str:
    base = endpoint.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def _headers(provider: Provider, api_key: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if not api_key:
        return headers
    if provider == Provider.ANTHROPIC:
        headers["x-api-key"] = api_key
        headers["anthropic-version"] = os.environ.get("ANTHROPIC_VERSION", "2023-06-01")
    else:
        headers["Authorization"] = f"Bearer {api_key}"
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
    return str(content or first.get("text", "") or "")


def _parse_anthropic(payload: dict[str, Any]) -> str:
    content = payload.get("content") or []
    if isinstance(content, list):
        return "".join(
            str(item.get("text", "")) for item in content if isinstance(item, dict) and item.get("type") == "text"
        )
    return str(content or "")


def _external_chat_call(
    prompt: str,
    provider: Provider,
    config: ProviderConfig,
    **kwargs: Any,
) -> str:
    """Call an external chat-completion API."""
    if provider == Provider.ANTHROPIC:
        url = _anthropic_messages_url(config.endpoint)
        parser = _parse_anthropic
    elif provider == Provider.OPENAI:
        url = _openai_chat_url(config.endpoint)
        parser = _parse_openai_compatible
    elif provider == Provider.AZURE_OPENAI:
        url = config.endpoint
        parser = _parse_openai_compatible
    elif provider in {Provider.BEDROCK, Provider.VERTEX_AI}:
        return f"ERROR: {provider.value} provider not yet implemented"
    else:
        return f"ERROR: unsupported provider {provider.value}"

    model = kwargs.get("model") or config.model
    max_tokens = kwargs.get("max_tokens") or config.max_tokens
    temperature = kwargs.get("temperature")
    if temperature is None:
        temperature = config.temperature

    messages = [{"role": "user", "content": prompt}]
    body: dict[str, Any]
    if provider == Provider.ANTHROPIC:
        body = {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": messages,
        }
    else:
        body = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }

    timeout = kwargs.get("timeout") or config.timeout
    try:
        response = _session.post(
            url,
            json=body,
            headers=_headers(provider, config.api_key),
            timeout=timeout,
        )
        response.raise_for_status()
        payload = response.json()
        text = parser(payload).strip()
        if not text:
            return "ERROR: external LLM returned empty response"
        return text
    except requests.exceptions.RequestException as exc:
        return f"ERROR: {provider.value} call failed -> {_redact(str(exc), config.api_key)}"


def _normalize_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Map agent.call_llm kwargs to router kwargs."""
    normalized = dict(kwargs)
    if "num_predict" in normalized and "max_tokens" not in normalized:
        normalized["max_tokens"] = normalized.pop("num_predict")
    if "read_timeout" in normalized and "timeout" not in normalized:
        normalized["timeout"] = normalized.pop("read_timeout")
    if "max_attempts" in normalized:
        normalized.pop("max_attempts", None)
    return normalized


def call_llm(
    prompt: str,
    *,
    task_type: str | None = None,
    **kwargs: Any,
) -> str:
    """Route prompt to best enabled provider and return response."""
    flags = get_feature_flags()
    if not flags.llm_enabled:
        return "ERROR: LLM disabled"

    normalized = _normalize_kwargs(kwargs)
    ollama_config = get_provider_config(Provider.OLLAMA)

    if flags.profile_routing_enabled:
        profile = select_model_profile(task_type)
        if profile:
            config = profile.to_provider_config(get_provider_config(profile.provider))
            response = (
                _ollama_call(prompt, config, **normalized)
                if profile.provider == Provider.OLLAMA
                else _external_chat_call(prompt, profile.provider, config, **normalized)
            )
            if not response.startswith("ERROR:") or not flags.fallback_enabled:
                return response
            fallback = select_model_profile("default")
            if fallback and fallback.name != profile.name:
                fallback_config = fallback.to_provider_config(get_provider_config(fallback.provider))
                return (
                    _ollama_call(prompt, fallback_config, **normalized)
                    if fallback.provider == Provider.OLLAMA
                    else _external_chat_call(prompt, fallback.provider, fallback_config, **normalized)
                )
            return response

    if not flags.routing_enabled:
        return _ollama_call(prompt, ollama_config, **normalized)

    result = select_provider(task_type=task_type)
    config = get_provider_config(result.provider)

    if result.provider == Provider.OLLAMA:
        response = _ollama_call(prompt, config, **normalized)
    else:
        response = _external_chat_call(prompt, result.provider, config, **normalized)

    if not response.startswith("ERROR:") or not flags.fallback_enabled or not result.fallback_provider:
        return response

    # If a provider is explicitly not implemented, do not fall back to Ollama.
    if "not yet implemented" in response.lower():
        return response

    fallback_config = get_provider_config(result.fallback_provider)
    if result.fallback_provider == Provider.OLLAMA:
        return _ollama_call(prompt, fallback_config, **normalized)
    return _external_chat_call(prompt, result.fallback_provider, fallback_config, **normalized)


def status() -> dict[str, Any]:
    flags = get_feature_flags()
    providers = {}
    for provider in Provider:
        config = get_provider_config(provider)
        providers[provider.value] = {
            "enabled": config.enabled,
            "configured": _is_provider_configured(provider, config),
            "model": config.model,
            "endpoint": _safe_url(config.endpoint),
            "has_api_key": bool(config.api_key),
        }
    return {
        "llm_enabled": flags.llm_enabled,
        "multi_provider_enabled": flags.multi_provider_enabled,
        "routing_enabled": flags.routing_enabled,
        "profile_routing_enabled": flags.profile_routing_enabled,
        "routing_strategy": flags.routing_strategy,
        "fallback_enabled": flags.fallback_enabled,
        "local_only": flags.local_only,
        "providers": providers,
        "model_profiles": {
            name: {
                "enabled": profile.enabled,
                "provider": profile.provider.value,
                "model": profile.model,
                "endpoint": _safe_url(profile.endpoint),
                "timeout": profile.timeout,
                "max_tokens": profile.max_tokens,
                "temperature": profile.temperature,
                "task_types": profile.task_types,
                "description": profile.description,
            }
            for name, profile in get_model_profiles().items()
        },
        "task_profile_map": _task_profile_map(),
    }
