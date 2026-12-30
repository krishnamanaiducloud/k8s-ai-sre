"""Tests for multi-LLM routing and provider policy."""

import json
import os
import sys

import pytest
import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import llm_router


@pytest.fixture(autouse=True)
def _reset_env(monkeypatch):
    """Disable routing and external providers by default for each test."""
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "false")
    monkeypatch.setenv("LLM_PROFILE_ROUTING_ENABLED", "false")
    monkeypatch.setenv("LLM_ENABLED", "true")
    monkeypatch.setenv("LLM_MULTI_PROVIDER_ENABLED", "true")
    monkeypatch.setenv("LLM_ROUTING_FALLBACK_ENABLED", "true")
    monkeypatch.setenv("LLM_PRIVACY_LOCAL_ONLY", "false")
    monkeypatch.setenv("ANTHROPIC_ENABLED", "false")
    monkeypatch.delenv("ANTHROPIC_ENDPOINT", raising=False)
    monkeypatch.delenv("ANTHROPIC_MODEL", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_ENABLED", "false")
    monkeypatch.delenv("OPENAI_ENDPOINT", raising=False)
    monkeypatch.delenv("OPENAI_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OLLAMA_ENDPOINT", "http://ollama:11434/api/generate")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3")
    monkeypatch.delenv("GENERIC_OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("LLM_MODEL_PROFILES_JSON", raising=False)
    monkeypatch.delenv("LLM_TASK_PROFILE_MAP_JSON", raising=False)
    monkeypatch.delenv("LLM_DEFAULT_PROFILE", raising=False)
    monkeypatch.delenv("EXTERNAL_LLM_ENABLED", raising=False)
    monkeypatch.delenv("EXTERNAL_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("EXTERNAL_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("EXTERNAL_LLM_MODEL", raising=False)
    monkeypatch.delenv("EXTERNAL_LLM_API_KEY", raising=False)


def _fake_post(response_body, status_code=200):
    class FakeResponse:
        def __init__(self):
            self.status_code = status_code

        def raise_for_status(self):
            if self.status_code >= 400:
                raise Exception(f"HTTP {self.status_code}")

        def json(self):
            return response_body

    def _post(*args, **kwargs):
        return FakeResponse()

    return _post


def test_default_routing_disabled_selects_ollama():
    result = llm_router.select_provider(task_type="incident_rca")
    assert result.provider == llm_router.Provider.OLLAMA
    assert result.model == "qwen3"
    assert "routing disabled" in result.reason.lower()


def test_local_only_forces_ollama(monkeypatch):
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "true")
    monkeypatch.setenv("LLM_PRIVACY_LOCAL_ONLY", "true")
    monkeypatch.setenv("ANTHROPIC_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENDPOINT", "https://api.anthropic.com")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-3-5-sonnet")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    result = llm_router.select_provider(task_type="incident_rca")
    assert result.provider == llm_router.Provider.OLLAMA
    assert "local_only" in result.reason.lower()


def test_incident_rca_routes_to_anthropic(monkeypatch):
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENDPOINT", "https://api.anthropic.com")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-3-5-sonnet")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    result = llm_router.select_provider(task_type="incident_rca")
    assert result.provider == llm_router.Provider.ANTHROPIC
    assert result.model == "claude-3-5-sonnet"
    assert result.fallback_provider is not None


def test_incident_rca_falls_back_when_anthropic_unavailable(monkeypatch):
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "true")
    monkeypatch.setenv("OPENAI_ENABLED", "true")
    monkeypatch.setenv("OPENAI_ENDPOINT", "https://api.openai.com")
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4o")
    monkeypatch.setenv("OPENAI_API_KEY", "secret")
    result = llm_router.select_provider(task_type="incident_rca")
    assert result.provider == llm_router.Provider.OPENAI
    assert "fallback" in result.reason.lower()


def test_call_llm_ollama(monkeypatch):
    calls = []

    def capture_post(url, **kwargs):
        calls.append((url, kwargs))

        class FakeResponse:
            status_code = 200

            def raise_for_status(self):
                pass

            def json(self):
                return {"response": "hello from ollama"}

        return FakeResponse()

    monkeypatch.setattr(llm_router._session, "post", capture_post)
    result = llm_router.call_llm("hi", task_type="quick_summary")
    assert result == "hello from ollama"
    assert calls[0][0] == "http://ollama:11434/api/generate"
    body = calls[0][1]["json"]
    assert body["model"] == "qwen3"
    assert body["options"]["num_predict"] == 768


def test_call_llm_anthropic(monkeypatch):
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENDPOINT", "https://api.anthropic.com")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-3-5-sonnet")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")

    def fake_post(url, **kwargs):
        class FakeResponse:
            status_code = 200

            def raise_for_status(self):
                pass

            def json(self):
                return {"content": [{"type": "text", "text": "hello from claude"}]}

        return FakeResponse()

    monkeypatch.setattr(llm_router._session, "post", fake_post)
    result = llm_router.call_llm("hi", task_type="incident_rca")
    assert result == "hello from claude"


def test_call_llm_anthropic_falls_back_to_openai(monkeypatch):
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENDPOINT", "https://api.anthropic.com")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-3-5-sonnet")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    monkeypatch.setenv("OPENAI_ENABLED", "true")
    monkeypatch.setenv("OPENAI_ENDPOINT", "https://api.openai.com")
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4o")
    monkeypatch.setenv("OPENAI_API_KEY", "secret")

    calls = []

    def fake_post(url, **kwargs):
        calls.append(url)

        class FakeResponse:
            status_code = 500

            def raise_for_status(self):
                raise requests.exceptions.HTTPError("HTTP 500")

        return FakeResponse()

    monkeypatch.setattr(llm_router._session, "post", fake_post)
    result = llm_router.call_llm("hi", task_type="incident_rca")
    assert result.startswith("ERROR:")
    # Should attempt Anthropic then OpenAI fallback.
    assert len(calls) == 2


def test_status_endpoint_structure(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_ENABLED", "true")
    monkeypatch.setenv("ANTHROPIC_ENDPOINT", "https://api.anthropic.com")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-3-5-sonnet")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    status = llm_router.status()
    assert status["routing_enabled"] is False
    assert "ollama" in status["providers"]
    assert status["providers"]["anthropic"]["configured"] is True
    assert status["providers"]["anthropic"]["has_api_key"] is True
    assert "model_profiles" in status
    assert "generic" in status["model_profiles"]


def test_profile_routing_selects_task_model(monkeypatch):
    monkeypatch.setenv("LLM_PROFILE_ROUTING_ENABLED", "true")
    monkeypatch.setenv("GENERIC_OLLAMA_MODEL", "qwen3:1.7b")
    monkeypatch.setenv(
        "LLM_MODEL_PROFILES_JSON",
        json.dumps(
            {
                "rca-large": {
                    "provider": "ollama",
                    "model": "qwen3:14b-q4_K_M",
                    "taskTypes": ["incident_rca"],
                    "timeout": 120,
                    "maxTokens": 512,
                }
            }
        ),
    )
    result = llm_router.select_provider(task_type="incident_rca")
    assert result.provider == llm_router.Provider.OLLAMA
    assert result.model == "qwen3:14b-q4_K_M"
    assert "profile route" in result.reason


def test_profile_routing_call_uses_selected_model(monkeypatch):
    monkeypatch.setenv("LLM_PROFILE_ROUTING_ENABLED", "true")
    monkeypatch.setenv(
        "LLM_MODEL_PROFILES_JSON",
        json.dumps({"generic-fast": {"provider": "ollama", "model": "qwen3:1.7b", "taskTypes": ["generic"]}}),
    )
    calls = []

    def capture_post(url, **kwargs):
        calls.append((url, kwargs))

        class FakeResponse:
            status_code = 200

            def raise_for_status(self):
                pass

            def json(self):
                return {"response": "generic answer"}

        return FakeResponse()

    monkeypatch.setattr(llm_router._session, "post", capture_post)
    result = llm_router.call_llm("what is insurance?", task_type="generic")
    assert result == "generic answer"
    assert calls[0][1]["json"]["model"] == "qwen3:1.7b"


def test_external_llm_env_is_visible_to_router(monkeypatch):
    monkeypatch.setenv("EXTERNAL_LLM_ENABLED", "true")
    monkeypatch.setenv("EXTERNAL_LLM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("EXTERNAL_LLM_BASE_URL", "https://llm.example.internal/v1")
    monkeypatch.setenv("EXTERNAL_LLM_MODEL", "approved-model")
    monkeypatch.setenv("EXTERNAL_LLM_API_KEY", "secret")
    config = llm_router.get_provider_config(llm_router.Provider.OPENAI)
    assert config.enabled is True
    assert config.endpoint == "https://llm.example.internal/v1"
    assert config.model == "approved-model"
    assert config.api_key == "secret"


@pytest.mark.parametrize(
    "task_type,provider",
    [
        ("aws_enterprise", "bedrock"),
        ("large_document_analysis", "vertex_ai"),
    ],
)
def test_unimplemented_providers_return_not_implemented(task_type, provider, monkeypatch):
    monkeypatch.setenv("LLM_ROUTING_ENABLED", "true")
    prefix = provider.upper()
    monkeypatch.setenv(f"{prefix}_ENABLED", "true")
    monkeypatch.setenv(f"{prefix}_ENDPOINT", "https://example.local")
    monkeypatch.setenv(f"{prefix}_MODEL", "model")
    monkeypatch.setenv(f"{prefix}_API_KEY", "secret")
    result = llm_router.call_llm("hi", task_type=task_type)
    assert provider.replace("_", " ") in result.lower() or provider in result.lower()
    assert "not yet implemented" in result.lower()
