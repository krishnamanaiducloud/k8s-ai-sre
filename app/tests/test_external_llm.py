from __future__ import annotations

import os
import sys

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import external_llm


_ENV_NAMES = [
    "EXTERNAL_LLM_ENABLED",
    "EXTERNAL_LLM_PROVIDER",
    "EXTERNAL_LLM_BASE_URL",
    "EXTERNAL_LLM_MODEL",
    "EXTERNAL_LLM_API_KEY",
    "EXTERNAL_LLM_REQUIRE_API_KEY",
    "EXTERNAL_LLM_TIMEOUT",
    "EXTERNAL_LLM_MAX_TOKENS",
    "EXTERNAL_LLM_TEMPERATURE",
]


def _clear_env(monkeypatch):
    for name in _ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


class _Response:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = str(payload)

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}: {self.text}")


def test_external_llm_is_disabled_by_default(monkeypatch):
    _clear_env(monkeypatch)

    status = external_llm.status()

    assert status["enabled"] is False
    assert status["configured"] is False
    assert status["available"] is False


def test_openai_compatible_call_builds_chat_completion_request(monkeypatch):
    _clear_env(monkeypatch)
    monkeypatch.setenv("EXTERNAL_LLM_ENABLED", "true")
    monkeypatch.setenv("EXTERNAL_LLM_BASE_URL", "https://llm.example.internal/v1")
    monkeypatch.setenv("EXTERNAL_LLM_MODEL", "pilot-model")
    monkeypatch.setenv("EXTERNAL_LLM_API_KEY", "secret-token")

    captured = {}

    def fake_post(url, json, headers, timeout):
        captured.update({"url": url, "json": json, "headers": headers, "timeout": timeout})
        return _Response({"choices": [{"message": {"content": "RCA narrative"}}]})

    monkeypatch.setattr(external_llm._session, "post", fake_post)

    result = external_llm.call_llm(
        "why is pod down?",
        model="ollama-model-should-not-override",
        max_tokens=123,
        temperature=0.2,
        timeout=7,
    )

    assert result == "RCA narrative"
    assert captured["url"] == "https://llm.example.internal/v1/chat/completions"
    assert captured["json"]["model"] == "pilot-model"
    assert captured["json"]["messages"][0]["content"] == "why is pod down?"
    assert captured["json"]["max_tokens"] == 123
    assert captured["headers"]["Authorization"] == "Bearer secret-token"
    assert captured["timeout"] == 7


def test_anthropic_call_builds_messages_request(monkeypatch):
    _clear_env(monkeypatch)
    monkeypatch.setenv("EXTERNAL_LLM_ENABLED", "true")
    monkeypatch.setenv("EXTERNAL_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("EXTERNAL_LLM_BASE_URL", "https://api.anthropic.example")
    monkeypatch.setenv("EXTERNAL_LLM_MODEL", "claude-example")
    monkeypatch.setenv("EXTERNAL_LLM_API_KEY", "secret-token")

    captured = {}

    def fake_post(url, json, headers, timeout):
        captured.update({"url": url, "json": json, "headers": headers, "timeout": timeout})
        return _Response({"content": [{"type": "text", "text": "Anthropic RCA"}]})

    monkeypatch.setattr(external_llm._session, "post", fake_post)

    result = external_llm.call_llm("summarize incident")

    assert result == "Anthropic RCA"
    assert captured["url"] == "https://api.anthropic.example/v1/messages"
    assert captured["json"]["model"] == "claude-example"
    assert captured["headers"]["x-api-key"] == "secret-token"
    assert "anthropic-version" in captured["headers"]


def test_external_llm_errors_redact_api_key(monkeypatch):
    _clear_env(monkeypatch)
    monkeypatch.setenv("EXTERNAL_LLM_ENABLED", "true")
    monkeypatch.setenv("EXTERNAL_LLM_BASE_URL", "https://llm.example.internal/v1")
    monkeypatch.setenv("EXTERNAL_LLM_MODEL", "pilot-model")
    monkeypatch.setenv("EXTERNAL_LLM_API_KEY", "secret-token")

    def fake_post(url, json, headers, timeout):
        raise requests.ConnectionError("failed with secret-token")

    monkeypatch.setattr(external_llm._session, "post", fake_post)

    result = external_llm.call_llm("prompt")

    assert "secret-token" not in result
    assert "<redacted>" in result
