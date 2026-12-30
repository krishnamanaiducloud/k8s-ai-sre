"""Chat memories and request retries belong only to the verified principal."""

import asyncio
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent
import api
import auth
import hardening
from chat_history import ChatHistory, current_owner, history_scope


def test_legacy_rows_stay_unowned_and_all_operations_are_scoped(tmp_path):
    path = str(tmp_path / "chat.db")
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE chat_history (id INTEGER PRIMARY KEY, timestamp REAL, question TEXT, "
            "intent TEXT, response_summary TEXT, full_response TEXT, facts_json TEXT)"
        )
        db.execute("INSERT INTO chat_history VALUES (1, 1, 'legacy', 'qa', 'old', 'old', '{}')")
    store = ChatHistory(path)
    assert not current_owner()
    store.add("unidentified", "qa", "ignored")
    assert store.get_recent() == [] and store.get_full_turn(1) is None
    with history_scope("alice"):
        assert store.get_recent() == []
        store.add("private", "qa", "response", {"reason": "synthetic"})
        turn_id = store.get_recent()[0]["id"]
        assert "private" in store.build_context_block()
        with history_scope("bob"):
            assert store.get_full_turn(turn_id) is None
            assert store.stats()["total"] == 0
            assert not store.build_context_block()
            store.add("other", "qa", "other answer")
            assert [r["question"] for r in store.get_recent()] == ["other"]
            store.clear()
        restored = ChatHistory(path)
        assert restored.get_full_turn(turn_id)["full_response"] == "response"
        assert restored.stats()["total"] == 1
    assert current_owner() is None
    store.clear()
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT question FROM chat_history ORDER BY id").fetchall() == [("legacy",), ("private",)]


def test_owner_keeps_provider_and_oidc_issuer_and_survives_relogin(monkeypatch):
    monkeypatch.setattr(auth, "_SESSION_SECRET", "local-session-signing-key")

    def identity(kind, subject="alice", **claims):
        return auth._identity(subject=subject, roles=["viewer"], auth_type=kind, claims=claims)

    original = identity("oidc", sub="alice", iss="first")
    key = auth.chat_owner(original)
    assert key and "alice" not in key
    assert key != auth.chat_owner(identity("oidc", sub="alice", iss="second"))
    assert key != auth.chat_owner(identity("trusted-proxy"))
    assert key != auth.chat_owner(identity("service-token"))
    for invalid in (None, identity("session"), identity("disabled"), identity("oidc"), identity("service-token", "service-token")):
        assert auth.chat_owner(invalid) is None
    for _ in range(2):
        original = auth.identity_from_token(auth.issue_session_token(original)["access_token"])
        assert auth.chat_owner(original) == key


def _headers(token):
    return {"Authorization": "Bearer " + token}


@pytest.fixture
def chat_app(monkeypatch, tmp_path):
    # Exercise the real limiter without using another test's request budget.
    monkeypatch.setattr(hardening, "_limiter", hardening._RateLimiter())
    monkeypatch.setattr(auth, "_AUTH_ENABLED", True)
    monkeypatch.setattr(auth, "_READONLY_OPEN", False)
    monkeypatch.setattr(auth, "_SESSION_SECRET", "isolated-test-only")
    monkeypatch.setattr(auth, "_ADMIN_TOKEN", "qa-admin")
    monkeypatch.setattr(auth, "_VIEWER_TOKEN", "qa-viewer")
    monkeypatch.setattr(
        auth,
        "_load_service_tokens",
        lambda: [{"name": user, "roles": ["admin"], "token": "test-" + user} for user in ("alice", "bob")],
    )
    monkeypatch.setattr(api.audit_log, "record_request_event", lambda *a, **kw: None)
    monkeypatch.setattr(ChatHistory, "_instance", ChatHistory(str(tmp_path / "history.db")))
    monkeypatch.setattr(api, "_CHAT_IDEMPOTENCY_CACHE", {})
    monkeypatch.setattr(api, "_try_fast_generic_answer", lambda prompt: "")
    monkeypatch.setattr(agent.rag_store, "is_available", lambda: False)
    monkeypatch.setattr(agent, "_analyze_impl", lambda prompt: agent._enrich_prompt(prompt, "reply to " + prompt))
    return TestClient(api.app)


def _recent(client, token):
    response = client.get("/api/chat/history", headers=_headers(token))
    assert response.status_code == 200 and "error" not in response.json()
    return [turn["question"] for turn in response.json()["turns"]]


@pytest.mark.parametrize("path", ["/analyze", "/api/analyze", "/api/chat", "/api/chat/completions", "/v1/chat/completions"])
def test_same_role_sessions_have_separate_history_prompt_context_and_cache(chat_app, path):
    client = chat_app
    alice = client.post("/api/auth/login", json={"token": "test-alice"}).json()["access_token"]

    def ask(token, question, key):
        payload = {"question": question, "messages": [{"role": "user", "content": question}], "stream": False}
        response = client.post(path, headers={**_headers(token), "X-Idempotency-Key": key}, json=payload)
        assert response.status_code == 200
        return response.text

    assert "alpha-marker" in ask(alice, "alpha-marker", "shared")
    assert "alpha-marker" in ask("test-alice", "retry", "shared")
    bob = ask("test-bob", "beta-marker", "shared")
    assert "beta-marker" in bob and "alpha-marker" not in bob
    followup = ask("test-alice", "followup", "next")
    assert "alpha-marker" in followup and "beta-marker" not in followup
    assert _recent(client, alice) == ["alpha-marker", "followup"]
    assert _recent(client, "test-bob") == ["beta-marker"]
    assert not current_owner()


def test_fast_answers_and_static_roles_cannot_share_history(chat_app, monkeypatch):
    monkeypatch.setattr(api, "_try_fast_generic_answer", lambda prompt: "short answer")
    body = {"prompt": "admin-only", "stream": False}
    assert chat_app.post("/api/generate", headers=_headers("qa-admin"), json=body).status_code == 200
    assert _recent(chat_app, "qa-admin") == ["admin-only"]
    assert _recent(chat_app, "qa-viewer") == []
    monkeypatch.setattr(auth, "_READONLY_OPEN", True)
    assert chat_app.get("/api/chat/history").status_code == 401
    assert chat_app.post("/analyze", json={"question": "missing credentials"}).status_code == 401
    assert chat_app.post("/v1/chat/completions", json={}).status_code == 401


def test_auth_disabled_never_shares_conversations_or_cache(chat_app, monkeypatch):
    monkeypatch.setattr(auth, "_AUTH_ENABLED", False)
    for question in ("first", "second"):
        result = chat_app.post("/analyze", json={"question": question, "idempotency_key": "repeated"})
        assert result.status_code == 200 and result.json()["response"] == "reply to " + question
    assert not api._CHAT_IDEMPOTENCY_CACHE
    assert chat_app.get("/api/chat/history").json() == {"turns": []}


def _send(client, path, token, text):
    payload = {"question": text, "messages": [{"role": "user", "content": text}], "stream": False}
    response = client.post(path, headers={**_headers(token), "X-Idempotency-Key": "overlap"}, json=payload)
    assert response.status_code == 200
    return response.json()


@pytest.mark.parametrize("path", ["/api/chat", "/analyze", "/api/analyze", "/v1/chat/completions"])
def test_overlapping_retry_does_not_duplicate_a_turn_or_block_another_owner(chat_app, monkeypatch, path):
    started = threading.Event()
    finish = threading.Event()
    retry_arrived = threading.Event()
    calls = []
    key_for = api._chat_cache_key

    def observe_key(request, key):
        if request.headers.get("Authorization") == "Bearer test-alice":
            retry_arrived.set()
        return key_for(request, key)

    def delayed(prompt):
        calls.append(prompt)
        if prompt == "slow":
            started.set()
            assert finish.wait(8)
        return "reply " + prompt

    monkeypatch.setattr(api, "_chat_cache_key", observe_key)
    monkeypatch.setattr(agent, "_analyze_impl", delayed)
    alice = chat_app.post("/api/auth/login", json={"token": "test-alice"}).json()["access_token"]
    with ThreadPoolExecutor(max_workers=2) as requests:
        first = requests.submit(_send, chat_app, path, alice, "slow")
        try:
            assert started.wait(5)
            retry = requests.submit(_send, chat_app, path, "test-alice", "slow")
            assert retry_arrived.wait(5)
            assert "reply other" in str(_send(chat_app, path, "test-bob", "other"))
            assert _recent(chat_app, "test-bob") == ["other"]
        finally:
            finish.set()
        assert first.result(timeout=5) == retry.result(timeout=5)
    assert calls.count("slow") == 1
    assert _recent(chat_app, alice) == ["slow"]
    assert _recent(chat_app, "test-bob") == ["other"]


@pytest.mark.parametrize("path", ["/analyze", "/api/analyze", "/api/chat", "/api/chat/completions"])
@pytest.mark.parametrize("error", ["ERROR: model unavailable", "**General Assistant Unavailable**\nRetry later"])
def test_returned_error_is_retryable_without_polluting_conversation(chat_app, monkeypatch, path, error):
    replies = iter([error, "successful answer"])
    monkeypatch.setattr(agent, "_analyze_impl", lambda prompt: next(replies))
    question = "explain the current workload"
    _send(chat_app, path, "test-alice", question)
    assert _recent(chat_app, "test-alice") == []
    assert not api._CHAT_IDEMPOTENCY_CACHE
    _send(chat_app, path, "test-alice", question)
    _send(chat_app, path, "test-alice", question)
    assert _recent(chat_app, "test-alice") == [question]
    assert _recent(chat_app, "test-bob") == []


def test_timed_out_analysis_cannot_append_late_history_or_poison_retry(chat_app, monkeypatch):
    started = threading.Event()
    finish = threading.Event()

    def delayed(prompt):
        started.set()
        assert finish.wait(5)
        return "unseen answer"

    monkeypatch.setattr(agent, "_analyze_impl", delayed)
    monkeypatch.setattr(api, "_ANALYZE_TIMEOUT", 0.2)
    with ThreadPoolExecutor(max_workers=1) as worker:
        monkeypatch.setattr(api, "_executor", worker)
        try:
            result = _send(chat_app, "/analyze", "test-alice", "late")
            assert started.is_set() and "timed out" in result["response"]
        finally:
            finish.set()
        worker.submit(lambda: None).result(timeout=3)
        assert _recent(chat_app, "test-alice") == []
        monkeypatch.setattr(agent, "_analyze_impl", lambda prompt: "fresh reply")
        assert _send(chat_app, "/analyze", "test-alice", "late")["response"] == "fresh reply"
    assert _recent(chat_app, "test-alice") == ["late"]
    assert _recent(chat_app, "test-bob") == []


def test_disconnected_retry_does_not_cancel_shared_response(chat_app):
    async def exercise():
        started, complete = asyncio.Event(), asyncio.Event()
        key = ("owner", "/api/chat", "disconnected")
        calls = []

        async def produce():
            calls.append(True)
            started.set()
            await complete.wait()
            return "done"

        first = asyncio.create_task(api._chat_once(key, produce))
        await started.wait()
        retry = asyncio.create_task(api._chat_once(key, produce))
        await asyncio.sleep(0)
        retry.cancel()
        with pytest.raises(asyncio.CancelledError):
            await retry
        complete.set()
        assert await first == ("done", False)
        assert await api._chat_once(key, produce) == ("done", True)
        assert len(calls) == 1 and key not in api._CHAT_IN_FLIGHT

    asyncio.run(exercise())


def test_reopened_history_rejects_stale_session_after_signing_key_rotation(chat_app, monkeypatch, tmp_path):
    def login(name):
        return chat_app.post("/api/auth/login", json={"token": name}).json()["access_token"]

    original = login("test-alice")
    _send(chat_app, "/analyze", original, "before restart")
    monkeypatch.setattr(ChatHistory, "_instance", ChatHistory(str(tmp_path / "history.db")))
    monkeypatch.setattr(api, "_CHAT_IDEMPOTENCY_CACHE", {})
    monkeypatch.setattr(auth, "_SESSION_SECRET", "new-test-signing-key")
    assert chat_app.get("/api/chat/history", headers=_headers(original)).status_code == 401
    assert _recent(chat_app, login("test-bob")) == []
    assert _recent(chat_app, login("test-alice")) == ["before restart"]
