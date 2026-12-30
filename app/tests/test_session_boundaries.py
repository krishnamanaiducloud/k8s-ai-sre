"""A login may shorten the lifetime of an identity but must never extend it."""

import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import auth


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(value=1_800_000_000)
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: now.value))
    monkeypatch.setattr(auth, "_SESSION_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setattr(auth, "_SESSION_TTL_SECONDS", 600)
    monkeypatch.setattr(auth, "_VIEWER_TOKEN", secrets.token_urlsafe(48))
    monkeypatch.setattr(auth, "_load_service_tokens", lambda: [])
    monkeypatch.setattr(auth, "_oidc_identity", lambda token: None)
    return now


def test_repeated_login_keeps_original_expiration_and_owner(clock):
    first = auth.login_with_token(auth._VIEWER_TOKEN)
    assert first["expires_in"] == 600
    clock.value += 510
    second = auth.login_with_token(first["access_token"])
    assert second["expires_in"] == 90
    assert second["user"]["expires_at"] == first["expires_at"]
    clock.value += 89
    last = auth.login_with_token(second["access_token"])
    assert last["expires_in"] == 1
    owner = auth.chat_owner(auth.identity_from_token(auth._VIEWER_TOKEN))
    assert owner and auth.chat_owner(auth.identity_from_token(last["access_token"])) == owner
    clock.value += 1
    for result in (first, second, last):
        assert auth.identity_from_token(result["access_token"]) is None
    assert auth.login_with_token(auth._VIEWER_TOKEN)["expires_in"] == 600


@pytest.mark.parametrize("kind", ["oidc", "service-token", "session"])
def test_upstream_expiration_caps_short_sessions(clock, kind):
    identity = auth._identity(subject="reader", roles=["viewer"], auth_type=kind, expires_at=clock.value + 7)
    result = auth.issue_session_token(identity)
    assert result["expires_in"] == 7
    clock.value += 7
    with pytest.raises(HTTPException) as error:
        auth.issue_session_token(identity)
    assert error.value.status_code == 401


@pytest.mark.parametrize("field", ["exp", "expires_at"])
def test_service_expiry_is_exclusive_and_invalid_dates_fail_closed(clock, monkeypatch, field):
    service = {"name": "lab", "token": secrets.token_urlsafe(48), "roles": ["viewer"]}
    monkeypatch.setattr(auth, "_load_service_tokens", lambda: [service])
    assert auth.login_with_token(service["token"])["expires_in"] == 600
    for expiry in (clock.value, 0, "invalid-date"):
        service[field] = expiry
        assert auth.identity_from_token(service["token"]) is None
    service[field] = clock.value + 37
    assert auth.login_with_token(service["token"])["expires_in"] == 37
