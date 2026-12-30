#!/usr/bin/env python3
"""Contract tests for app authentication and RBAC."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))

AUTH_ENV_KEYS = [
    "AUTH_ENABLED",
    "READONLY_OPEN",
    "ADMIN_TOKEN",
    "VIEWER_TOKEN",
    "APP_SESSION_SECRET",
    "AUTH_SESSION_TTL_SECONDS",
    "RBAC_SERVICE_TOKENS_JSON",
    "RBAC_SERVICE_TOKENS_FILE",
    "AUTH_ROLE_PERMISSIONS_JSON",
    "AUTH_GROUP_ROLE_MAP_JSON",
    "AUTH_DEFAULT_ROLE",
    "AUTH_TRUSTED_PROXY_HEADERS",
    "OIDC_ISSUER_URL",
    "OIDC_JWKS_URL",
    "OIDC_AUDIENCE",
]


def install_fastapi_stub_if_needed():
    try:
        import fastapi  # noqa: F401
        return
    except Exception:
        pass

    fastapi_mod = types.ModuleType("fastapi")
    responses_mod = types.ModuleType("fastapi.responses")

    class HTTPException(Exception):
        def __init__(self, status_code=500, detail="", headers=None):
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail
            self.headers = headers or {}

    class Request:
        pass

    class Status:
        HTTP_401_UNAUTHORIZED = 401
        HTTP_403_FORBIDDEN = 403

    class JSONResponse:
        def __init__(self, content=None, status_code=200, headers=None):
            self.content = content or {}
            self.status_code = status_code
            self.headers = headers or {}

    fastapi_mod.HTTPException = HTTPException
    fastapi_mod.Request = Request
    fastapi_mod.status = Status
    responses_mod.JSONResponse = JSONResponse
    sys.modules["fastapi"] = fastapi_mod
    sys.modules["fastapi.responses"] = responses_mod


def load_auth(**env):
    install_fastapi_stub_if_needed()
    for key in AUTH_ENV_KEYS:
        os.environ.pop(key, None)
    os.environ.update({key: str(value) for key, value in env.items()})
    if "auth" in sys.modules:
        return importlib.reload(sys.modules["auth"])
    return importlib.import_module("auth")


def make_request(path="/api/security/scan", method="POST", headers=None):
    class URL:
        def __init__(self, path):
            self.path = path

    class DummyRequest:
        def __init__(self):
            self.url = URL(path)
            self.method = method
            self.headers = headers or {}

    return DummyRequest()


def assert_true(value, message):
    if not value:
        raise AssertionError(message)


def main() -> int:
    auth = load_auth(
        AUTH_ENABLED="true",
        READONLY_OPEN="false",
        ADMIN_TOKEN="admin-secret",
        VIEWER_TOKEN="viewer-secret",
        APP_SESSION_SECRET="unit-test-session-secret",
    )

    admin = auth.identity_from_token("admin-secret")
    viewer = auth.identity_from_token("viewer-secret")
    assert_true(admin and admin.has_permission("remediation:execute"), "admin must execute remediation")
    assert_true(viewer and viewer.has_permission("cluster:read"), "viewer must read cluster data")
    assert_true(not viewer.has_permission("maintenance:write"), "viewer must not write maintenance")
    assert_true(
        auth.required_permission_for_path("/api/remediation/execute", "POST") == "remediation:execute",
        "remediation execute route must require remediation:execute",
    )
    assert_true(
        auth.required_permission_for_path("/api/security/scan", "POST") == "security:scan",
        "security scan route must require security:scan",
    )
    assert_true(
        auth.required_permission_for_path("/api/chat", "POST") == "chat:use",
        "chat route must require chat:use, not admin",
    )
    assert_true(
        auth.required_permission_for_path("/api/viz/heatmap/analyze", "POST") == "visualization:read",
        "visualization analyze route must be readable analysis",
    )

    session = auth.login_with_token("admin-secret")
    session_identity = auth.identity_from_token(session["access_token"])
    assert_true(session_identity and session_identity.has_permission("admin:manage"), "session must preserve admin role")

    service_token = "svc-security-token"
    service_spec = [{
        "name": "security-ci",
        "token_sha256": hashlib.sha256(service_token.encode()).hexdigest(),
        "roles": ["security_auditor"],
        "subject": "ci/security",
    }]
    auth = load_auth(
        AUTH_ENABLED="true",
        READONLY_OPEN="false",
        ADMIN_TOKEN="admin-secret",
        APP_SESSION_SECRET="unit-test-session-secret",
        RBAC_SERVICE_TOKENS_JSON=json.dumps(service_spec),
    )
    svc = auth.identity_from_token(service_token)
    assert_true(svc and svc.has_permission("security:scan"), "security service token must scan")
    assert_true(not svc.has_permission("remediation:execute"), "security service token must not remediate")

    auth = load_auth(
        AUTH_ENABLED="true",
        READONLY_OPEN="false",
        ADMIN_TOKEN="admin-secret",
        APP_SESSION_SECRET="unit-test-session-secret",
        AUTH_TRUSTED_PROXY_HEADERS="true",
        AUTH_GROUP_ROLE_MAP_JSON=json.dumps({"sre-security": ["security_auditor"]}),
    )
    proxy_identity = auth.authenticate_request(make_request(headers={
        "X-Forwarded-User": "alex",
        "X-Forwarded-Groups": "sre-security",
    }))
    assert_true(proxy_identity and proxy_identity.has_permission("security:read"), "proxy group must map to role")
    assert_true(not proxy_identity.has_permission("maintenance:write"), "proxy security role must not maintain")

    print("auth rbac tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
