"""Authentication and application RBAC for the K8s AI SRE API.

Compatibility:
  * AUTH_ENABLED=false keeps the app open for local demos.
  * ADMIN_TOKEN / VIEWER_TOKEN still work.

Production modes:
  * Short-lived app sessions issued by /api/auth/login after a bootstrap token,
    service token, or OIDC JWT is validated.
  * OIDC/JWT verification through issuer/JWKS/audience settings.
  * Trusted reverse-proxy identity headers for OAuth2 Proxy, OpenShift OAuth,
    Keycloak Gatekeeper, or an enterprise ingress.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Iterable, Optional

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse

try:  # Optional. Required only when OIDC/JWKS validation is enabled.
    import jwt
    from jwt import PyJWKClient
except Exception:  # pragma: no cover - optional dependency
    jwt = None
    PyJWKClient = None

log = logging.getLogger(__name__)

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
DEFAULT_TOKEN_FILE = os.path.join(os.environ.get("DATA_DIR", "/data"), "admin_token")

_AUTH_ENABLED = os.environ.get("AUTH_ENABLED", "false").lower() == "true"
_READONLY_OPEN = os.environ.get("READONLY_OPEN", "true").lower() != "false"
_ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
_VIEWER_TOKEN = os.environ.get("VIEWER_TOKEN", "")
_AUTH_TOKEN_FILE = os.environ.get("AUTH_TOKEN_FILE", DEFAULT_TOKEN_FILE)
_ADMIN_TOKEN_SOURCE = "env" if _ADMIN_TOKEN else ""
_GLOBAL_API_AUTH_INSTALLED = False

_SESSION_SECRET = os.environ.get("APP_SESSION_SECRET") or os.environ.get("AUTH_SESSION_SECRET") or ""
_SESSION_TTL_SECONDS = int(os.environ.get("AUTH_SESSION_TTL_SECONDS", "28800") or "28800")
_SESSION_ISSUER = os.environ.get("AUTH_SESSION_ISSUER", "k8s-ai-sre")
_SESSION_AUDIENCE = os.environ.get("AUTH_SESSION_AUDIENCE", "k8s-ai-sre-ui")

_OIDC_ISSUER_URL = os.environ.get("OIDC_ISSUER_URL", "").rstrip("/")
_OIDC_JWKS_URL = os.environ.get("OIDC_JWKS_URL", "")
_OIDC_AUDIENCE = os.environ.get("OIDC_AUDIENCE", "")
_OIDC_ALGORITHMS = [x.strip() for x in os.environ.get("OIDC_ALGORITHMS", "RS256").split(",") if x.strip()]
_OIDC_USERNAME_CLAIM = os.environ.get("OIDC_USERNAME_CLAIM", "preferred_username")
_OIDC_EMAIL_CLAIM = os.environ.get("OIDC_EMAIL_CLAIM", "email")
_OIDC_ROLE_CLAIM = os.environ.get("OIDC_ROLE_CLAIM", "roles")
_OIDC_GROUPS_CLAIM = os.environ.get("OIDC_GROUPS_CLAIM", "groups")
_AUTH_DEFAULT_ROLE = os.environ.get("AUTH_DEFAULT_ROLE", "viewer")
_TRUSTED_PROXY_HEADERS = os.environ.get("AUTH_TRUSTED_PROXY_HEADERS", "false").lower() == "true"


PERMISSION_CATALOG: dict[str, str] = {
    "admin:manage": "Manage application authentication, users, policies, and remote agents.",
    "cluster:read": "Read Kubernetes cluster inventory, health, resources, and events.",
    "cluster:write": "Perform cluster write operations not covered by a narrower permission.",
    "chat:use": "Use RCA chat and natural-language diagnostics.",
    "topology:read": "View topology graphs and resource relationships.",
    "traces:read": "View traces, service maps, dependencies, and trace-derived findings.",
    "logs:read": "View logs and log-derived diagnostics.",
    "visualization:read": "View visualization gallery, dashboards, and chart data.",
    "visualization:write": "Create, edit, save, import, or export visualizations and dashboards.",
    "blueprint:read": "View Platform Blueprint Studio architecture models and exports.",
    "blueprint:write": "Generate, edit, reverse engineer, validate, diff, or export blueprints.",
    "dockerfile:read": "View Dockerfile Generator catalog and generated artifacts.",
    "dockerfile:generate": "Generate Dockerfiles and related Kubernetes/security artifacts.",
    "security:read": "View security, compliance, RBAC, network policy, and supply-chain data.",
    "security:scan": "Run security, RBAC, image, or compliance scans.",
    "security:write": "Configure security scanners, credentials, and policy settings.",
    "finops:read": "View cost, right-sizing, and capacity information.",
    "finops:write": "Change FinOps configuration or cost settings.",
    "gitops:read": "View GitOps, drift, Helm, and multi-cluster state.",
    "gitops:write": "Run GitOps, Helm, drift, or multi-cluster write operations.",
    "maintenance:read": "View maintenance windows and suppressed alerts.",
    "maintenance:write": "Create or change maintenance windows.",
    "reactive:read": "View reactive mode status and automation state.",
    "reactive:write": "Change reactive mode, webhooks, and automation settings.",
    "rag:read": "Query and view RAG knowledge status and documents.",
    "rag:write": "Initialize, import, refresh, or remove RAG knowledge.",
    "synthetic:read": "View synthetic probes, SLOs, and probe history.",
    "synthetic:write": "Create, run, import, update, or delete synthetic probes.",
    "remediation:read": "View recommendations and remediation history.",
    "remediation:execute": "Execute, approve, supersede, or roll back remediation actions.",
    "incident:read": "View incidents, runbooks, anomaly findings, and RCA sessions.",
    "incident:write": "Resolve findings, update incidents, and create external tickets.",
    "integrations:read": "View external integration status and metadata.",
    "integrations:write": "Configure or invoke external integrations.",
}

READ_PERMISSIONS = sorted(p for p in PERMISSION_CATALOG if p.endswith(":read") or p in {"chat:use"})

DEFAULT_ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "sre_operator": {
        "cluster:read",
        "chat:use",
        "topology:read",
        "traces:read",
        "logs:read",
        "visualization:read",
        "visualization:write",
        "blueprint:read",
        "blueprint:write",
        "dockerfile:read",
        "dockerfile:generate",
        "security:read",
        "finops:read",
        "gitops:read",
        "maintenance:read",
        "maintenance:write",
        "reactive:read",
        "reactive:write",
        "rag:read",
        "synthetic:read",
        "synthetic:write",
        "remediation:read",
        "remediation:execute",
        "incident:read",
        "incident:write",
        "integrations:read",
    },
    "incident_responder": {
        "cluster:read",
        "chat:use",
        "topology:read",
        "traces:read",
        "logs:read",
        "visualization:read",
        "maintenance:read",
        "remediation:read",
        "incident:read",
        "incident:write",
        "integrations:read",
    },
    "security_auditor": {
        "cluster:read",
        "topology:read",
        "traces:read",
        "logs:read",
        "visualization:read",
        "security:read",
        "security:scan",
        "rag:read",
        "incident:read",
        "integrations:read",
    },
    "platform_engineer": {
        "cluster:read",
        "chat:use",
        "topology:read",
        "traces:read",
        "logs:read",
        "visualization:read",
        "visualization:write",
        "blueprint:read",
        "blueprint:write",
        "dockerfile:read",
        "dockerfile:generate",
        "security:read",
        "finops:read",
        "gitops:read",
        "gitops:write",
        "rag:read",
        "synthetic:read",
        "synthetic:write",
        "incident:read",
        "integrations:read",
    },
    "finops": {
        "cluster:read",
        "visualization:read",
        "finops:read",
        "finops:write",
        "topology:read",
        "incident:read",
    },
    "viewer": set(READ_PERMISSIONS),
}


@dataclass(frozen=True)
class Identity:
    subject: str
    display_name: str
    roles: tuple[str, ...]
    permissions: tuple[str, ...]
    auth_type: str
    email: str = ""
    groups: tuple[str, ...] = field(default_factory=tuple)
    token_id: str = ""
    expires_at: int | None = None
    claims: dict[str, Any] = field(default_factory=dict)

    def has_permission(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    def to_public(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "display_name": self.display_name,
            "email": self.email,
            "roles": list(self.roles),
            "permissions": list(self.permissions),
            "groups": list(self.groups),
            "auth_type": self.auth_type,
            "token_id": self.token_id,
            "expires_at": self.expires_at,
        }


def _read_token_file(path: str) -> str:
    try:
        if not path or not os.path.exists(path):
            return ""
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except Exception as exc:
        log.warning("auth: unable to read AUTH_TOKEN_FILE=%s: %s", path, exc)
        return ""


def _write_token_file(path: str, token: str) -> bool:
    try:
        if not path:
            return False
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
        return True
    except Exception as exc:
        log.warning("auth: unable to persist generated admin token to %s: %s", path, exc)
        return False


if _AUTH_ENABLED and not _ADMIN_TOKEN:
    _ADMIN_TOKEN = _read_token_file(_AUTH_TOKEN_FILE)
    if _ADMIN_TOKEN:
        _ADMIN_TOKEN_SOURCE = "file"
        log.warning("auth: ADMIN_TOKEN not set; loaded admin token from %s", _AUTH_TOKEN_FILE)
    else:
        _ADMIN_TOKEN = secrets.token_urlsafe(32)
        if _write_token_file(_AUTH_TOKEN_FILE, _ADMIN_TOKEN):
            _ADMIN_TOKEN_SOURCE = "generated-file"
            log.warning("auth: ADMIN_TOKEN not set; generated and persisted admin token at %s", _AUTH_TOKEN_FILE)
        else:
            _ADMIN_TOKEN_SOURCE = "generated-memory"
            log.warning(
                "auth: ADMIN_TOKEN not set and AUTH_TOKEN_FILE is unavailable; generated one-time in-memory admin token."
            )

if _AUTH_ENABLED and not _SESSION_SECRET:
    _SESSION_SECRET = secrets.token_urlsafe(48)
    log.warning("auth: APP_SESSION_SECRET not set; generated in-memory session key. Set it in production.")


def _json_env(name: str, default: Any) -> Any:
    raw = os.environ.get(name, "")
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception as exc:
        log.warning("auth: invalid JSON in %s: %s", name, exc)
        return default


def _read_json_file(path: str, default: Any) -> Any:
    try:
        if not path:
            return default
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except Exception as exc:
        log.warning("auth: unable to read JSON file %s: %s", path, exc)
        return default


def _coerce_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [x.strip() for x in value.replace(";", ",").split(",") if x.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(x).strip() for x in value if str(x).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _secure_equals(left: str, right: str) -> bool:
    return bool(left) and bool(right) and secrets.compare_digest(left, right)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def _session_encode(payload: dict[str, Any]) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    signing_input = ".".join(
        [
            _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8")),
            _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")),
        ]
    )
    signature = hmac.new(_SESSION_SECRET.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(signature)}"


def _session_decode(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    signing_input = ".".join(parts[:2])
    expected = hmac.new(_SESSION_SECRET.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    actual = _b64url_decode(parts[2])
    if not hmac.compare_digest(expected, actual):
        raise ValueError("bad signature")
    header = json.loads(_b64url_decode(parts[0]))
    if header.get("alg") != "HS256":
        raise ValueError("unsupported session algorithm")
    payload = json.loads(_b64url_decode(parts[1]))
    now = int(time.time())
    if payload.get("iss") != _SESSION_ISSUER or payload.get("aud") != _SESSION_AUDIENCE:
        raise ValueError("bad issuer or audience")
    if int(payload.get("exp", 0)) <= now:
        raise ValueError("session expired")
    if payload.get("typ") != "sre-session":
        raise ValueError("not an app session")
    return payload


def _load_role_permissions() -> dict[str, set[str]]:
    merged = {role: set(perms) for role, perms in DEFAULT_ROLE_PERMISSIONS.items()}
    custom = _json_env("AUTH_ROLE_PERMISSIONS_JSON", {})
    if isinstance(custom, dict):
        for role, perms in custom.items():
            role_key = str(role).strip()
            if role_key:
                merged[role_key] = set(_coerce_list(perms))
    return merged


ROLE_PERMISSIONS = _load_role_permissions()


def permissions_for_roles(roles: Iterable[str]) -> set[str]:
    permissions: set[str] = set()
    for role in roles:
        permissions.update(ROLE_PERMISSIONS.get(str(role), set()))
    return permissions


def _normalize_roles(raw_roles: Iterable[str]) -> tuple[str, ...]:
    roles: list[str] = []
    for role in raw_roles:
        r = str(role).strip()
        if not r:
            continue
        # Accept common IdP forms such as sre-admins -> admin via group map,
        # and keep custom role names for AUTH_ROLE_PERMISSIONS_JSON.
        if r not in roles:
            roles.append(r)
    if not roles and _AUTH_DEFAULT_ROLE:
        roles = [_AUTH_DEFAULT_ROLE]
    return tuple(roles)


def _identity(
    *,
    subject: str,
    roles: Iterable[str],
    auth_type: str,
    display_name: str = "",
    email: str = "",
    groups: Iterable[str] = (),
    token_id: str = "",
    expires_at: int | None = None,
    claims: dict[str, Any] | None = None,
) -> Identity:
    normalized_roles = _normalize_roles(roles)
    permissions = permissions_for_roles(normalized_roles)
    return Identity(
        subject=subject,
        display_name=display_name or subject,
        roles=normalized_roles,
        permissions=tuple(sorted(permissions)),
        auth_type=auth_type,
        email=email,
        groups=tuple(_coerce_list(groups)),
        token_id=token_id,
        expires_at=expires_at,
        claims=claims or {},
    )


def _claim_at(payload: dict[str, Any], path: str, default: Any = None) -> Any:
    cur: Any = payload
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def _load_group_role_map() -> dict[str, list[str]]:
    raw = _json_env("AUTH_GROUP_ROLE_MAP_JSON", {})
    if not isinstance(raw, dict):
        return {}
    return {str(group): _coerce_list(roles) for group, roles in raw.items()}


GROUP_ROLE_MAP = _load_group_role_map()


def _roles_from_claims(claims: dict[str, Any]) -> tuple[str, ...]:
    roles = _coerce_list(_claim_at(claims, _OIDC_ROLE_CLAIM, []))
    # Keycloak-friendly fallback.
    roles.extend(_coerce_list(_claim_at(claims, "realm_access.roles", [])))
    groups = _coerce_list(_claim_at(claims, _OIDC_GROUPS_CLAIM, []))
    for group in groups:
        roles.extend(GROUP_ROLE_MAP.get(group, []))
    return _normalize_roles(roles)


def _extract_token(request: Request) -> Optional[str]:
    token = request.headers.get("X-API-Token")
    if token:
        return token
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return None


def _is_admin(token: str) -> bool:
    return _secure_equals(token, _ADMIN_TOKEN)


def _is_viewer(token: str) -> bool:
    if _is_admin(token):
        return True
    return _secure_equals(token, _VIEWER_TOKEN)


def _legacy_token_identity(token: str) -> Identity | None:
    if _is_admin(token):
        return _identity(subject="token:admin", display_name="Admin Token", roles=["admin"], auth_type="static-token")
    if _secure_equals(token, _VIEWER_TOKEN):
        return _identity(
            subject="token:viewer", display_name="Viewer Token", roles=["viewer"], auth_type="static-token"
        )
    return None


@lru_cache(maxsize=1)
def _load_service_tokens() -> list[dict[str, Any]]:
    data: Any = _json_env("RBAC_SERVICE_TOKENS_JSON", None)
    if data is None:
        data = _read_json_file(os.environ.get("RBAC_SERVICE_TOKENS_FILE", ""), [])
    if isinstance(data, dict) and "tokens" in data:
        data = data.get("tokens")
    if isinstance(data, dict):
        rows = []
        for name, spec in data.items():
            if isinstance(spec, dict):
                row = dict(spec)
                row.setdefault("name", name)
                rows.append(row)
        data = rows
    if not isinstance(data, list):
        return []
    return [row for row in data if isinstance(row, dict)]


def _parse_expires_at(value: Any) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value))
    except ValueError:
        pass
    try:
        text = str(value).replace("Z", "+00:00")
        return int(datetime.fromisoformat(text).timestamp())
    except Exception:
        return None


def _service_token_identity(token: str) -> Identity | None:
    token_hash = _sha256(token)
    now = int(time.time())
    for row in _load_service_tokens():
        expected_hash = str(row.get("token_sha256") or row.get("sha256") or "").strip()
        raw_token = str(row.get("token") or "").strip()
        matched = _secure_equals(token_hash, expected_hash) or _secure_equals(token, raw_token)
        if not matched:
            continue
        expiry = row.get("expires_at")
        if expiry in (None, ""):
            expiry = row.get("exp")
        expires_at = _parse_expires_at(expiry)
        if expiry not in (None, "") and (expires_at is None or expires_at <= now):
            log.warning("auth: expired service token used: %s", row.get("name") or row.get("subject") or "unknown")
            return None
        return _identity(
            subject=str(row.get("subject") or row.get("name") or "service-token"),
            display_name=str(row.get("display_name") or row.get("name") or row.get("subject") or "Service Token"),
            email=str(row.get("email") or ""),
            roles=_coerce_list(row.get("roles") or _AUTH_DEFAULT_ROLE),
            groups=_coerce_list(row.get("groups")),
            token_id=str(row.get("id") or row.get("name") or "")[:80],
            auth_type="service-token",
            expires_at=expires_at,
            claims={k: v for k, v in row.items() if k not in {"token", "token_sha256", "sha256"}},
        )
    return None


def _session_identity(token: str) -> Identity | None:
    if not _SESSION_SECRET:
        return None
    try:
        payload = _session_decode(token)
    except Exception:
        return None
    return _identity(
        subject=str(payload.get("sub") or "session"),
        display_name=str(payload.get("name") or payload.get("sub") or "Session"),
        email=str(payload.get("email") or ""),
        roles=_coerce_list(payload.get("roles")),
        groups=_coerce_list(payload.get("groups")),
        token_id=str(payload.get("jti") or ""),
        auth_type="session",
        expires_at=int(payload.get("exp", 0)),
        claims=payload,
    )


@lru_cache(maxsize=1)
def _discover_jwks_url() -> str:
    if _OIDC_JWKS_URL:
        return _OIDC_JWKS_URL
    if not _OIDC_ISSUER_URL:
        return ""
    try:
        with urllib.request.urlopen(f"{_OIDC_ISSUER_URL}/.well-known/openid-configuration", timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))
            return str(data.get("jwks_uri") or "")
    except Exception as exc:
        log.warning("auth: OIDC discovery failed for issuer %s: %s", _OIDC_ISSUER_URL, exc)
        return ""


@lru_cache(maxsize=1)
def _jwks_client():
    if jwt is None or PyJWKClient is None:
        return None
    jwks_url = _discover_jwks_url()
    if not jwks_url:
        return None
    return PyJWKClient(jwks_url)


def _oidc_identity(token: str) -> Identity | None:
    if not (_OIDC_ISSUER_URL or _OIDC_JWKS_URL):
        return None
    if jwt is None:
        log.warning("auth: OIDC is configured but PyJWT is not installed")
        return None
    try:
        client = _jwks_client()
        if client is None:
            return None
        signing_key = client.get_signing_key_from_jwt(token)
        options = {"verify_aud": bool(_OIDC_AUDIENCE), "verify_iss": bool(_OIDC_ISSUER_URL)}
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=_OIDC_ALGORITHMS,
            audience=_OIDC_AUDIENCE or None,
            issuer=_OIDC_ISSUER_URL or None,
            options=options,
        )
    except Exception as exc:
        log.debug("auth: OIDC token rejected: %s", exc)
        return None
    subject = str(claims.get("sub") or _claim_at(claims, _OIDC_USERNAME_CLAIM, "oidc-user"))
    return _identity(
        subject=subject,
        display_name=str(_claim_at(claims, _OIDC_USERNAME_CLAIM, claims.get("name") or subject)),
        email=str(_claim_at(claims, _OIDC_EMAIL_CLAIM, "")),
        roles=_roles_from_claims(claims),
        groups=_coerce_list(_claim_at(claims, _OIDC_GROUPS_CLAIM, [])),
        auth_type="oidc",
        expires_at=_parse_expires_at(claims.get("exp")),
        claims=claims,
    )


def _proxy_identity(request: Request) -> Identity | None:
    if not _TRUSTED_PROXY_HEADERS:
        return None
    headers = request.headers
    user = (
        headers.get("X-Forwarded-User") or headers.get("X-Auth-Request-User") or headers.get("X-Remote-User") or ""
    ).strip()
    if not user:
        return None
    email = headers.get("X-Forwarded-Email") or headers.get("X-Auth-Request-Email") or ""
    groups = _coerce_list(headers.get("X-Forwarded-Groups") or headers.get("X-Auth-Request-Groups") or "")
    roles = _coerce_list(headers.get("X-Forwarded-Roles") or headers.get("X-Auth-Request-Roles") or "")
    for group in groups:
        roles.extend(GROUP_ROLE_MAP.get(group, []))
    return _identity(
        subject=user,
        display_name=headers.get("X-Forwarded-Preferred-Username") or user,
        email=email,
        groups=groups,
        roles=roles or [_AUTH_DEFAULT_ROLE],
        auth_type="trusted-proxy",
        claims={"headers": "trusted-proxy"},
    )


def identity_from_token(token: str) -> Identity | None:
    """Authenticate a bearer/API token without a Request object."""
    if not token:
        return None
    return (
        _session_identity(token)
        or _legacy_token_identity(token)
        or _service_token_identity(token)
        or _oidc_identity(token)
    )


def authenticate_request(request: Request) -> Identity | None:
    if not _AUTH_ENABLED:
        return _identity(subject="auth-disabled", display_name="Auth Disabled", roles=["admin"], auth_type="disabled")
    token = _extract_token(request)
    identity = identity_from_token(token or "")
    if identity:
        return identity
    return _proxy_identity(request)


def chat_owner(identity: Identity | None) -> str | None:
    """Derive history ownership only from the verified principal, never from a client-supplied chat ID."""
    if not identity or not identity.subject.strip():
        return None
    kind = identity.auth_type
    if kind == "session":
        # Only _session_identity supplies these verified claims. Old sessions without
        # provider information cannot safely inherit another identity's history.
        owner = identity.claims.get("chat_owner")
        return owner if isinstance(owner, str) and len(owner) == 64 else None
    issuer = ""
    if kind == "oidc":
        issuer = identity.claims.get("iss")
        if not isinstance(issuer, str) or not issuer.strip() or identity.claims.get("sub") != identity.subject:
            return None
    elif kind == "service-token":
        if identity.subject == "service-token":
            return None
    elif kind not in {"static-token", "trusted-proxy"}:
        return None
    return _sha256(json.dumps([kind, issuer, identity.subject], separators=(",", ":")))


def issue_session_token(identity: Identity) -> dict[str, Any]:
    if not _SESSION_SECRET:
        raise HTTPException(status_code=500, detail="APP_SESSION_SECRET is not configured.")
    now = int(time.time())
    exp = now + max(300, _SESSION_TTL_SECONDS)
    # A short-lived service, OIDC or app session must not become a longer
    # credential when exchanged through the same login form a second time.
    if identity.expires_at is not None:
        exp = min(exp, identity.expires_at)
        if exp <= now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="The sign-in credential has expired.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    payload = {
        "iss": _SESSION_ISSUER,
        "aud": _SESSION_AUDIENCE,
        "typ": "sre-session",
        "sub": identity.subject,
        "name": identity.display_name,
        "email": identity.email,
        "roles": list(identity.roles),
        "groups": list(identity.groups),
        "auth_type": identity.auth_type,
        "chat_owner": chat_owner(identity),
        "iat": now,
        "exp": exp,
        "jti": secrets.token_urlsafe(12),
    }
    token = _session_encode(payload)
    session_identity = _session_identity(token) or identity
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_at": exp,
        "expires_in": exp - now,
        "user": session_identity.to_public(),
    }


def login_with_token(token: str) -> dict[str, Any]:
    identity = identity_from_token(token)
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin, viewer, service, session, or OIDC token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return issue_session_token(identity)


def has_permission(identity: Identity | None, permission: str) -> bool:
    if not _AUTH_ENABLED:
        return True
    return bool(identity and identity.has_permission(permission))


def _auth_required_error(required_permission: str | None = None) -> JSONResponse:
    detail = "Authentication required."
    if required_permission:
        detail = f"Authentication required for permission {required_permission}."
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"detail": detail, "required_permission": required_permission},
        headers={"WWW-Authenticate": "Bearer"},
    )


def _authz_error(identity: Identity, required_permission: str) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={
            "detail": f"Permission denied. Required permission: {required_permission}.",
            "required_permission": required_permission,
            "user": identity.to_public(),
        },
    )


def _raise_auth_required(required_permission: str | None = None) -> None:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required."
        if not required_permission
        else f"Authentication required for {required_permission}.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _raise_forbidden(required_permission: str) -> None:
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Permission denied. Required permission: {required_permission}.",
    )


def require_permission(permission: str) -> Callable[[Request], Any]:
    async def dependency(request: Request) -> Identity | None:
        if not _AUTH_ENABLED:
            identity = authenticate_request(request)
            request.state.identity = identity
            return identity
        identity = authenticate_request(request)
        if not identity:
            _raise_auth_required(permission)
        if not identity.has_permission(permission):
            _raise_forbidden(permission)
        request.state.identity = identity
        return identity

    return dependency


async def require_write(request: Request) -> Identity | None:
    if not _AUTH_ENABLED:
        identity = authenticate_request(request)
        request.state.identity = identity
        return identity
    permission = required_permission_for_request(request) or "admin:manage"
    identity = authenticate_request(request)
    if not identity:
        _raise_auth_required(permission)
    if not identity.has_permission(permission):
        _raise_forbidden(permission)
    request.state.identity = identity
    return identity


async def require_read(request: Request) -> Identity | None:
    if not _AUTH_ENABLED or _READONLY_OPEN:
        identity = authenticate_request(request)
        request.state.identity = identity
        return identity
    permission = required_permission_for_request(request) or "cluster:read"
    identity = authenticate_request(request)
    if not identity:
        _raise_auth_required(permission)
    if not identity.has_permission(permission):
        _raise_forbidden(permission)
    request.state.identity = identity
    return identity


async def optional_auth(request: Request) -> Optional[str]:
    identity = authenticate_request(request)
    if not identity:
        return None
    return identity.roles[0] if identity.roles else None


async def optional_identity(request: Request) -> Identity | None:
    return authenticate_request(request)


def _path_matches(pattern: str, path: str) -> bool:
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatch(path, pattern)
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


WRITE_POLICY_RULES: list[tuple[str, str, str]] = [
    ("*", "/api/admin*", "admin:manage"),
    ("*", "/api/auth/users*", "admin:manage"),
    ("POST", "/api/generate*", "chat:use"),
    ("POST", "/api/chat*", "chat:use"),
    ("POST", "/api/rca*", "chat:use"),
    ("POST", "/api/correlation*", "incident:read"),
    ("POST", "/api/remediation*", "remediation:execute"),
    ("POST", "/api/decisions/execute*", "remediation:execute"),
    ("POST", "/api/decisions/supersede*", "remediation:execute"),
    ("POST", "/api/decisions/decide*", "remediation:read"),
    ("POST", "/api/gitops-reconcile/analyze*", "gitops:read"),
    ("POST", "/api/helm*", "gitops:write"),
    ("POST", "/api/gitops*", "gitops:write"),
    ("POST", "/api/multi-cluster/register-from-*", "admin:manage"),
    ("PUT", "/api/multi-cluster/update*", "gitops:write"),
    ("DELETE", "/api/multi-cluster/remove*", "gitops:write"),
    ("POST", "/api/multi-cluster*", "gitops:write"),
    ("POST", "/api/drift*", "gitops:write"),
    ("POST", "/api/security/scan*", "security:scan"),
    ("POST", "/api/security/scanners/*/scan*", "security:scan"),
    ("POST", "/api/security*", "security:write"),
    ("POST", "/api/rbac*", "security:scan"),
    ("POST", "/api/rbac-attack*", "security:scan"),
    ("POST", "/api/supply-chain*", "security:scan"),
    ("POST", "/api/compliance*", "security:scan"),
    ("POST", "/api/netpol*", "security:scan"),
    ("POST", "/api/maintenance*", "maintenance:write"),
    ("POST", "/api/synthetic*", "synthetic:write"),
    ("PUT", "/api/synthetic*", "synthetic:write"),
    ("DELETE", "/api/synthetic*", "synthetic:write"),
    ("POST", "/api/platform-blueprint*", "blueprint:write"),
    ("POST", "/api/dockerfile*", "dockerfile:generate"),
    ("POST", "/api/viz/*/analyze*", "visualization:read"),
    ("POST", "/api/viz/query*", "visualization:read"),
    ("POST", "/api/viz*", "visualization:write"),
    ("POST", "/api/visualization*", "visualization:write"),
    ("POST", "/api/rag/query*", "rag:read"),
    ("POST", "/api/rag*", "rag:write"),
    ("POST", "/api/reactive*", "reactive:write"),
    ("POST", "/api/integrations*", "integrations:write"),
    ("POST", "/api/incidents*", "incident:write"),
    ("POST", "/api/anomalies*", "incident:write"),
    ("POST", "/api/insights/auto-patch*", "remediation:execute"),
    ("POST", "/api/insights*", "incident:read"),
    ("POST", "/api/capacity/analyze*", "finops:read"),
    ("POST", "/api/finops*", "finops:write"),
    ("POST", "/api/chaos/run*", "remediation:execute"),
    ("POST", "/api/chaos*", "remediation:read"),
    ("POST", "/api/policy/scan*", "security:scan"),
    ("POST", "/api/policy/generate*", "security:scan"),
    ("POST", "/api/events*", "incident:read"),
    ("POST", "/api/severity*", "incident:read"),
    ("POST", "/api/playbook*", "incident:read"),
    ("POST", "/api/commercial*", "cluster:read"),
    ("POST", "/api/predictive*", "cluster:read"),
    ("POST", "/api/scaling*", "cluster:read"),
    ("POST", "/api/diff*", "cluster:read"),
    ("POST", "/api/runbook*", "incident:write"),
    ("POST", "/api/slo*", "incident:write"),
    ("POST", "/api/oncall*", "incident:read"),
    ("POST", "/api/mesh*", "topology:read"),
    ("POST", "/api/vs/analyze*", "topology:read"),
    ("POST", "/api/gateway/analyze*", "topology:read"),
    ("POST", "/api/networking/diagnose*", "topology:read"),
    ("POST", "/api/drain-plan*", "remediation:read"),
    ("POST", "/api/ai/remediation/analyze*", "remediation:read"),
    ("POST", "/api/ai/*/analyze*", "cluster:read"),
    ("POST", "/api/*/analyze*", "cluster:read"),
    ("POST", "/api/*/snapshot*", "cluster:read"),
    ("POST", "/api/*/simulate*", "cluster:read"),
    ("POST", "/api/*/diagnose*", "cluster:read"),
    ("POST", "/api/remote-agent/generate-token*", "admin:manage"),
    ("DELETE", "/api/remote-agent/remove*", "admin:manage"),
    ("POST", "/api/remote-agent*", "admin:manage"),
]

READ_POLICY_RULES: list[tuple[str, str]] = [
    ("/api/auth*", "cluster:read"),
    ("/api/cluster*", "cluster:read"),
    ("/api/k8s*", "cluster:read"),
    ("/api/nodes*", "cluster:read"),
    ("/api/resources*", "cluster:read"),
    ("/api/topology*", "topology:read"),
    ("/api/traces*", "traces:read"),
    ("/api/logs*", "logs:read"),
    ("/api/viz*", "visualization:read"),
    ("/api/platform-blueprint*", "blueprint:read"),
    ("/api/dockerfile*", "dockerfile:read"),
    ("/api/security*", "security:read"),
    ("/api/rbac*", "security:read"),
    ("/api/rbac-attack*", "security:read"),
    ("/api/compliance*", "security:read"),
    ("/api/netpol*", "security:read"),
    ("/api/supply-chain*", "security:read"),
    ("/api/finops*", "finops:read"),
    ("/api/gitops*", "gitops:read"),
    ("/api/drift*", "gitops:read"),
    ("/api/multi-cluster*", "gitops:read"),
    ("/api/helm*", "gitops:read"),
    ("/api/maintenance*", "maintenance:read"),
    ("/api/reactive*", "reactive:read"),
    ("/api/rag*", "rag:read"),
    ("/api/synthetic*", "synthetic:read"),
    ("/api/remediation*", "remediation:read"),
    ("/api/decisions*", "remediation:read"),
    ("/api/incidents*", "incident:read"),
    ("/api/anomalies*", "incident:read"),
    ("/api/insights*", "incident:read"),
    ("/api/commercial*", "cluster:read"),
    ("/api/llm*", "chat:use"),
    ("/api/chat*", "chat:use"),
    ("/api/rca*", "chat:use"),
]


def _load_custom_route_policies() -> list[dict[str, str]]:
    data = _json_env("AUTH_ROUTE_POLICIES_JSON", [])
    return data if isinstance(data, list) else []


CUSTOM_ROUTE_POLICIES = _load_custom_route_policies()


def required_permission_for_path(path: str, method: str) -> str | None:
    method = method.upper()
    if path.rstrip("/") in ("/mcp/sse", "/mcp/messages"):
        return "admin:manage"
    for row in CUSTOM_ROUTE_POLICIES:
        rule_method = str(row.get("method") or "*").upper()
        pattern = str(row.get("path") or "")
        permission = str(row.get("permission") or "")
        if permission and pattern and rule_method in {"*", method} and _path_matches(pattern, path):
            return permission
    if method in MUTATING_METHODS:
        for rule_method, pattern, permission in WRITE_POLICY_RULES:
            if rule_method in {"*", method} and _path_matches(pattern, path):
                return permission
        return "admin:manage"
    for pattern, permission in READ_POLICY_RULES:
        if _path_matches(pattern, path):
            return permission
    return "cluster:read"


def required_permission_for_request(request: Request) -> str | None:
    return required_permission_for_path(request.url.path, request.method)


def install_api_auth(app, api_prefix: str = "/api") -> None:
    global _GLOBAL_API_AUTH_INSTALLED

    if getattr(app.state, "api_auth_middleware_installed", False):
        _GLOBAL_API_AUTH_INSTALLED = True
        return

    exempt_paths = {
        f"{api_prefix}/auth/status",
        f"{api_prefix}/auth/login",
        f"{api_prefix}/auth/logout",
        f"{api_prefix}/auth/me",
        f"{api_prefix}/auth/policy",
        f"{api_prefix}/health",
        f"{api_prefix}/ready",
        f"{api_prefix}/version",
    }
    exempt_prefixes = (
        f"{api_prefix}/remote-agent/register",
        f"{api_prefix}/remote-agent/heartbeat",
        f"{api_prefix}/remote-agent/push-signals",
    )

    @app.middleware("http")
    async def api_auth_middleware(request: Request, call_next):
        if not _AUTH_ENABLED:
            return await call_next(request)

        path = request.url.path
        method = request.method.upper()
        if (
            not path.startswith((api_prefix, "/mcp/"))
            or path in exempt_paths
            or any(path.startswith(prefix) for prefix in exempt_prefixes)
            or method in {"OPTIONS", "HEAD"}
        ):
            return await call_next(request)

        required_permission = required_permission_for_path(path, method)
        if method not in MUTATING_METHODS and _READONLY_OPEN and not path.startswith("/mcp/"):
            return await call_next(request)

        identity = authenticate_request(request)
        if not identity:
            log.warning("authn denied method=%s path=%s permission=%s", method, path, required_permission)
            try:
                import audit_log

                audit_log.record_request_event(
                    request,
                    action="auth.api_access",
                    resource_type="api",
                    resource_name=path,
                    result="denied",
                    reason="authentication required",
                    metadata={"method": method, "required_permission": required_permission},
                )
            except Exception:
                log.debug("auth: audit logging failed for authn denial", exc_info=True)
            return _auth_required_error(required_permission)
        if required_permission and not identity.has_permission(required_permission):
            log.warning(
                "authz denied user=%s roles=%s method=%s path=%s permission=%s",
                identity.subject,
                ",".join(identity.roles),
                method,
                path,
                required_permission,
            )
            try:
                import audit_log

                audit_log.record_request_event(
                    request,
                    action="auth.api_access",
                    resource_type="api",
                    resource_name=path,
                    result="denied",
                    reason="permission denied",
                    metadata={
                        "method": method,
                        "required_permission": required_permission,
                        "roles": list(identity.roles),
                    },
                    actor=identity.subject,
                )
            except Exception:
                log.debug("auth: audit logging failed for authz denial", exc_info=True)
            return _authz_error(identity, required_permission)

        request.state.identity = identity
        response = await call_next(request)
        response.headers["X-Authenticated-User"] = identity.subject
        if required_permission:
            response.headers["X-Required-Permission"] = required_permission
        return response

    app.state.api_auth_middleware_installed = True
    _GLOBAL_API_AUTH_INSTALLED = True


def current_identity_response(request: Request) -> dict[str, Any]:
    identity = authenticate_request(request)
    status_payload = get_auth_status()
    return {
        **status_payload,
        "authenticated": bool(identity) or not _AUTH_ENABLED,
        "user": identity.to_public() if identity else None,
        "permissions": list(identity.permissions) if identity else [],
        "roles": list(identity.roles) if identity else [],
    }


def get_auth_policy() -> dict[str, Any]:
    return {
        "roles": {role: sorted(perms) for role, perms in ROLE_PERMISSIONS.items()},
        "permissions": PERMISSION_CATALOG,
        "read_permissions": READ_PERMISSIONS,
        "write_policy_rules": [
            {"method": method, "path": path, "permission": permission}
            for method, path, permission in WRITE_POLICY_RULES
        ],
        "read_policy_rules": [{"path": path, "permission": permission} for path, permission in READ_POLICY_RULES],
        "custom_route_policies": CUSTOM_ROUTE_POLICIES,
    }


def get_auth_status() -> dict[str, Any]:
    oidc_configured = bool(_OIDC_ISSUER_URL or _OIDC_JWKS_URL)
    service_tokens = _load_service_tokens()
    return {
        "auth_enabled": _AUTH_ENABLED,
        "readonly_open": _READONLY_OPEN,
        "admin_token_set": bool(_ADMIN_TOKEN),
        "admin_token_source": _ADMIN_TOKEN_SOURCE,
        "admin_token_persistent": _ADMIN_TOKEN_SOURCE in {"env", "file", "generated-file"},
        "auth_token_file": _AUTH_TOKEN_FILE if _AUTH_TOKEN_FILE else None,
        "viewer_token_set": bool(_VIEWER_TOKEN),
        "service_tokens_configured": len(service_tokens),
        "session_enabled": bool(_SESSION_SECRET),
        "session_ttl_seconds": _SESSION_TTL_SECONDS,
        "oidc_configured": oidc_configured,
        "oidc_available": bool(jwt is not None),
        "trusted_proxy_headers": _TRUSTED_PROXY_HEADERS,
        "default_role": _AUTH_DEFAULT_ROLE,
        "roles_available": sorted(ROLE_PERMISSIONS.keys()),
        "permissions_available": sorted(PERMISSION_CATALOG.keys()),
        "global_api_auth_middleware": _GLOBAL_API_AUTH_INSTALLED,
    }
