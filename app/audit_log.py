"""Enterprise audit log with SQLite fallback and optional PostgreSQL.

SQLite is the default so kind, Helm, and air-gapped demos keep working.
PostgreSQL is opt-in through AUDIT_BACKEND=postgres and AUDIT_DATABASE_URL.
Failures are best-effort unless AUDIT_STRICT=true is set.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

try:
    from fastapi import Request
except Exception:  # pragma: no cover - import-time optional for unit tests
    Request = Any  # type: ignore

log = logging.getLogger(__name__)

_DB_PATH = os.environ.get("AUDIT_DB", "/data/audit.db")
_BACKEND = os.environ.get("AUDIT_BACKEND", "sqlite").strip().lower()
_DATABASE_URL = os.environ.get("AUDIT_DATABASE_URL", "").strip()
_ENABLED = os.environ.get("AUDIT_ENABLED", "true").lower() != "false"
_STRICT = os.environ.get("AUDIT_STRICT", "false").lower() == "true"
_RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "90") or "90")
_MAX_METADATA_CHARS = int(os.environ.get("AUDIT_MAX_METADATA_CHARS", "12000") or "12000")
_REDACTED = "[REDACTED]"
_SENSITIVE_FRAGMENTS = (
    "authorization",
    "cookie",
    "credential",
    "jwt",
    "key",
    "password",
    "secret",
    "token",
    "webhook",
)

_lock = threading.Lock()
_conn: Optional[sqlite3.Connection] = None
_pg_conn: Any = None
_active_backend = "sqlite"
_pg_unavailable_warned = False


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _want_postgres() -> bool:
    return _BACKEND in {"postgres", "postgresql", "pg"}


def _postgres_connect() -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except Exception as exc:
        raise RuntimeError("AUDIT_BACKEND=postgres requires psycopg") from exc
    if not _DATABASE_URL:
        raise RuntimeError("AUDIT_BACKEND=postgres requires AUDIT_DATABASE_URL")
    return psycopg.connect(_DATABASE_URL, autocommit=True, row_factory=dict_row)


def _postgres() -> Any:
    global _pg_conn, _active_backend
    if _pg_conn is None:
        _pg_conn = _postgres_connect()
        with _pg_conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    timestamp TIMESTAMPTZ NOT NULL,
                    actor TEXT DEFAULT 'anonymous',
                    source_ip TEXT DEFAULT '',
                    action TEXT NOT NULL,
                    resource_type TEXT DEFAULT '',
                    resource_name TEXT DEFAULT '',
                    namespace TEXT DEFAULT '',
                    cluster_name TEXT DEFAULT '',
                    request_id TEXT DEFAULT '',
                    result TEXT NOT NULL,
                    reason TEXT DEFAULT '',
                    metadata_json JSONB DEFAULT '{}'::jsonb
                )
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_events(result)")
        _active_backend = "postgres"
    return _pg_conn


def _db() -> sqlite3.Connection:
    global _conn, _active_backend
    if _conn is None:
        try:
            directory = os.path.dirname(_DB_PATH)
            if directory:
                os.makedirs(directory, exist_ok=True)
            _conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
        except Exception:
            if _STRICT:
                raise
            log.warning("audit: falling back to in-memory SQLite store", exc_info=True)
            _conn = sqlite3.connect(":memory:", check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                actor TEXT DEFAULT 'anonymous',
                source_ip TEXT DEFAULT '',
                action TEXT NOT NULL,
                resource_type TEXT DEFAULT '',
                resource_name TEXT DEFAULT '',
                namespace TEXT DEFAULT '',
                cluster_name TEXT DEFAULT '',
                request_id TEXT DEFAULT '',
                result TEXT NOT NULL,
                reason TEXT DEFAULT '',
                metadata_json TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
            CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor);
            CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_events(result);
            """
        )
        _conn.commit()
        _active_backend = "sqlite"
    return _conn


def _store_backend() -> str:
    global _pg_unavailable_warned
    if _want_postgres():
        try:
            _postgres()
            return "postgres"
        except Exception:
            if _STRICT:
                raise
            if not _pg_unavailable_warned:
                log.warning("audit: PostgreSQL unavailable; using SQLite fallback")
                log.debug("audit: PostgreSQL fallback detail", exc_info=True)
                _pg_unavailable_warned = True
    _db()
    return "sqlite"


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(fragment in lowered for fragment in _SENSITIVE_FRAGMENTS):
                cleaned[str(key)] = _REDACTED
            else:
                cleaned[str(key)] = _redact(item)
        return cleaned
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, tuple):
        return [_redact(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def sanitize_metadata(metadata: Any) -> dict[str, Any]:
    if not metadata:
        return {}
    redacted = _redact(metadata)
    if isinstance(redacted, dict):
        return redacted
    return {"value": redacted}


def _request_actor(request: Request | None) -> str:
    if request is None:
        return "anonymous"
    identity = getattr(getattr(request, "state", None), "identity", None)
    if identity is not None:
        return getattr(identity, "subject", "") or getattr(identity, "display_name", "") or "authenticated"
    return "anonymous"


def _request_ip(request: Request | None) -> str:
    if request is None:
        return ""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    client = getattr(request, "client", None)
    return getattr(client, "host", "") or ""


def _request_id(request: Request | None) -> str:
    if request is None:
        return ""
    headers = request.headers
    return (
        headers.get("x-request-id")
        or headers.get("x-correlation-id")
        or getattr(getattr(request, "state", None), "request_id", "")
        or ""
    )


def record_event(
    *,
    action: str,
    result: str,
    actor: str = "anonymous",
    source_ip: str = "",
    resource_type: str = "",
    resource_name: str = "",
    namespace: str = "",
    cluster: str = "",
    request_id: str = "",
    reason: str = "",
    metadata: Any = None,
) -> str | None:
    if not _ENABLED:
        return None
    event_id = str(uuid.uuid4())
    metadata_json = json.dumps(sanitize_metadata(metadata), sort_keys=True)
    if _MAX_METADATA_CHARS > 0 and len(metadata_json) > _MAX_METADATA_CHARS:
        metadata_json = json.dumps(
            {
                "truncated": True,
                "original_chars": len(metadata_json),
                "preview": metadata_json[:_MAX_METADATA_CHARS],
            },
            sort_keys=True,
        )
    event = (
        event_id,
        _utc_now(),
        actor or "anonymous",
        source_ip or "",
        action,
        resource_type or "",
        resource_name or "",
        namespace or "",
        cluster or "",
        request_id or "",
        result,
        reason or "",
        metadata_json,
    )
    try:
        with _lock:
            backend = _store_backend()
            if backend == "postgres":
                with _postgres().cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO audit_events (
                            id, timestamp, actor, source_ip, action, resource_type,
                            resource_name, namespace, cluster_name, request_id, result,
                            reason, metadata_json
                        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                        """,
                        event,
                    )
            else:
                _db().execute(
                    """
                    INSERT INTO audit_events (
                        id, timestamp, actor, source_ip, action, resource_type,
                        resource_name, namespace, cluster_name, request_id, result,
                        reason, metadata_json
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    event,
                )
                _db().commit()
            enforce_retention()
        return event_id
    except Exception:
        if _STRICT:
            raise
        log.warning("audit: failed to persist event action=%s result=%s", action, result, exc_info=True)
        return None


def record_request_event(
    request: Request | None,
    *,
    action: str,
    result: str,
    resource_type: str = "",
    resource_name: str = "",
    namespace: str = "",
    cluster: str = "",
    reason: str = "",
    metadata: Any = None,
    actor: str = "",
) -> str | None:
    return record_event(
        actor=actor or _request_actor(request),
        source_ip=_request_ip(request),
        action=action,
        resource_type=resource_type,
        resource_name=resource_name,
        namespace=namespace,
        cluster=cluster,
        request_id=_request_id(request),
        result=result,
        reason=reason,
        metadata=metadata,
    )


def list_events(
    *,
    limit: int = 100,
    actor: str = "",
    action: str = "",
    result: str = "",
    resource_type: str = "",
    resource_name: str = "",
    namespace: str = "",
    cluster: str = "",
) -> list[dict[str, Any]]:
    if not _ENABLED:
        return []
    limit = max(1, min(int(limit or 100), 1000))
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (
        ("actor", actor),
        ("action", action),
        ("result", result),
        ("resource_type", resource_type),
        ("resource_name", resource_name),
        ("namespace", namespace),
        ("cluster_name", cluster),
    ):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    backend = _store_backend()
    if backend == "postgres":
        where = " WHERE " + " AND ".join(c.replace("?", "%s") for c in clauses) if clauses else ""
        with _postgres().cursor() as cur:
            cur.execute(
                f"SELECT * FROM audit_events{where} ORDER BY timestamp DESC LIMIT %s",
                [*params, limit],
            )
            rows = cur.fetchall()
    else:
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = (
            _db()
            .execute(
                f"SELECT * FROM audit_events{where} ORDER BY timestamp DESC LIMIT ?",
                [*params, limit],
            )
            .fetchall()
        )
    events: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            metadata_raw = item.pop("metadata_json") or "{}"
            item["metadata"] = metadata_raw if isinstance(metadata_raw, dict) else json.loads(metadata_raw)
        except Exception:
            item["metadata"] = {}
        if "cluster_name" in item:
            item["cluster"] = item.pop("cluster_name")
        events.append(item)
    return events


def enforce_retention() -> int:
    if not _ENABLED or _RETENTION_DAYS <= 0:
        return 0
    try:
        backend = _store_backend()
        if backend == "postgres":
            with _postgres().cursor() as cur:
                cur.execute(
                    "DELETE FROM audit_events WHERE timestamp < (NOW() AT TIME ZONE 'UTC') - (%s || ' days')::interval",
                    [str(_RETENTION_DAYS)],
                )
                return cur.rowcount or 0
        cur = _db().execute(
            "DELETE FROM audit_events WHERE datetime(timestamp) < datetime('now', ?)",
            (f"-{_RETENTION_DAYS} days",),
        )
        _db().commit()
        return cur.rowcount or 0
    except Exception:
        if _STRICT:
            raise
        log.warning("audit: retention cleanup failed", exc_info=True)
        return 0


def store_status() -> dict[str, Any]:
    if not _ENABLED:
        return {"enabled": False, "backend": _BACKEND, "active_backend": "disabled"}
    try:
        backend = _store_backend()
        return {
            "enabled": True,
            "backend": _BACKEND,
            "active_backend": backend,
            "postgres_configured": bool(_DATABASE_URL),
            "sqlite_path": _DB_PATH,
        }
    except Exception as exc:
        if _STRICT:
            raise
        return {
            "enabled": True,
            "backend": _BACKEND,
            "active_backend": _active_backend,
            "healthy": False,
            "error": str(exc),
        }


def retention_config() -> dict[str, Any]:
    return {
        "enabled": _ENABLED,
        "strict": _STRICT,
        "retention_days": _RETENTION_DAYS,
        "backend": _BACKEND,
        "active_backend": _active_backend,
        "db_path": _DB_PATH,
        "postgres_configured": bool(_DATABASE_URL),
        "max_metadata_chars": _MAX_METADATA_CHARS,
    }


def reset_for_tests(db_path: str, *, backend: str = "sqlite", database_url: str = "") -> None:
    global _DB_PATH, _BACKEND, _DATABASE_URL, _conn, _pg_conn, _active_backend, _pg_unavailable_warned
    with _lock:
        if _conn is not None:
            _conn.close()
        if _pg_conn is not None:
            try:
                _pg_conn.close()
            except Exception:
                pass
        _DB_PATH = db_path
        _BACKEND = backend
        _DATABASE_URL = database_url
        _conn = None
        _pg_conn = None
        _active_backend = "sqlite"
        _pg_unavailable_warned = False
