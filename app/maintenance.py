"""
Maintenance window manager — suppresses alert notifications during planned
deployments or maintenance periods.

Passive: safe to import even without SQLite write access (falls back to memory).
"""

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_DB_PATH = os.environ.get("MAINTENANCE_DB", "/data/maintenance.db")
_db_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


def _get_db(path: str = _DB_PATH) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    _init_db(conn)
    return conn


def _init_db(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS maintenance_windows (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        reason       TEXT    NOT NULL,
        created_by   TEXT    NOT NULL DEFAULT 'user',
        started_at   TEXT    NOT NULL,
        ends_at      TEXT    NOT NULL,
        disabled_at  TEXT,
        active       INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS suppressed_alerts (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        window_id      INTEGER NOT NULL,
        alert_name     TEXT    NOT NULL,
        severity       TEXT    NOT NULL DEFAULT 'warning',
        namespace      TEXT    DEFAULT '',
        pod            TEXT    DEFAULT '',
        suppressed_at  TEXT    DEFAULT (datetime('now')),
        FOREIGN KEY (window_id) REFERENCES maintenance_windows(id)
    );
    """)
    conn.commit()


def _db() -> sqlite3.Connection:
    global _db_conn
    if _db_conn is None:
        try:
            _db_conn = _get_db()
        except Exception as exc:
            log.warning("maintenance: DB init failed (%s), using in-memory", exc)
            _db_conn = _get_db(":memory:")
    return _db_conn


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def enable(
    reason: str,
    duration_minutes: int = 60,
    created_by: str = "user",
) -> Dict:
    """
    Start a maintenance window.
    Disables any currently active window first.
    Returns the new window dict.
    """
    # Disable any existing active window
    _disable_active()

    now = datetime.now(timezone.utc)
    ends_at = now + timedelta(minutes=duration_minutes)

    with _db_lock:
        cur = _db().execute(
            """INSERT INTO maintenance_windows (reason, created_by, started_at, ends_at, active)
               VALUES (?,?,?,?,1)""",
            (reason, created_by, now.isoformat(), ends_at.isoformat()),
        )
        _db().commit()
        window_id = cur.lastrowid

    log.info("maintenance: window #%d enabled — reason=%s duration=%dmin", window_id, reason, duration_minutes)
    return get_state()


def disable() -> Dict:
    """Manually end the active maintenance window."""
    _disable_active()
    return get_state()


def _disable_active() -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _db_lock:
        _db().execute(
            "UPDATE maintenance_windows SET active=0, disabled_at=? WHERE active=1",
            (now,),
        )
        _db().commit()


def is_active() -> bool:
    """
    Returns True if a maintenance window is active AND has not expired.
    Auto-expires windows whose ends_at has passed.
    """
    row = (
        _db().execute("SELECT id, ends_at FROM maintenance_windows WHERE active=1 ORDER BY id DESC LIMIT 1").fetchone()
    )
    if not row:
        return False

    now = datetime.now(timezone.utc)
    ends_at = _parse_ts(row["ends_at"])
    if ends_at and now > ends_at:
        # Auto-expire
        _disable_active()
        return False
    return True


def get_state() -> Dict:
    """Return the current maintenance state dict."""
    row = _db().execute("SELECT * FROM maintenance_windows WHERE active=1 ORDER BY id DESC LIMIT 1").fetchone()

    if not row:
        return {
            "active": False,
            "window_id": None,
            "reason": None,
            "created_by": None,
            "started_at": None,
            "ends_at": None,
            "seconds_remaining": None,
            "suppressed_count": 0,
        }

    now = datetime.now(timezone.utc)
    ends_at = _parse_ts(row["ends_at"])
    remaining = max(0, int((ends_at - now).total_seconds())) if ends_at else 0

    # Auto-expire
    if remaining == 0:
        _disable_active()
        return get_state()

    suppressed = (
        _db()
        .execute(
            "SELECT COUNT(*) as cnt FROM suppressed_alerts WHERE window_id=?",
            (row["id"],),
        )
        .fetchone()["cnt"]
    )

    return {
        "active": True,
        "window_id": row["id"],
        "reason": row["reason"],
        "created_by": row["created_by"],
        "started_at": row["started_at"],
        "ends_at": row["ends_at"],
        "seconds_remaining": remaining,
        "suppressed_count": suppressed,
    }


def log_suppressed_alert(
    alert_name: str,
    severity: str = "warning",
    namespace: str = "",
    pod: str = "",
) -> None:
    """Record an alert that was suppressed due to active maintenance window."""
    row = _db().execute("SELECT id FROM maintenance_windows WHERE active=1 ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return
    with _db_lock:
        _db().execute(
            """INSERT INTO suppressed_alerts (window_id, alert_name, severity, namespace, pod)
               VALUES (?,?,?,?,?)""",
            (row["id"], alert_name, severity, namespace, pod),
        )
        _db().commit()


def get_suppressed_alerts(window_id: Optional[int] = None, limit: int = 100) -> List[Dict]:
    """
    Returns suppressed alerts for the given window_id (or current active window).
    """
    if window_id is None:
        row = _db().execute("SELECT id FROM maintenance_windows WHERE active=1 ORDER BY id DESC LIMIT 1").fetchone()
        window_id = row["id"] if row else None

    if window_id is None:
        return []

    rows = (
        _db()
        .execute(
            "SELECT * FROM suppressed_alerts WHERE window_id=? ORDER BY suppressed_at DESC LIMIT ?",
            (window_id, limit),
        )
        .fetchall()
    )
    return [dict(r) for r in rows]


def get_history(limit: int = 20) -> List[Dict]:
    """Return past maintenance windows (most recent first)."""
    rows = (
        _db()
        .execute(
            "SELECT * FROM maintenance_windows ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        .fetchall()
    )
    result = []
    for r in rows:
        d = dict(r)
        d["suppressed_count"] = (
            _db()
            .execute(
                "SELECT COUNT(*) as cnt FROM suppressed_alerts WHERE window_id=?",
                (r["id"],),
            )
            .fetchone()["cnt"]
        )
        result.append(d)
    return result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_ts(ts_str: str) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None
