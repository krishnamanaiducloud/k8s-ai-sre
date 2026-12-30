"""
chat_history.py — SQLite-backed rolling conversation history for the SRE assistant.

Stores scoped question/response turns and exposes a formatted context block
that can be injected into subsequent LLM prompts so the model maintains
conversation continuity.

Configuration via environment variables:
  CHAT_HISTORY_DB       SQLite path  (default: ~/.k8s_sre_chat_history.db)
  CHAT_HISTORY_WINDOW   Number of turns to include in context  (default: 6)
"""

import datetime
import json
import logging
import os
import sqlite3
import textwrap
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_DB_PATH = os.environ.get(
    "CHAT_HISTORY_DB",
    os.path.join(os.path.expanduser("~"), ".k8s_sre_chat_history.db"),
)
_WINDOW = int(os.environ.get("CHAT_HISTORY_WINDOW", "6"))
_SUMMARY_MAX_CHARS = 400  # max chars stored as response summary
_owner: ContextVar[str | None] = ContextVar("chat_owner", default=None)


@contextmanager
def history_scope(owner: str | None):
    """Bind one verified owner for reads, prompt context, and writes."""
    token = _owner.set(owner)
    try:
        yield
    finally:
        _owner.reset(token)


def current_owner() -> str | None:
    return _owner.get()


# Schema

_DDL = """
CREATE TABLE IF NOT EXISTS chat_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner           TEXT,
    timestamp       REAL    NOT NULL,
    question        TEXT    NOT NULL,
    intent          TEXT    NOT NULL DEFAULT 'generic',
    response_summary TEXT   NOT NULL DEFAULT '',
    full_response   TEXT    NOT NULL DEFAULT '',
    facts_json      TEXT    NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_chat_history_ts ON chat_history(timestamp DESC);
"""


# Singleton (thread-safe)


class ChatHistory:
    _instance: Optional["ChatHistory"] = None
    _lock = threading.Lock()

    def __init__(self, db_path: str = _DB_PATH) -> None:
        self._db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._local = threading.local()
        self._init_db()

    # ------------------------------------------------------------------
    # Singleton access
    # ------------------------------------------------------------------

    @classmethod
    def get(cls) -> "ChatHistory":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    # ------------------------------------------------------------------
    # DB helpers
    # ------------------------------------------------------------------

    def _conn(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(self._db_path, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return self._local.conn

    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript(_DDL)
        with conn:
            # Serialize upgrades across worker processes. Legacy rows stay unowned.
            conn.execute("BEGIN IMMEDIATE")
            if not any(row["name"] == "owner" for row in conn.execute("PRAGMA table_info(chat_history)")):
                conn.execute("ALTER TABLE chat_history ADD COLUMN owner TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_chat_owner_ts ON chat_history(owner, timestamp DESC, id DESC)")

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------

    def add(
        self,
        question: str,
        intent: str,
        response: str,
        facts: Optional[Dict] = None,
    ) -> None:
        """Persist one conversation turn."""
        owner = current_owner()
        if not owner:
            return
        summary = textwrap.shorten(
            response.strip().replace("\n", " "),
            width=_SUMMARY_MAX_CHARS,
            placeholder="…",
        )
        try:
            conn = self._conn()
            conn.execute(
                """
                INSERT INTO chat_history
                    (owner, timestamp, question, intent, response_summary, full_response, facts_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner,
                    time.time(),
                    question.strip(),
                    intent,
                    summary,
                    response.strip(),
                    json.dumps(facts or {}, default=str),
                ),
            )
            conn.commit()
        except Exception as exc:
            log.warning("ChatHistory.add failed: %s", exc)

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def get_recent(self, n: int = _WINDOW) -> List[Dict]:
        """Return the last n turns as a list of dicts (oldest first)."""
        try:
            conn = self._conn()
            rows = conn.execute(
                """
                SELECT id, timestamp, question, intent, response_summary
                FROM   chat_history
                WHERE  owner = ?
                ORDER  BY timestamp DESC, id DESC
                LIMIT  ?
                """,
                (current_owner(), n),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]
        except Exception as exc:
            log.warning("ChatHistory.get_recent failed: %s", exc)
            return []

    def get_full_turn(self, turn_id: int) -> Optional[Dict]:
        """Return the full response for a specific turn ID."""
        try:
            row = self._conn().execute(
                "SELECT id, timestamp, question, intent, response_summary, full_response, facts_json "
                "FROM chat_history WHERE id = ? AND owner = ?",
                (turn_id, current_owner()),
            ).fetchone()
            return dict(row) if row else None
        except Exception:
            return None

    def clear(self) -> None:
        """Delete only the current owner's conversation history."""
        try:
            conn = self._conn()
            conn.execute("DELETE FROM chat_history WHERE owner = ?", (current_owner(),))
            conn.commit()
        except Exception as exc:
            log.warning("ChatHistory.clear failed: %s", exc)

    def stats(self) -> Dict:
        """Return aggregate statistics."""
        try:
            conn = self._conn()
            row = conn.execute(
                "SELECT COUNT(*) as total, MIN(timestamp) as first, MAX(timestamp) as last FROM chat_history WHERE owner = ?",
                (current_owner(),),
            ).fetchone()
            return dict(row) if row else {}
        except Exception:
            return {}

    # ------------------------------------------------------------------
    # Context builder for LLM prompt injection
    # ------------------------------------------------------------------

    def build_context_block(self, n: int = _WINDOW) -> str:
        """
        Return a formatted string of the last n turns suitable for injection
        into the LLM prompt.  Returns empty string when history is empty.
        """
        turns = self.get_recent(n)
        if not turns:
            return ""

        lines = ["=== PREVIOUS CONVERSATION (most recent last) ===\n"]
        for t in turns:
            ts = datetime.datetime.fromtimestamp(t["timestamp"]).strftime("%H:%M:%S")
            lines.append(f"[{ts}] User ({t['intent']}): {t['question']}\nAssistant: {t['response_summary']}\n")
        lines.append("=== END CONVERSATION HISTORY ===")
        return "\n".join(lines)
