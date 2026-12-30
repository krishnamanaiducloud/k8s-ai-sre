"""Incident persistence (SQLite).

Storage path auto-detected: K8S_AI_DATA_DIR > /data PVC > /tmp/k8s-ai (OpenShift) > ~/.k8s-ai.
"""

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional


# Environment detection


def detect_storage_path() -> str:
    explicit = os.environ.get("K8S_AI_DATA_DIR", "").strip()
    if explicit:
        os.makedirs(explicit, exist_ok=True)
        return explicit

    pvc_path = "/data"
    if os.path.isdir(pvc_path) and os.access(pvc_path, os.W_OK):
        return pvc_path

    is_openshift = bool(
        os.environ.get("OPENSHIFT_BUILD_NAME")
        or os.environ.get("OPENSHIFT_BUILD_NAMESPACE")
        or os.path.exists("/run/secrets/kubernetes.io/serviceaccount/namespace")
    )
    if is_openshift:
        path = "/tmp/k8s-ai"
        os.makedirs(path, exist_ok=True)
        return path

    local = os.path.expanduser("~/.k8s-ai")
    os.makedirs(local, exist_ok=True)
    return local


def detect_deployment_mode() -> str:
    if os.environ.get("K8S_AI_DATA_DIR", "").startswith("/data"):
        return "kubernetes-pvc"
    if os.path.isdir("/data") and os.access("/data", os.W_OK):
        return "kubernetes-pvc"
    if os.environ.get("OPENSHIFT_BUILD_NAME") or os.path.exists("/run/secrets/kubernetes.io/serviceaccount/namespace"):
        return "openshift"
    if os.environ.get("KUBERNETES_SERVICE_HOST"):
        return "kubernetes-emptydir"
    return "local"


# =========================================================
# INCIDENT STORE
# =========================================================


class IncidentStore:
    """
    Thread-safe SQLite incident store.
    Singleton — use IncidentStore.get() everywhere.
    """

    _instance: Optional["IncidentStore"] = None
    _class_lock = threading.Lock()

    def __init__(self, data_dir: Optional[str] = None):
        self.data_dir = data_dir or detect_storage_path()
        self.deployment_mode = detect_deployment_mode()
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "incidents.db")
        self._local = threading.local()
        self._init_schema()

    @classmethod
    def get(cls) -> "IncidentStore":
        if cls._instance is None:
            with cls._class_lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    # ---- Connection management ----

    def _conn(self) -> sqlite3.Connection:
        if not getattr(self._local, "conn", None):
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return self._local.conn

    # ---- Schema ----

    def _init_schema(self):
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts           TEXT    NOT NULL,
                    question     TEXT    NOT NULL,
                    intent       TEXT,
                    severity     TEXT,
                    category     TEXT,
                    facts_json   TEXT,
                    response     TEXT,
                    cluster      TEXT,
                    blast_radius TEXT
                );

                CREATE TABLE IF NOT EXISTS alert_groups (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id  INTEGER NOT NULL REFERENCES incidents(id),
                    group_key    TEXT,
                    title        TEXT,
                    priority     TEXT,
                    member_count INTEGER,
                    members_json TEXT,
                    reasons_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_inc_ts       ON incidents(ts);
                CREATE INDEX IF NOT EXISTS idx_inc_severity ON incidents(severity);
                CREATE INDEX IF NOT EXISTS idx_inc_category ON incidents(category);
                CREATE INDEX IF NOT EXISTS idx_ag_incident  ON alert_groups(incident_id);
                CREATE INDEX IF NOT EXISTS idx_ag_priority  ON alert_groups(priority);
            """)

    # ---- Write ----

    def save(
        self,
        question: str,
        intent: str,
        severity: str,
        category: str,
        facts: Dict,
        response: str,
        cluster: str = "",
        blast_radius: Optional[Dict] = None,
        alert_groups: Optional[List[Dict]] = None,
    ) -> int:
        ts = datetime.now(timezone.utc).isoformat()
        with self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO incidents
                   (ts, question, intent, severity, category, facts_json, response, cluster, blast_radius)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    ts,
                    question,
                    intent,
                    severity,
                    category,
                    json.dumps(facts, default=str),
                    response,
                    cluster,
                    json.dumps(blast_radius or {}, default=str),
                ),
            )
            incident_id = cur.lastrowid

            if alert_groups:
                conn.executemany(
                    """INSERT INTO alert_groups
                       (incident_id, group_key, title, priority, member_count, members_json, reasons_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    [
                        (
                            incident_id,
                            g.get("group_key", ""),
                            g.get("title", ""),
                            g.get("priority", ""),
                            g.get("member_count", 0),
                            json.dumps(g.get("members", [])),
                            json.dumps(g.get("reasons", [])),
                        )
                        for g in alert_groups
                    ],
                )

        return incident_id

    # ---- Read ----

    def list_recent(self, limit: int = 20) -> List[Dict]:
        rows = (
            self._conn()
            .execute(
                "SELECT id, ts, severity, category, question FROM incidents ORDER BY ts DESC LIMIT ?",
                (limit,),
            )
            .fetchall()
        )
        return [dict(r) for r in rows]

    def get_by_id(self, incident_id: int) -> Optional[Dict]:
        row = self._conn().execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["facts"] = json.loads(d.pop("facts_json", "{}") or "{}")
        except Exception:
            d["facts"] = {}
        try:
            d["blast_radius"] = json.loads(d.get("blast_radius", "{}") or "{}")
        except Exception:
            d["blast_radius"] = {}

        d["alert_groups"] = [
            dict(r)
            for r in self._conn()
            .execute(
                "SELECT * FROM alert_groups WHERE incident_id = ? ORDER BY priority",
                (incident_id,),
            )
            .fetchall()
        ]
        return d

    def search(self, keyword: str, limit: int = 20) -> List[Dict]:
        pattern = f"%{keyword}%"
        rows = (
            self._conn()
            .execute(
                "SELECT id, ts, severity, category, question FROM incidents "
                "WHERE question LIKE ? OR category LIKE ? OR response LIKE ? "
                "ORDER BY ts DESC LIMIT ?",
                (pattern, pattern, pattern, limit),
            )
            .fetchall()
        )
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        by_severity = {
            r["severity"]: r["cnt"]
            for r in conn.execute("SELECT severity, COUNT(*) AS cnt FROM incidents GROUP BY severity").fetchall()
        }
        by_category = {
            r["category"]: r["cnt"]
            for r in conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM incidents GROUP BY category ORDER BY cnt DESC LIMIT 10"
            ).fetchall()
        }
        top_alerts = [
            dict(r)
            for r in conn.execute(
                "SELECT group_key, title, priority, COUNT(*) AS cnt "
                "FROM alert_groups GROUP BY group_key ORDER BY cnt DESC LIMIT 10"
            ).fetchall()
        ]
        return {
            "total_incidents": total,
            "by_severity": by_severity,
            "by_category": by_category,
            "top_alert_types": top_alerts,
            "deployment_mode": self.deployment_mode,
            "storage_path": self.data_dir,
        }

    def delete_old(self, keep_days: int = 30) -> int:
        from datetime import timedelta

        cutoff = (datetime.now(timezone.utc) - timedelta(days=keep_days)).isoformat()
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM alert_groups WHERE incident_id IN (SELECT id FROM incidents WHERE ts < ?)", (cutoff,)
            )
            cur = conn.execute("DELETE FROM incidents WHERE ts < ?", (cutoff,))
            return cur.rowcount
