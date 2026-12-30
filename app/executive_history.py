"""
Persistent executive trend history.

The store is deliberately small and interface-shaped so a Postgres
implementation can later replace the SQLite implementation without changing
the dashboard route or scoring code.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from typing import Dict, List, Optional

from executive_models import ExecutiveSnapshot, TrendSummary


class ExecutiveTrendStore:
    def insert_snapshot(self, snapshot: ExecutiveSnapshot) -> None:
        raise NotImplementedError

    def list_snapshots(self, cluster_id: str, limit: int = 30) -> List[Dict]:
        raise NotImplementedError

    def previous_snapshot(self, cluster_id: str) -> Optional[Dict]:
        snapshots = self.list_snapshots(cluster_id, limit=1)
        return snapshots[-1] if snapshots else None

    def trend_summary(self, cluster_id: str, limit: int = 30) -> TrendSummary:
        snapshots = self.list_snapshots(cluster_id, limit=limit)
        if len(snapshots) < 2:
            return TrendSummary(
                status="NOT_ENOUGH_DATA",
                reason="Not enough data. At least 2 persisted snapshots are required.",
                snapshots=snapshots,
            )

        latest = snapshots[-1]
        previous = snapshots[-2]
        scores = [int(s.get("risk_score") or 0) for s in snapshots]
        current = int(latest.get("risk_score") or 0)
        prev_score = int(previous.get("risk_score") or 0)
        change = current - prev_score
        direction = "stable"
        if change > 0:
            direction = "worsening"
        elif change < 0:
            direction = "improving"

        contributors: List[str] = []
        contributor_fields = [
            ("active_incidents", "active incidents"),
            ("crashloops", "CrashLoopBackOff pods"),
            ("image_pull_failures", "image pull failures"),
            ("oomkilled", "OOMKilled containers"),
            ("shadow_deployments", "shadow deployments"),
            ("failed_argocd_apps", "failed ArgoCD apps"),
            ("hpa_at_max", "HPAs at max replicas"),
            ("nodes_not_ready", "nodes not ready"),
            ("unknown_checks_count", "unknown checks"),
        ]
        for field, label in contributor_fields:
            cur = int(latest.get(field) or 0)
            prev = int(previous.get(field) or 0)
            delta = cur - prev
            if delta:
                sign = "+" if delta > 0 else ""
                contributors.append(f"{label}: {sign}{delta}")

        return TrendSummary(
            status="OK",
            reason=f"Risk is {direction} compared with the previous persisted snapshot.",
            current=current,
            previous=prev_score,
            change=change,
            average=round(sum(scores) / len(scores)),
            best=min(scores),
            worst=max(scores),
            direction=direction,
            contributors=contributors,
            snapshots=snapshots,
        )


def _default_history_db_path() -> str:
    data_dir = os.getenv("APP_DATA_DIR", "/data")
    return os.path.join(data_dir, "executive_history.sqlite3")


class SQLiteExecutiveTrendStore(ExecutiveTrendStore):
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS executive_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      cluster_id TEXT NOT NULL,
      reliability_score INTEGER,
      security_score INTEGER,
      capacity_score INTEGER,
      compliance_score INTEGER,
      supply_chain_score INTEGER,
      operations_score INTEGER,
      risk_score INTEGER NOT NULL,
      confidence_score INTEGER NOT NULL,
      active_incidents INTEGER NOT NULL DEFAULT 0,
      crashloops INTEGER NOT NULL DEFAULT 0,
      image_pull_failures INTEGER NOT NULL DEFAULT 0,
      oomkilled INTEGER NOT NULL DEFAULT 0,
      shadow_deployments INTEGER NOT NULL DEFAULT 0,
      failed_argocd_apps INTEGER NOT NULL DEFAULT 0,
      hpa_at_max INTEGER NOT NULL DEFAULT 0,
      nodes_not_ready INTEGER NOT NULL DEFAULT 0,
      unknown_checks_count INTEGER NOT NULL DEFAULT 0,
      executed_checks_count INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_executive_snapshots_cluster_ts
      ON executive_snapshots(cluster_id, timestamp);
    """

    COLUMNS = [
        "timestamp",
        "cluster_id",
        "reliability_score",
        "security_score",
        "capacity_score",
        "compliance_score",
        "supply_chain_score",
        "operations_score",
        "risk_score",
        "confidence_score",
        "active_incidents",
        "crashloops",
        "image_pull_failures",
        "oomkilled",
        "shadow_deployments",
        "failed_argocd_apps",
        "hpa_at_max",
        "nodes_not_ready",
        "unknown_checks_count",
        "executed_checks_count",
    ]

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or os.getenv("EXECUTIVE_HISTORY_DB") or _default_history_db_path()
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(self.SCHEMA)
            conn.commit()

    def insert_snapshot(self, snapshot: ExecutiveSnapshot) -> None:
        data = snapshot.to_dict()
        columns = self.COLUMNS
        placeholders = ", ".join("?" for _ in columns)
        values = [data.get(c) for c in columns]
        sql = f"INSERT INTO executive_snapshots ({', '.join(columns)}) VALUES ({placeholders})"
        with self._lock, self._connect() as conn:
            conn.execute(sql, values)
            conn.commit()

    def list_snapshots(self, cluster_id: str, limit: int = 30) -> List[Dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM (
                  SELECT * FROM executive_snapshots
                  WHERE cluster_id = ?
                  ORDER BY timestamp DESC, id DESC
                  LIMIT ?
                ) ORDER BY timestamp ASC, id ASC
                """,
                (cluster_id, int(limit)),
            ).fetchall()
        snapshots = []
        for row in rows:
            data = dict(row)
            data["ts"] = data.get("timestamp")
            data["incidents"] = data.get("active_incidents", 0)
            data["shadows"] = data.get("shadow_deployments", 0)
            snapshots.append(data)
        return snapshots


_STORE: Optional[SQLiteExecutiveTrendStore] = None


def get_store() -> SQLiteExecutiveTrendStore:
    global _STORE
    if _STORE is None:
        _STORE = SQLiteExecutiveTrendStore()
    return _STORE
