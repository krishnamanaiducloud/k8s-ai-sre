"""Cluster cost trending — historical cost tracking with projections.

Snapshots daily resource usage, stores in SQLite, and computes
week-over-week cost deltas and 30-day projections.
"""

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_DB_PATH = os.environ.get("COST_TREND_DB", "/data/cost_trend.db")
_NODE_COST = float(os.environ.get("NODE_COST_USD_PER_HOUR", "0.096"))
_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None


def _db() -> sqlite3.Connection:
    global _db_conn
    if _db_conn is None:
        try:
            os.makedirs(os.path.dirname(_DB_PATH) or ".", exist_ok=True)
            _db_conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
        except Exception:
            _db_conn = sqlite3.connect(":memory:", check_same_thread=False)
        _db_conn.row_factory = sqlite3.Row
        _db_conn.execute("""
            CREATE TABLE IF NOT EXISTS cost_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                node_count INTEGER,
                total_cpu_cores REAL,
                total_memory_gi REAL,
                estimated_daily_cost REAL,
                raw_json TEXT
            )
        """)
        _db_conn.execute("CREATE INDEX IF NOT EXISTS idx_cost_ts ON cost_snapshots(ts)")
        _db_conn.commit()
    return _db_conn


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def snapshot() -> Dict:
    """Take a cost snapshot of current cluster state."""
    nodes = _kube_json("get nodes -o json")
    if not nodes:
        return {"error": "Cannot fetch nodes"}

    node_count = len(nodes.get("items", []))
    total_cpu = 0.0
    total_mem = 0.0

    for node in nodes.get("items", []):
        alloc = node.get("status", {}).get("allocatable", {})
        cpu_str = alloc.get("cpu", "0")
        mem_str = alloc.get("memory", "0")
        try:
            cpu = float(cpu_str.replace("m", "")) / 1000 if "m" in cpu_str else float(cpu_str)
        except ValueError:
            cpu = 0
        try:
            if mem_str.endswith("Ki"):
                mem = float(mem_str[:-2]) / 1024 / 1024
            elif mem_str.endswith("Mi"):
                mem = float(mem_str[:-2]) / 1024
            elif mem_str.endswith("Gi"):
                mem = float(mem_str[:-2])
            else:
                mem = float(mem_str) / 1024 / 1024 / 1024
        except ValueError:
            mem = 0
        total_cpu += cpu
        total_mem += mem

    daily_cost = node_count * _NODE_COST * 24

    now = datetime.now(timezone.utc).isoformat()
    with _lock:
        conn = _db()
        conn.execute(
            "INSERT INTO cost_snapshots (ts, node_count, total_cpu_cores, total_memory_gi, estimated_daily_cost) VALUES (?,?,?,?,?)",
            (now, node_count, round(total_cpu, 2), round(total_mem, 2), round(daily_cost, 2)),
        )
        conn.commit()

    return {
        "snapshot_ts": now,
        "node_count": node_count,
        "total_cpu_cores": round(total_cpu, 2),
        "total_memory_gi": round(total_mem, 2),
        "estimated_daily_cost_usd": round(daily_cost, 2),
        "estimated_monthly_cost_usd": round(daily_cost * 30, 2),
    }


def get_trend(days: int = 30) -> Dict:
    """Get cost trend over the last N days."""
    with _lock:
        conn = _db()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        rows = conn.execute(
            "SELECT ts, node_count, total_cpu_cores, total_memory_gi, estimated_daily_cost FROM cost_snapshots WHERE ts >= ? ORDER BY ts",
            (cutoff,),
        ).fetchall()

    points = [dict(r) for r in rows]
    if len(points) >= 2:
        first_cost = points[0]["estimated_daily_cost"]
        last_cost = points[-1]["estimated_daily_cost"]
        delta_pct = ((last_cost - first_cost) / first_cost * 100) if first_cost > 0 else 0
    else:
        delta_pct = 0

    return {
        "data_points": points,
        "period_days": days,
        "cost_change_pct": round(delta_pct, 1),
        "projection_30d_usd": round(points[-1]["estimated_daily_cost"] * 30, 2) if points else 0,
    }


def get_summary() -> Dict:
    with _lock:
        conn = _db()
        row = conn.execute("SELECT COUNT(*) as cnt, MAX(estimated_daily_cost) as peak FROM cost_snapshots").fetchone()
    return {
        "snapshots": row["cnt"] if row else 0,
        "peak_daily_cost_usd": round(row["peak"], 2) if row and row["peak"] else 0,
    }
