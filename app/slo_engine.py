"""Service-Level Objective engine.

A minimal but faithful implementation of the Google SRE Workbook
multi-window / multi-burn-rate approach (Chapter 5).

Data model
----------
A *SLO definition* has:
  name           unique identifier, e.g. "api-availability"
  probe_id       foreign key into synthetic_monitor.probes (any existing probe)
  objective_pct  e.g. 99.9 (three 9s)
  window_days    compliance window, e.g. 30
  description    free-form

Evaluation
----------
At query time synthetic_monitor counts actual up checks across the full
compliance period and five windows (5m, 30m, 1h, 6h, 24h). For each we compute:
  success_pct = successful_runs / total_runs
  error_rate  = 1 - success_pct
  budget_rate = 1 - objective
  burn_rate   = error_rate / budget_rate  (infinity if budget_rate == 0)

An alert fires when BOTH windows in a pair exceed their burn-rate threshold:
  fast : 1h >= 14.4  AND  5m >= 14.4     (would burn 30-day budget in ~2h)
  slow : 6h >= 3     AND  30m >= 3       (would burn 30-day budget in ~10h)
  trend: 24h >= 1                        (budget spent over 30 days at current rate)

The engine is read-only on synthetic_monitor; it persists only the SLO definitions.

Wire-up is done by api.py (endpoints listed at the bottom of this file).
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

_DB_PATH = os.environ.get("SLO_DB", "/data/slo.db")
_lock = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS slo_definitions (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  name           TEXT UNIQUE NOT NULL,
  probe_id       INTEGER NOT NULL,
  objective_pct  REAL NOT NULL,
  window_days    INTEGER NOT NULL DEFAULT 30,
  description    TEXT DEFAULT '',
  created_at     REAL NOT NULL
);
"""


def _conn() -> sqlite3.Connection:
    """Return a connection; create schema on first call."""
    os.makedirs(os.path.dirname(_DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(_DB_PATH, timeout=5.0)
    c.row_factory = sqlite3.Row
    c.executescript(_SCHEMA)
    return c


def _db_op(op: str, ok: bool = True, err: str = "") -> None:
    try:
        import metrics as _m

        _m.record_db_op("slo", op, ok=ok, error_type=err)
    except Exception:  # pragma: no cover
        pass


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


def create_slo(
    name: str,
    probe_id: int,
    objective_pct: float,
    window_days: int = 30,
    description: str = "",
) -> Dict[str, Any]:
    """Register a new SLO. Idempotent by name (updates if name exists)."""
    if not (0.0 < objective_pct < 100.0):
        raise ValueError("objective_pct must be in (0, 100)")
    if window_days <= 0:
        raise ValueError("window_days must be positive")

    now = time.time()
    with _lock, _conn() as c:
        try:
            c.execute(
                "INSERT INTO slo_definitions(name, probe_id, objective_pct, window_days, description, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET "
                " probe_id=excluded.probe_id, objective_pct=excluded.objective_pct, "
                " window_days=excluded.window_days, description=excluded.description",
                (name, probe_id, objective_pct, window_days, description, now),
            )
            _db_op("upsert")
        except sqlite3.Error as exc:
            _db_op("upsert", ok=False, err=type(exc).__name__)
            raise

    return get_slo(name) or {}


def list_slos() -> List[Dict[str, Any]]:
    with _lock, _conn() as c:
        rows = c.execute("SELECT * FROM slo_definitions ORDER BY name").fetchall()
        _db_op("select")
    return [dict(r) for r in rows]


def get_slo(name: str) -> Optional[Dict[str, Any]]:
    with _lock, _conn() as c:
        row = c.execute("SELECT * FROM slo_definitions WHERE name = ?", (name,)).fetchone()
        _db_op("select")
    return dict(row) if row else None


def delete_slo(name: str) -> bool:
    with _lock, _conn() as c:
        cur = c.execute("DELETE FROM slo_definitions WHERE name = ?", (name,))
        _db_op("delete")
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

# Windows used for the multi-burn-rate evaluation. Seconds -> label.
_WINDOWS: List[tuple[int, str]] = [
    (5 * 60, "5m"),
    (30 * 60, "30m"),
    (60 * 60, "1h"),
    (6 * 60 * 60, "6h"),
    (24 * 60 * 60, "24h"),
]

# Alert pair thresholds (fast, short window), (slow, longer window).
# Matches Google SRE Workbook defaults for a 30-day budget.
_ALERT_PAIRS = [
    {"name": "fast_burn", "long": "1h", "short": "5m", "threshold": 14.4, "severity": "critical"},
    {"name": "slow_burn", "long": "6h", "short": "30m", "threshold": 3.0, "severity": "warning"},
    {"name": "trend", "long": "24h", "short": "24h", "threshold": 1.0, "severity": "info"},
]


def _window_stats(counts: tuple[int, int]) -> Dict[str, Any]:
    total, success = counts
    return {"total": total, "success": success, "success_pct": 100.0 * success / total if total else None}


def evaluate_slo(name: str) -> Dict[str, Any]:
    """Compute burn rates and alert statuses for an SLO."""
    slo = get_slo(name)
    if not slo:
        return {"error": f"SLO not found: {name}"}

    compliance_seconds = slo["window_days"] * 86400
    try:
        import synthetic_monitor

        counts = synthetic_monitor.probe_window_counts(
            slo["probe_id"], [seconds for seconds, _ in _WINDOWS] + [compliance_seconds], time.time()
        )
    except (ImportError, sqlite3.Error, OSError, OverflowError) as exc:
        log.warning("Cannot read probe history for SLO %s: %s", name, exc)
        return {"slo": slo, "overall_status": "unavailable", "error": "Probe history unavailable"}
    objective = float(slo["objective_pct"])
    budget_rate = max(1e-9, (100.0 - objective) / 100.0)  # error allowance

    windows: Dict[str, Dict[str, Any]] = {}
    for seconds, label in _WINDOWS:
        stats = _window_stats(counts[seconds])
        if stats["success_pct"] is None:
            burn_rate = None
            healthy = None
        else:
            error_rate = (100.0 - stats["success_pct"]) / 100.0
            burn_rate = error_rate / budget_rate
            healthy = stats["success_pct"] >= objective
        windows[label] = {
            "total": stats["total"],
            "success": stats["success"],
            "success_pct": stats["success_pct"],
            "burn_rate": burn_rate,
            "healthy": healthy,
        }

    # Evaluate alert pairs.
    alerts = []
    for pair in _ALERT_PAIRS:
        long_w = windows.get(pair["long"], {})
        short_w = windows.get(pair["short"], {})
        long_br = long_w.get("burn_rate")
        short_br = short_w.get("burn_rate")
        if long_br is None or short_br is None:
            continue
        if long_br >= pair["threshold"] and short_br >= pair["threshold"]:
            alerts.append(
                {
                    "name": pair["name"],
                    "severity": pair["severity"],
                    "threshold": pair["threshold"],
                    "long_window": pair["long"],
                    "long_burn_rate": round(long_br, 2),
                    "short_window": pair["short"],
                    "short_burn_rate": round(short_br, 2),
                }
            )

    # Compliance-window status (e.g. 30-day).
    compliance = _window_stats(counts[compliance_seconds])
    compliance_pct = compliance["success_pct"]
    remaining_budget = None
    if compliance_pct is not None:
        consumed_budget = (100.0 - compliance_pct) / (100.0 - objective) if objective < 100 else 0
        remaining_budget = max(0.0, 1.0 - consumed_budget)

    return {
        "slo": slo,
        "objective_pct": objective,
        "budget_rate": budget_rate,
        "compliance": {
            "window_days": slo["window_days"],
            "total": compliance["total"],
            "success_pct": compliance_pct,
            "error_budget_remaining": remaining_budget,
        },
        "windows": windows,
        "alerts": alerts,
        "overall_status": "no_data" if compliance_pct is None else "firing" if alerts else "healthy",
    }


def evaluate_all() -> List[Dict[str, Any]]:
    return [evaluate_slo(s["name"]) for s in list_slos()]


# ---------------------------------------------------------------------------
# Prometheus rule generator — emits a PrometheusRule CR YAML fragment.
# Uses the existing synthetic_monitor metrics if they are exported; otherwise
# the rules are informational placeholders that operators can wire to their
# own metrics.
# ---------------------------------------------------------------------------


def generate_prometheus_rule_yaml() -> str:
    """Return a PrometheusRule CR as a YAML string (one group per SLO)."""
    slos = list_slos()
    if not slos:
        return "# (no SLOs defined — POST /api/slo to create one)\n"

    out = [
        "apiVersion: monitoring.coreos.com/v1",
        "kind: PrometheusRule",
        "metadata:",
        "  name: k8s-ai-agent-slo-burn-rates",
        "  namespace: ai",
        "  labels:",
        "    app.kubernetes.io/part-of: k8s-ai-sre",
        "    release: prometheus",
        "spec:",
        "  groups:",
    ]
    for slo in slos:
        name = slo["name"]
        obj = slo["objective_pct"]
        probe = slo["probe_id"]
        out.extend(
            [
                f"    - name: slo.{name}",
                "      interval: 30s",
                "      rules:",
                f"        # Generated for SLO '{name}' (probe {probe}, target {obj}%)",
                f"        - record: slo:{name}:success_rate5m",
                f'          expr: avg_over_time(synthetic_probe_success{{probe_id="{probe}"}}[5m])',
                f"        - record: slo:{name}:success_rate1h",
                f'          expr: avg_over_time(synthetic_probe_success{{probe_id="{probe}"}}[1h])',
            ]
        )
        for pair in _ALERT_PAIRS:
            thr = pair["threshold"]
            out.extend(
                [
                    f"        - alert: SLO_{name}_{pair['name']}",
                    "          expr: |",
                    f"            (1 - slo:{name}:success_rate{pair['short']}) / (1 - {obj / 100:.6f}) >= {thr}",
                    "            and",
                    f"            (1 - slo:{name}:success_rate{pair['long']})  / (1 - {obj / 100:.6f}) >= {thr}",
                    "          for: 2m",
                    "          labels:",
                    f"            severity: {pair['severity']}",
                    f"            slo: {name}",
                    "          annotations:",
                    f'            summary: "SLO {name} {pair["name"]} — budget burning at {{{{ $value }}}}x"',
                ]
            )
    return "\n".join(out) + "\n"
