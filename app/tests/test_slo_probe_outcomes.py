"""Evaluate persisted synthetic checks using the same schema as the running agent."""

import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import slo_engine
import synthetic_monitor


@pytest.fixture
def probe(tmp_path, monkeypatch):
    db = synthetic_monitor._get_db(str(tmp_path / "synthetic.db"))
    monkeypatch.setattr(synthetic_monitor, "_db", lambda: db)
    monkeypatch.setattr(slo_engine, "_DB_PATH", str(tmp_path / "slo.db"))
    slo_engine.create_slo("checkout", probe_id=7, objective_pct=99.9, window_days=30)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    monkeypatch.setattr(slo_engine.time, "time", lambda: now.timestamp())

    def add(status, age=0, probe_id=7, repeats=1, ts=None):
        observed = ts or (now - timedelta(seconds=age)).isoformat()
        db.executemany("INSERT INTO probe_results(probe_id,ts,status) VALUES (?, ?, ?)",
                       [(probe_id, observed, status)] * repeats)
        db.commit()

    yield add, now
    db.close()


def test_success_and_burn_rates(probe):
    add, _ = probe
    add("up")
    first = slo_engine.evaluate_slo("checkout")
    assert first["compliance"]["total"] == 1
    assert first["compliance"]["success_pct"] == 100
    assert first["compliance"]["error_budget_remaining"] == 1
    assert first["overall_status"] == "healthy"
    add("down", age=60)
    add("degraded", age=400)
    result = slo_engine.evaluate_all()[0]
    assert result["windows"]["5m"]["success_pct"] == 50
    assert result["windows"]["5m"]["burn_rate"] == pytest.approx(500)
    assert result["windows"]["30m"]["total"] == 3
    assert result["compliance"]["success_pct"] == pytest.approx(100 / 3)
    assert result["overall_status"] == "firing"
    assert {a["name"] for a in result["alerts"]} == {"fast_burn", "slow_burn", "trend"}


def test_boundaries_and_utc(probe):
    add, now = probe
    add("up", ts=(now - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"))
    add("down", age=301)
    add("up", ts=now.astimezone(timezone(timedelta(hours=-6))).isoformat())
    add("down", age=30 * 86400 + 1)
    add("down", age=-2)
    add("down", probe_id=8)
    add("down", ts="not a timestamp")
    result = slo_engine.evaluate_slo("checkout")
    assert result["windows"]["5m"]["total"] == 2
    assert result["windows"]["5m"]["success_pct"] == 100
    assert result["compliance"]["total"] == 3


def test_long_compliance_window_is_not_the_latest_page(probe):
    add, _ = probe
    add("down", age=15 * 86400, repeats=10)
    add("up", age=30, repeats=5001)
    result = slo_engine.evaluate_slo("checkout")
    assert result["compliance"]["total"] == 5011
    assert result["compliance"]["error_budget_remaining"] == 0
    assert result["windows"]["24h"]["total"] == 5001


def test_no_history_is_distinct_from_storage_failure(probe, monkeypatch):
    result = slo_engine.evaluate_slo("checkout")
    assert result["overall_status"] == "no_data"
    assert result["compliance"]["success_pct"] is None

    def unavailable():
        raise sqlite3.OperationalError("storage unavailable")

    monkeypatch.setattr(synthetic_monitor, "_db", unavailable)
    result = slo_engine.evaluate_slo("checkout")
    assert result["overall_status"] == "unavailable"
    assert result["slo"]["name"] == "checkout"
