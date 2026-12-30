from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import synthetic_monitor


def test_normalize_http_targets():
    assert synthetic_monitor.normalize_probe_url("google.com", "http") == "https://google.com"
    assert synthetic_monitor.normalize_probe_url("www.google.com", "http") == "https://www.google.com"
    assert synthetic_monitor.normalize_probe_url("http://google.com", "http") == "http://google.com"
    assert synthetic_monitor.normalize_probe_url("example.com:443/health", "http") == "https://example.com:443/health"
    assert synthetic_monitor.normalize_probe_url("localhost:8080/health", "http") == "http://localhost:8080/health"
    assert synthetic_monitor.normalize_probe_url("10.0.0.5:8080", "http") == "http://10.0.0.5:8080"


def test_normalize_dns_and_tcp_targets():
    assert synthetic_monitor.normalize_probe_url("dns://google.com", "dns") == "google.com"
    assert synthetic_monitor.normalize_probe_url("google.com", "dns") == "google.com"
    assert synthetic_monitor.normalize_probe_url("tcp://google.com:443", "tcp") == "google.com:443"
    assert synthetic_monitor.normalize_probe_url("google.com:443", "tcp") == "google.com:443"


def test_ssl_fallback_success_is_up(monkeypatch):
    calls = []

    class FakeResponse:
        status_code = 200
        content = b"ok"
        text = "ok"
        headers = {}

    def fake_request(method, url, **kwargs):
        calls.append({"url": url, "verify": kwargs.get("verify")})
        if kwargs.get("verify") is True:
            raise synthetic_monitor._req.exceptions.SSLError("certificate verify failed")
        return FakeResponse()

    monkeypatch.setattr(synthetic_monitor._req, "request", fake_request)
    monkeypatch.setattr(synthetic_monitor, "_check_cert_expiry", lambda url, ssl_verify=True: None)

    result = synthetic_monitor.run_probe(
        {
            "id": 0,
            "name": "Google",
            "url": "google.com",
            "probe_type": "http",
            "expected_status": 200,
            "ssl_verify": True,
            "timeout_sec": 5,
        },
        persist=False,
    )

    assert result["status"] == "up"
    assert result["error"] is None
    assert result["ssl_fallback"] is True
    assert result["url"] == "https://google.com"
    assert calls == [
        {"url": "https://google.com", "verify": True},
        {"url": "https://google.com", "verify": False},
    ]


def test_compute_slo_reports_latency_and_can_clear_history():
    old_conn = synthetic_monitor._db_conn
    conn = synthetic_monitor._get_db(":memory:")
    synthetic_monitor._db_conn = conn
    try:
        probe_id = synthetic_monitor.add_probe(
            name="Latency",
            url="example.com",
            probe_type="http",
            slo_target_pct=99.0,
            slo_latency_ms=2000,
        )
        now = synthetic_monitor.datetime.now(synthetic_monitor.timezone.utc).isoformat()
        db = synthetic_monitor._db()
        db.execute(
            "INSERT INTO probe_results (probe_id, ts, status, latency_ms, http_status) VALUES (?,?,?,?,?)",
            (probe_id, now, "up", 1000, 200),
        )
        db.execute(
            "INSERT INTO probe_results (probe_id, ts, status, latency_ms, http_status) VALUES (?,?,?,?,?)",
            (probe_id, now, "degraded", 3000, 200),
        )
        db.commit()

        slo = synthetic_monitor.compute_slo(probe_id)
        assert slo["total_checks"] == 2
        assert slo["availability_pct"] == 50.0
        assert slo["slo_met"] is False
        assert slo["latency_slo_ms"] == 2000
        assert slo["latency_breached"] is True
        assert slo["latency_slo_met"] is False
        assert slo["p99_ms"] == 3000

        assert synthetic_monitor.clear_probe_history(probe_id) == 2
        empty = synthetic_monitor.compute_slo(probe_id)
        assert empty["total_checks"] == 0
        assert empty["latency_slo_ms"] == 2000
    finally:
        conn.close()
        synthetic_monitor._db_conn = old_conn


if __name__ == "__main__":

    class _MonkeyPatch:
        def __init__(self):
            self._undo = []

        def setattr(self, obj, name, value):
            old = getattr(obj, name)
            self._undo.append((obj, name, old))
            setattr(obj, name, value)

        def undo(self):
            for obj, name, old in reversed(self._undo):
                setattr(obj, name, old)

    test_normalize_http_targets()
    print("PASS test_normalize_http_targets")
    test_normalize_dns_and_tcp_targets()
    print("PASS test_normalize_dns_and_tcp_targets")
    mp = _MonkeyPatch()
    try:
        test_ssl_fallback_success_is_up(mp)
        print("PASS test_ssl_fallback_success_is_up")
    finally:
        mp.undo()
    test_compute_slo_reports_latency_and_can_clear_history()
    print("PASS test_compute_slo_reports_latency_and_can_clear_history")
