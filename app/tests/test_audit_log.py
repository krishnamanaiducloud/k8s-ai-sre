from __future__ import annotations

import os
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import audit_log


def test_audit_event_persists_and_redacts_sensitive_metadata():
    with tempfile.TemporaryDirectory() as tmp:
        audit_log.reset_for_tests(os.path.join(tmp, "audit.db"))
        try:
            event_id = audit_log.record_event(
                actor="pilot-admin",
                action="rca.analyze",
                resource_type="rca",
                resource_name="api.analyze",
                result="success",
                metadata={
                    "question_chars": 42,
                    "admin_token": "secret-token",
                    "nested": {"password": "secret-password", "safe": "ok"},
                },
            )

            assert event_id
            events = audit_log.list_events(limit=10)
            assert len(events) == 1
            event = events[0]
            assert event["actor"] == "pilot-admin"
            assert event["action"] == "rca.analyze"
            assert event["result"] == "success"
            assert event["metadata"]["question_chars"] == 42
            assert event["metadata"]["admin_token"] == "[REDACTED]"
            assert event["metadata"]["nested"]["password"] == "[REDACTED]"
            assert event["metadata"]["nested"]["safe"] == "ok"
        finally:
            audit_log.reset_for_tests(":memory:")


def test_audit_postgres_mode_falls_back_to_sqlite_without_url():
    with tempfile.TemporaryDirectory() as tmp:
        audit_log.reset_for_tests(os.path.join(tmp, "audit.db"), backend="postgres", database_url="")
        try:
            event_id = audit_log.record_event(
                actor="pilot-admin",
                action="scanner.execution",
                resource_type="scanner",
                result="success",
                metadata={"image": "nginx:1.25"},
            )

            assert event_id
            status = audit_log.store_status()
            assert status["backend"] == "postgres"
            assert status["active_backend"] == "sqlite"
            assert audit_log.list_events(action="scanner.execution")[0]["resource_type"] == "scanner"
        finally:
            audit_log.reset_for_tests(":memory:")


if __name__ == "__main__":
    test_audit_event_persists_and_redacts_sensitive_metadata()
    test_audit_postgres_mode_falls_back_to_sqlite_without_url()
    print("PASS test_audit_event_persists_and_redacts_sensitive_metadata")
