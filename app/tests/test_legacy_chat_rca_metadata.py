from __future__ import annotations

import os
import sys

from fastapi.testclient import TestClient

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import api as api_module


INCIDENT_TEXT = """
## Summary
Checkout pods are in CrashLoopBackOff.

## Root Cause
The container exits because DB_URL is missing.

## Evidence
- Pod status shows CrashLoopBackOff.
- Previous logs show KeyError: DB_URL.

## Recommended Fix
Set DB_URL from a Kubernetes Secret and restart the deployment.

## Validation
`kubectl rollout status deployment/checkout -n checkout`

## Rollback
`kubectl rollout undo deployment/checkout -n checkout`
"""


async def _fake_analyze(_prompt: str) -> str:
    return INCIDENT_TEXT


def test_api_chat_adds_rca_metadata_only_when_requested():
    original = api_module._run_analyze
    api_module._run_analyze = _fake_analyze
    try:
        client = TestClient(api_module.app)
        plain = client.post(
            "/api/chat",
            json={
                "stream": False,
                "messages": [{"role": "user", "content": "why is checkout broken?"}],
            },
        )
        assert plain.status_code == 200
        assert "metadata" not in plain.json()

        structured = client.post(
            "/api/chat",
            json={
                "stream": False,
                "structured": True,
                "messages": [{"role": "user", "content": "why is checkout broken?"}],
            },
        )
        payload = structured.json()
        assert structured.status_code == 200
        assert payload["message"]["content"] == INCIDENT_TEXT
        assert payload["metadata"]["response_type"] == "rca"
        assert payload["rca"]["root_cause"]
        assert "rollout status" in payload["rca"]["validation_commands"][0]
    finally:
        api_module._run_analyze = original
