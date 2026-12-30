from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

from rca_metadata import build_rca_metadata


def test_incident_metadata_exposes_rca_without_raw_content():
    metadata = build_rca_metadata(
        """
## Summary
Payment pods are failing readiness checks.

## Root Cause
The readiness probe points at /ready but the container only exposes /healthz.

## Evidence
- Pod events show readiness probe failed with HTTP 404.
- Endpoint list has no ready addresses.

## Recommended Fix
Update the probe path to /healthz and roll the deployment.

## Validation
`kubectl get endpoints payment -n prod`

## Rollback
`kubectl rollout undo deployment/payment -n prod`
""",
        intent="chat",
    )

    assert "content" not in metadata
    assert metadata["response_type"] == "rca"
    assert metadata["rca"]["summary"]
    assert "readiness probe" in metadata["rca"]["root_cause"].lower()
    assert metadata["rca"]["evidence"]
    assert "kubectl get endpoints payment -n prod" in metadata["rca"]["validation_commands"]
    assert "rollout undo" in metadata["rca"]["rollback_plan"]


def test_generic_metadata_keeps_empty_rca_contract():
    metadata = build_rca_metadata("Hello, I can help investigate Kubernetes incidents.")

    assert metadata["response_type"] in {"generic", "greeting"}
    assert metadata["rca"] == {}
