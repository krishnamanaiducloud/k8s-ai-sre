from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

from response_envelope import build_response


def test_incident_response_includes_consistent_rca_contract():
    content = """
## Summary
The checkout API pod is in CrashLoopBackOff.

## Root Cause
The container exits immediately because the required DB_URL environment variable is missing.

## Evidence
- Pod status shows CrashLoopBackOff.
- Previous logs show KeyError: DB_URL.

## Timeline
- T1: Deployment rolled out a new checkout image.
- T2: The pod started and exited with code 1.

## Blast Radius
Only the checkout namespace is affected.

## Recommended Fix
Set DB_URL from the existing database Secret and restart the deployment.

## Validation
`kubectl rollout status deployment/checkout -n checkout`
`kubectl logs deployment/checkout -n checkout --tail=50`

## Rollback
Use `kubectl rollout undo deployment/checkout -n checkout` if the fix fails.

## Prevention
Add a pre-deploy configuration check for required environment variables.
"""

    response = build_response(
        content,
        intent="pod",
        intent_meta={"confidence": 0.82},
        facts={"namespace": "checkout", "pod_name": "checkout-abc123"},
    )
    payload = response.to_dict()
    rca = payload["rca"]

    assert payload["response_type"] == "rca"
    assert rca["summary"]
    assert rca["severity"]
    assert "DB_URL" in rca["root_cause"]
    assert rca["confidence_score"] == 0.82
    assert rca["evidence"]
    assert rca["timeline"]
    assert rca["blast_radius"]["scope"]
    assert "DB_URL" in rca["recommended_fix"]
    assert "kubectl rollout status deployment/checkout -n checkout" in rca["validation_commands"]
    assert "rollout undo" in rca["rollback_plan"]
    assert "pre-deploy" in rca["prevention_recommendation"]


def test_generic_response_does_not_force_rca_contract():
    response = build_response(
        "Photosynthesis converts light energy into chemical energy.",
        intent="generic",
        intent_meta={"confidence": 0.9},
    )
    assert response.to_dict()["rca"] == {}


def test_inline_recommended_fix_label_is_extracted_from_same_line():
    content = """
## Deterministic RCA

#### `ai-demo/crashloop-app` · Status: `Error` · Restarts: `4`

HIGH - CrashLoopBackOff
- **Root cause:** Container exited with code 1. Check logs for stack trace.
- **Recommended fix:** Inspect logs, fix the command, and roll out the corrected Deployment. Roll back with kubectl rollout undo deployment/crashloop-app -n ai-demo if the fix fails.

**Recent Warning events:**
> Warning BackOff restarting failed container.
"""

    response = build_response(content, intent="pod", intent_meta={"confidence": 1.0})
    rca = response.to_dict()["rca"]

    assert rca["root_cause"].startswith("Container exited with code 1")
    assert rca["recommended_fix"].startswith("Inspect logs")
    assert "Recent Warning" not in rca["recommended_fix"]
    assert "rollout undo deployment/crashloop-app -n ai-demo" in rca["rollback_plan"]


if __name__ == "__main__":
    test_incident_response_includes_consistent_rca_contract()
    test_generic_response_does_not_force_rca_contract()
    test_inline_recommended_fix_label_is_extracted_from_same_line()
    print("PASS test_response_envelope")
