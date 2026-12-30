from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

from audit_policy import classify_request


def test_audit_policy_classifies_sensitive_actions():
    assert classify_request("GET", "/api/incidents").action == "incident.viewed"
    assert classify_request("POST", "/api/chat").action == "rca.generated"
    assert classify_request("POST", "/analyze").action == "rca.generated"
    assert classify_request("POST", "/api/security/scan").action == "scanner.execution"
    assert classify_request("POST", "/api/security/scan/download").action == "report.export"
    assert classify_request("GET", "/api/security/secrets").action == "secret.access_attempted"
    assert classify_request("POST", "/api/gitops/webhook").action == "gitops.patch_generated"


def test_audit_policy_ignores_unimportant_paths():
    assert classify_request("GET", "/api/health") is None


if __name__ == "__main__":
    test_audit_policy_classifies_sensitive_actions()
    test_audit_policy_ignores_unimportant_paths()
    print("PASS test_audit_policy")
