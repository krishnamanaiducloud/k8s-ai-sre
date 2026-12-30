from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import openshift_diagnostics


def test_openshift_diagnostics_degrades_when_resources_unavailable():
    original_run_text = openshift_diagnostics.kubectl_tool.run_text
    original_run_json = openshift_diagnostics.kubectl_tool.run_json
    openshift_diagnostics.kubectl_tool.run_text = lambda *args, **kwargs: ""
    openshift_diagnostics.kubectl_tool.run_json = lambda *args, **kwargs: None
    try:
        status = openshift_diagnostics.detect_openshift()
        report = openshift_diagnostics.diagnostics()
    finally:
        openshift_diagnostics.kubectl_tool.run_text = original_run_text
        openshift_diagnostics.kubectl_tool.run_json = original_run_json

    assert status["detected"] is False
    assert report["routes"]["available"] is False
    assert report["security_context_constraints"]["available"] is False


if __name__ == "__main__":
    test_openshift_diagnostics_degrades_when_resources_unavailable()
    print("PASS test_openshift_diagnostics")
