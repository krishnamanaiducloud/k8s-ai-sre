from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import metrics


def test_normalize_path_masks_known_dynamic_segments():
    cases = {
        "/api/nodes/kind-control-plane": "/api/nodes/{node_name}",
        "/api/traces/trace/abc123": "/api/traces/trace/{trace_id}",
        "/api/incidents/timeline/hyp-123": "/api/incidents/timeline/{hypothesis_id}",
        "/api/security/scanners/trivy": "/api/security/scanners/{scanner_id}",
        "/api/synthetic/probes/probe-1/status": "/api/synthetic/probes/{probe_id}/status",
        "/api/runbook/rb-123": "/api/runbook/{runbook_id}",
    }
    for raw, expected in cases.items():
        assert metrics._normalize_path(raw) == expected


def test_normalize_path_keeps_static_routes():
    assert metrics._normalize_path("/api/nodes/list") == "/api/nodes/list"
    assert metrics._normalize_path("/api/synthetic/probes/preview") == "/api/synthetic/probes/preview"
    assert metrics._normalize_path("/api/runbook/list") == "/api/runbook/list"


if __name__ == "__main__":
    test_normalize_path_masks_known_dynamic_segments()
    test_normalize_path_keeps_static_routes()
    print("PASS test_metrics")
