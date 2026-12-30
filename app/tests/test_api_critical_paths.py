from __future__ import annotations

import os
import sys
from types import SimpleNamespace

from fastapi.testclient import TestClient

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import api as api_module
import response_envelope
import routers.cluster_ops as cluster_ops_module
import unified_timeline


INCIDENT_TEXT = """
## Summary
The demo workload is failing in namespace ai-demo.

## Root Cause
The container exits immediately and Kubernetes reports CrashLoopBackOff.

## Evidence
- Pod status shows CrashLoopBackOff.
- Events show BackOff restarting failed container.

## Timeline
- T0: Deployment created.
- T1: Container exited with code 1.

## Recommended Fix
Fix the command or image and roll out the Deployment.

## Validation
`kubectl rollout status deployment/crashloop-app -n ai-demo`

## Rollback
`kubectl rollout undo deployment/crashloop-app -n ai-demo`

## Prevention
Add a pre-deploy smoke test for the container command.
"""


async def _fake_run_analyze(_prompt: str) -> str:
    return INCIDENT_TEXT


def _fake_analyze_with_envelope(_question: str):
    return response_envelope.build_response(
        INCIDENT_TEXT,
        intent="pod",
        intent_meta={"confidence": 0.91},
        facts={"namespace": "ai-demo", "pod_name": "crashloop-app"},
    )


def _client() -> TestClient:
    return TestClient(api_module.app)


def test_critical_routes_are_registered():
    paths = api_module.app.openapi()["paths"]
    for path in (
        "/api/health",
        "/api/cluster/health",
        "/analyze",
        "/api/analyze",
        "/api/chat",
        "/api/incidents/timeline",
        "/api/correlation/hypotheses",
        "/api/features",
    ):
        assert path in paths


def test_health_and_feature_flags_endpoints():
    client = _client()

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["version"]
    assert health.json()["version"] == api_module.app.version

    features = client.get("/api/features")
    assert features.status_code == 200
    payload = features.json()
    assert payload["routes_removed"] is False
    assert isinstance(payload["features"], list)


def test_cluster_health_uses_mocked_kubectl():
    original = api_module._kubectl_tool.run_text

    def fake_run_text(args, timeout=15, max_output=None):  # noqa: ARG001
        if args[:2] == ["get", "nodes"]:
            return "kind-control-plane Ready control-plane 1d v1.30.0\n"
        if args[:2] == ["get", "pods"]:
            return (
                "default healthy 1/1 Running 0 1m\n"
                "default broken 0/1 CrashLoopBackOff 3 1m\n"
                "default waiting 0/1 Pending 0 1m\n"
            )
        if args[:2] == ["top", "nodes"]:
            return "kind-control-plane 100m 10% 512Mi 20%\n"
        if args[:2] == ["get", "pvc"]:
            return "default data Pending  1Gi RWO demo-no-provisioner 1m\n"
        return ""

    api_module._kubectl_tool.run_text = fake_run_text
    try:
        response = _client().get("/api/cluster/health")
    finally:
        api_module._kubectl_tool.run_text = original

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["nodes"]["ready"] == 1
    assert payload["pods"]["failing"] == 1
    assert payload["storage"]["pvc_pending"] == 1


def test_health_cannot_be_healthy_if_node_or_pod_inventory_fails(monkeypatch):
    for missing in ("nodes", "pods"):
        def inventory(args, **kwargs):
            if args[:2] == ["get", missing]:
                raise RuntimeError("inventory unavailable")
            if args[:2] == ["get", "nodes"]:
                return "test-node Ready control-plane 1h v1.34.0\n"
            if args[:2] == ["get", "pods"]:
                return "default worker 1/1 Running 0 1h\n"
            return ""

        monkeypatch.setattr(api_module._kubectl_tool, "run_text", inventory)
        response = _client().get("/api/cluster/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "degraded"
        assert data["warnings"] == [f"kubectl get {missing} failed"]


def test_analyze_and_chat_paths_are_mocked_and_structured():
    original_run = api_module._run_analyze
    original_envelope = response_envelope.analyze_with_envelope
    api_module._run_analyze = _fake_run_analyze
    response_envelope.analyze_with_envelope = _fake_analyze_with_envelope
    try:
        client = _client()

        legacy = client.post("/analyze", json={"question": "why is the demo broken?", "structured": True})
        assert legacy.status_code == 200
        legacy_payload = legacy.json()
        assert legacy_payload["response_type"] == "rca"
        assert legacy_payload["rca"]["root_cause"]

        structured = client.post("/api/analyze", json={"question": "why is the demo broken?"})
        assert structured.status_code == 200
        structured_payload = structured.json()
        assert structured_payload["response_type"] == "rca"
        assert structured_payload["rca"]["confidence_score"] == 0.91

        chat = client.post(
            "/api/chat",
            json={
                "stream": False,
                "structured": True,
                "messages": [{"role": "user", "content": "why is the demo broken?"}],
            },
        )
        assert chat.status_code == 200
        chat_payload = chat.json()
        assert chat_payload["message"]["content"] == INCIDENT_TEXT
        assert "rollout status" in chat_payload["rca"]["validation_commands"][0]
    finally:
        api_module._run_analyze = original_run
        response_envelope.analyze_with_envelope = original_envelope


def test_known_generic_question_uses_fast_path_without_heavy_analyze():
    original_analyze = api_module.analyze

    def fail_if_called(_prompt: str) -> str:
        raise AssertionError("known generic question should not enter heavy analyze path")

    api_module.analyze = fail_if_called
    try:
        client = _client()

        legacy = client.post("/analyze", json={"question": "What is Brillio LLC?"})
        assert legacy.status_code == 200
        legacy_payload = legacy.json()
        assert legacy_payload["response"].startswith("Brillio LLC is")
        assert legacy_payload["intent"] == "generic"
        assert legacy_payload["response_type"] == "generic"

        chat = client.post(
            "/api/chat",
            json={
                "stream": False,
                "messages": [{"role": "user", "content": "What is Brillio LLC?"}],
            },
        )
        assert chat.status_code == 200
        assert chat.json()["message"]["content"].startswith("Brillio LLC is")
    finally:
        api_module.analyze = original_analyze


def test_timeline_and_correlation_paths_are_mocked():
    original_timeline = unified_timeline.build_unified_timeline
    original_legacy_timeline = cluster_ops_module.incident_timeline.build_timeline
    original_legacy_summary = cluster_ops_module.incident_timeline.build_summary
    original_correlation = api_module._correlation_v2

    class FakeTimeline:
        def to_dict(self):
            return {
                "summary": {"status": "degraded"},
                "timeline": [{"event": "BackOff", "severity": "warning"}],
                "hypotheses": [],
                "affected_entities": ["ai-demo/pod/crashloop-app"],
            }

    class FakeHypothesis:
        def to_dict(self):
            return {"id": "hyp-1", "pattern": "crash_loop", "confidence": 0.9}

    unified_timeline.build_unified_timeline = lambda **_kwargs: FakeTimeline()
    cluster_ops_module.incident_timeline.build_timeline = lambda *_args, **_kwargs: {
        "timeline": [{"event": "BackOff", "severity": "warning"}],
        "affected_entities": ["ai-demo/pod/crashloop-app"],
    }
    cluster_ops_module.incident_timeline.build_summary = lambda _result: {"status": "degraded"}
    api_module._correlation_v2 = SimpleNamespace(recent_hypotheses=lambda **_kwargs: [FakeHypothesis()])
    try:
        client = _client()
        timeline = client.get("/api/incidents/timeline?include_kubectl=false")
        assert timeline.status_code == 200
        timeline_payload = timeline.json()
        assert (
            timeline_payload.get("timeline", timeline_payload.get("data", {}).get("timeline"))[0]["event"] == "BackOff"
        )

        hypotheses = client.get("/api/correlation/hypotheses")
        assert hypotheses.status_code == 200
        assert hypotheses.json()["hypotheses"][0]["pattern"] == "crash_loop"
    finally:
        unified_timeline.build_unified_timeline = original_timeline
        cluster_ops_module.incident_timeline.build_timeline = original_legacy_timeline
        cluster_ops_module.incident_timeline.build_summary = original_legacy_summary
        api_module._correlation_v2 = original_correlation


if __name__ == "__main__":
    test_critical_routes_are_registered()
    test_health_and_feature_flags_endpoints()
    test_cluster_health_uses_mocked_kubectl()
    test_analyze_and_chat_paths_are_mocked_and_structured()
    test_known_generic_question_uses_fast_path_without_heavy_analyze()
    test_timeline_and_correlation_paths_are_mocked()
    print("PASS test_api_critical_paths")
