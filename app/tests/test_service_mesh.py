"""
test_service_mesh.py — Regression tests for service_mesh.py.

The killer bug this guards against: `detect_mesh()` previously aliased
`primary = meshes[0]` and then assigned `primary["all_meshes"] = meshes`,
producing a self-referential cycle (`meshes[0]["all_meshes"][0] is meshes[0]`).
FastAPI's JSON encoder raised `ValueError: Circular reference detected`,
the `/api/mesh/analyze` endpoint returned 500, and the UI rendered an empty
Service Mesh tab. This test calls `json.dumps()` on every public output
shape — any future regression that reintroduces a cycle (or a non-JSON-able
type) will fail here, before reaching the frontend.

Standalone:
    python tests/test_service_mesh.py
"""

from __future__ import annotations

import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import service_mesh


# Helpers


def _has_cycle(obj, seen=None) -> bool:
    """Detect any cycle in a nested dict/list structure.

    Uses object identity (`id()`) so two distinct dicts with equal contents
    are not flagged. Strings/numbers/bools are leaves and never cycle.
    """
    if seen is None:
        seen = set()
    if isinstance(obj, dict):
        if id(obj) in seen:
            return True
        seen.add(id(obj))
        for v in obj.values():
            if _has_cycle(v, seen):
                return True
        seen.discard(id(obj))
    elif isinstance(obj, (list, tuple)):
        if id(obj) in seen:
            return True
        seen.add(id(obj))
        for v in obj:
            if _has_cycle(v, seen):
                return True
        seen.discard(id(obj))
    return False


def _seed_one_mesh():
    """Force `detect_mesh()` to return one mesh by stubbing `_kubectl`.

    We stub at the function level so the test runs anywhere — no live cluster
    required. Returns a `restore` callable.
    """
    saved = service_mesh._kubectl

    def fake_kubectl(cmd: str, timeout: int = 15, max_output=None) -> str:
        # Fake a real Istio install: respond with a non-empty pod listing for
        # `istio-system`, return a deployment image for the version probe, and
        # return an ERROR for everything else (linkerd, consul, kong, ...).
        if "kubectl get pods -n istio-system -o name" in cmd and "ztunnel" not in cmd:
            return "pod/istiod-abc\npod/istio-ingress-xyz"
        if "kubectl get deployment istiod -n istio-system" in cmd:
            return "docker.io/istio/pilot:1.20.0"
        # Ambient mode probes — return ERROR so we test the non-ambient path
        if "ztunnel" in cmd or "gateway.istio.io/managed" in cmd:
            return "ERROR: not found"
        # All other meshes
        return "ERROR: namespace not found"

    service_mesh._kubectl = fake_kubectl

    def restore():
        service_mesh._kubectl = saved

    return restore


def _seed_no_mesh():
    """Force `detect_mesh()` to return `mesh: none` (no install detected)."""
    saved = service_mesh._kubectl
    service_mesh._kubectl = lambda cmd, timeout=15, max_output=None: "ERROR: nothing"

    def restore():
        service_mesh._kubectl = saved

    return restore


# Tests


def test_detect_mesh_no_install_is_serializable():
    restore = _seed_no_mesh()
    try:
        m = service_mesh.detect_mesh()
    finally:
        restore()
    assert m["mesh"] == "none"
    assert m["mesh_count"] == 0
    assert m["all_meshes"] == []
    assert _has_cycle(m) is False, "no-mesh result must not contain a cycle"
    json.dumps(m)  # Must not raise


def test_detect_mesh_with_istio_is_serializable():
    """Regression for the circular-ref bug that broke the Service Mesh tab."""
    restore = _seed_one_mesh()
    try:
        m = service_mesh.detect_mesh()
    finally:
        restore()

    assert m["mesh"] == "istio", f"expected istio, got {m['mesh']}"
    assert m["mesh_count"] == 1
    assert isinstance(m["all_meshes"], list)
    assert len(m["all_meshes"]) == 1
    assert m["all_meshes"][0]["mesh"] == "istio"

    # Critical: the entry inside all_meshes must NOT be the same object as primary
    assert m["all_meshes"][0] is not m, "all_meshes[0] aliases primary — JSON serialization will fail with a cycle"

    # Catch-all: any structural cycle anywhere in the result tree.
    assert _has_cycle(m) is False, "detect_mesh() output must be cycle-free"

    # And the canonical proof: it must round-trip through json.dumps without raising.
    serialized = json.dumps(m)
    assert "istio" in serialized
    assert "all_meshes" in serialized


def test_run_analysis_is_serializable_with_mesh():
    """Top-level: run_analysis() must produce a payload FastAPI can encode."""
    restore = _seed_one_mesh()
    try:
        result = service_mesh.run_analysis()
    finally:
        restore()
    # Must be a dict and must serialize. The cycle bug used to make this raise.
    assert isinstance(result, dict)
    assert _has_cycle(result) is False
    payload = json.dumps(result, default=str)
    assert len(payload) > 0
    # Spot-check expected top-level keys
    for key in (
        "ts",
        "scanned",
        "mesh",
        "sidecar",
        "mtls",
        "traffic",
        "gateway_resources",
        "unused_resources",
        "health_score",
        "health_level",
        "findings",
    ):
        assert key in result, f"run_analysis() missing key: {key}"


def test_run_analysis_through_fastapi_encoder():
    """The actual codepath /api/mesh/analyze goes through FastAPI's encoder.
    If `jsonable_encoder` chokes on the result, the endpoint returns 500."""
    try:
        from fastapi.encoders import jsonable_encoder
    except ImportError:
        return  # FastAPI not installed — skip silently

    restore = _seed_one_mesh()
    try:
        result = service_mesh.run_analysis()
    finally:
        restore()

    encoded = jsonable_encoder(result)
    payload = json.dumps(encoded)
    assert len(payload) > 100, "FastAPI-encoded payload looks suspiciously small"


def test_get_summary_is_serializable():
    """Both before-analysis and after-analysis summaries must be JSON-safe."""
    # Before analysis: should return {"scanned": False}
    # (We reset _last_analysis to be sure the test is hermetic.)
    saved_state = service_mesh._last_analysis
    try:
        service_mesh._last_analysis = None
        s = service_mesh.get_summary()
        assert s == {"scanned": False}
        json.dumps(s)

        # After analysis with a mesh: full summary, must serialize
        restore = _seed_one_mesh()
        try:
            service_mesh.run_analysis()
        finally:
            restore()
        s2 = service_mesh.get_summary()
        assert s2.get("scanned") is True
        assert s2.get("mesh_type") == "istio"
        assert _has_cycle(s2) is False
        json.dumps(s2)
    finally:
        service_mesh._last_analysis = saved_state


def test_run_analysis_no_mesh_still_returns_valid_shape():
    """When no service mesh is installed, the UI still expects a valid
    payload (with mesh.mesh == 'none') so the dashboard renders zeros
    rather than 'no data'."""
    restore = _seed_no_mesh()
    saved_state = service_mesh._last_analysis
    try:
        service_mesh._last_analysis = None
        result = service_mesh.run_analysis()
    finally:
        restore()
        service_mesh._last_analysis = saved_state

    assert result["mesh"]["mesh"] == "none"
    assert result["health_score"] == 0
    assert "No service mesh detected" in result["findings"]
    assert _has_cycle(result) is False
    json.dumps(result)


def test_detect_unused_mesh_resources_flags_istio_routing_gaps():
    """VirtualServices should surface missing gateways, bad destinations,
    missing subsets, and zero-endpoint routed Services."""
    saved = service_mesh._kubectl

    services = {
        "items": [
            {
                "metadata": {"namespace": "shop", "name": "checkout"},
                "spec": {"selector": {"app": "checkout"}},
            }
        ]
    }
    endpoints = {"items": [{"metadata": {"namespace": "shop", "name": "checkout"}, "subsets": []}]}
    pods = {
        "items": [
            {"metadata": {"namespace": "shop", "name": "checkout-v1", "labels": {"app": "checkout", "version": "v1"}}}
        ]
    }
    virtual_services = {
        "items": [
            {
                "metadata": {"namespace": "shop", "name": "checkout-route"},
                "spec": {
                    "gateways": ["missing-gateway"],
                    "http": [
                        {
                            "route": [
                                {"destination": {"host": "checkout", "subset": "v2"}},
                                {"destination": {"host": "ghost.shop.svc.cluster.local"}},
                            ]
                        }
                    ],
                },
            }
        ]
    }
    destination_rules = {
        "items": [
            {
                "metadata": {"namespace": "shop", "name": "checkout-dr"},
                "spec": {
                    "host": "checkout",
                    "subsets": [
                        {"name": "v1", "labels": {"version": "v1"}},
                        {"name": "v3", "labels": {"version": "v3"}},
                    ],
                },
            }
        ]
    }

    def fake_kubectl(cmd: str, timeout: int = 15, max_output=None) -> str:
        if "kubectl get services -A" in cmd:
            return json.dumps(services)
        if "kubectl get endpoints -A" in cmd:
            return json.dumps(endpoints)
        if "kubectl get pods -A" in cmd:
            return json.dumps(pods)
        if "kubectl get gateways.networking.istio.io" in cmd:
            return json.dumps({"items": []})
        if "kubectl get virtualservices.networking.istio.io" in cmd:
            return json.dumps(virtual_services)
        if "kubectl get destinationrules.networking.istio.io" in cmd:
            return json.dumps(destination_rules)
        if "kubectl get ingresses" in cmd:
            return json.dumps({"items": []})
        return "ERROR: not found"

    service_mesh._kubectl = fake_kubectl
    try:
        issues = service_mesh.detect_unused_mesh_resources()
    finally:
        service_mesh._kubectl = saved

    check_ids = {issue["check_id"] for issue in issues}
    assert "virtualservice-missing-gateway" in check_ids
    assert "virtualservice-missing-service" in check_ids
    assert "virtualservice-zero-endpoints" in check_ids
    assert "virtualservice-missing-subset" in check_ids
    assert "destinationrule-subset-zero-pods" in check_ids
    assert all({"kind", "namespace", "name", "reason", "severity", "check_id"} <= set(issue) for issue in issues)


# Standalonerunner


def _run_all():
    tests = [
        ("detect_mesh: no install is JSON-safe", test_detect_mesh_no_install_is_serializable),
        ("detect_mesh: with istio (cycle regression)", test_detect_mesh_with_istio_is_serializable),
        ("run_analysis: with mesh is JSON-safe", test_run_analysis_is_serializable_with_mesh),
        ("run_analysis: FastAPI encoder OK", test_run_analysis_through_fastapi_encoder),
        ("get_summary: before + after is JSON-safe", test_get_summary_is_serializable),
        ("run_analysis: no-mesh shape is valid", test_run_analysis_no_mesh_still_returns_valid_shape),
        ("mesh routing gaps: detected", test_detect_unused_mesh_resources_flags_istio_routing_gaps),
    ]
    passed = failed = 0
    for label, fn in tests:
        try:
            fn()
            print(f"  PASS  {label}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {label}\n        {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR {label}\n        {type(e).__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(_run_all())
