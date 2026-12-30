from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import cluster_audit
import helm_manager
import image_filesystem
import insights_debug
import k8s_resource_browser


def test_resource_browser_lists_and_redacts(monkeypatch):
    def fake_run_text(args, timeout=15, max_output=None):
        if args[:2] == ["api-resources", "--verbs=list"]:
            return "NAME SHORTNAMES APIVERSION NAMESPACED KIND\npods po v1 true Pod\nsecrets v1 true Secret\n"
        if args and args[0] == "logs":
            return "line one\nline two"
        return ""

    def fake_run_json(args, timeout=30):
        if args[:2] == ["get", "pods"] and "-A" in args:
            return {
                "items": [
                    {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "namespace": "default",
                            "name": "web",
                            "creationTimestamp": "2026-01-01T00:00:00Z",
                        },
                        "spec": {"nodeName": "node-a", "containers": [{"name": "app", "image": "repo/web:1"}]},
                        "status": {
                            "phase": "Running",
                            "containerStatuses": [{"name": "app", "ready": True, "restartCount": 0}],
                        },
                    }
                ]
            }
        if args[:3] == ["get", "secrets", "db"]:
            return {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"namespace": "default", "name": "db"},
                "data": {"password": "c2VjcmV0"},
            }
        if args[:2] == ["get", "events"]:
            return {"items": []}
        return None

    monkeypatch.setattr(k8s_resource_browser.kubectl_tool, "run_text", fake_run_text)
    monkeypatch.setattr(k8s_resource_browser.kubectl_tool, "run_json", fake_run_json)

    kinds = k8s_resource_browser.list_resource_kinds()
    assert [k["name"] for k in kinds["kinds"]] == ["pods", "secrets"]

    listed = k8s_resource_browser.list_resources("pods")
    assert listed["total"] == 1
    assert listed["items"][0]["ready"] == "1/1"

    detail = k8s_resource_browser.get_resource_detail("secrets", "db", "default")
    assert detail["found"] is True
    assert detail["manifest"]["data"]["password"] == "<hidden>"
    assert "password: <hidden>" in detail["yaml"]


def test_cluster_audit_flags_core_risks(monkeypatch):
    pod = {
        "metadata": {"namespace": "default", "name": "api", "labels": {"app": "api"}},
        "spec": {
            "hostNetwork": True,
            "containers": [
                {
                    "name": "app",
                    "image": "repo/api:latest",
                    "securityContext": {"privileged": True, "allowPrivilegeEscalation": True},
                    "resources": {},
                }
            ],
        },
        "status": {"containerStatuses": [{"name": "app", "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]},
    }
    deployment = {
        "metadata": {"namespace": "default", "name": "api"},
        "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "api"}}, "template": {"spec": {"containers": []}}},
    }
    service = {
        "metadata": {"namespace": "default", "name": "api"},
        "spec": {"selector": {"app": "api"}},
    }
    endpoint = {"metadata": {"namespace": "default", "name": "api"}, "subsets": []}

    def fake_get(resource):
        return {
            "pods": [pod],
            "deployments": [deployment],
            "statefulsets": [],
            "daemonsets": [],
            "services": [service],
            "endpoints": [endpoint],
            "poddisruptionbudgets": [],
            "networkpolicies": [],
            "configmaps": [],
            "secrets": [],
            "persistentvolumeclaims": [],
        }.get(resource, [])

    monkeypatch.setattr(cluster_audit, "_get", fake_get)
    monkeypatch.setattr(cluster_audit, "_get_cluster", lambda resource: [])

    report = cluster_audit.run_scan()
    check_ids = {f["check_id"] for f in report["findings"]}
    assert "privileged-container" in check_ids
    assert "host-network" in check_ids
    assert "crashlooping-pod" in check_ids
    assert "service-without-endpoints" in check_ids
    assert report["total_findings"] >= 6


def test_endpoint_health_falls_back_to_legacy_endpoints(monkeypatch):
    service = {
        "metadata": {"namespace": "default", "name": "api"},
        "spec": {"type": "ClusterIP", "selector": {"app": "api"}, "ports": [{"port": 80, "targetPort": 8080}]},
    }
    pod = {
        "metadata": {"namespace": "default", "name": "api-abc", "labels": {"app": "api"}},
        "status": {"phase": "Running"},
    }
    endpoint = {
        "metadata": {"namespace": "default", "name": "api"},
        "subsets": [{"addresses": [{"ip": "10.0.0.10"}]}],
    }

    def fake_kubectl_json(args, timeout=20):
        if args[:2] == ["get", "services"]:
            return {"items": [service]}
        if args[:2] == ["get", "endpointslices.discovery.k8s.io"]:
            return {}
        if args[:2] == ["get", "endpoints"]:
            return {"items": [endpoint]}
        if args[:2] == ["get", "pods"]:
            return {"items": [pod]}
        return {}

    monkeypatch.setattr(insights_debug, "_kubectl_json", fake_kubectl_json)

    report = insights_debug.endpoint_health()
    assert report["summary"]["with_issues"] == 0
    assert report["summary"]["zero_endpoints"] == 0
    assert report["summary"]["bad_selector"] == 0


def test_helm_action_forces_dry_run_when_writes_disabled(monkeypatch):
    monkeypatch.setattr(helm_manager, "_helm_available", lambda: True)
    monkeypatch.setattr(helm_manager, "_WRITE_ENABLED", False)
    monkeypatch.setattr(helm_manager, "_DISABLE_WRITE", False)

    seen = {}

    def fake_run(args, timeout=60):
        seen["args"] = args
        return {"ok": True, "command": "helm " + " ".join(args), "stdout": "dry run ok", "stderr": ""}

    monkeypatch.setattr(helm_manager, "_run", fake_run)
    result = helm_manager.action({"action": "uninstall", "namespace": "default", "release": "web", "dry_run": False})
    assert result["dry_run"] is True
    assert "--dry-run" in seen["args"]


def test_image_filesystem_reports_missing_crane(monkeypatch):
    monkeypatch.setattr(image_filesystem.shutil, "which", lambda name: None)
    result = image_filesystem.list_files("registry.example.com/app:1.0")
    assert result["filesystem_available"] is False
    assert result["entries"] == []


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

    tests = [
        test_resource_browser_lists_and_redacts,
        test_cluster_audit_flags_core_risks,
        test_endpoint_health_falls_back_to_legacy_endpoints,
        test_helm_action_forces_dry_run_when_writes_disabled,
        test_image_filesystem_reports_missing_crane,
    ]
    for test in tests:
        mp = _MonkeyPatch()
        try:
            test(mp)
            print(f"PASS {test.__name__}")
        finally:
            mp.undo()
