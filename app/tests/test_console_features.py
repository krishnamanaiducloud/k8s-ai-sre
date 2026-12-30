"""Regression cases for the console's offline and read-only execution paths."""

import asyncio
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

APP = str(Path(__file__).resolve().parents[1])
if APP not in sys.path:
    sys.path.insert(0, APP)


def test_mcp_tools_and_errors():
    import mcp_server

    tools = asyncio.run(mcp_server.list_tools())
    assert "helm_releases" in {tool.name for tool in tools}
    assert len(asyncio.run(mcp_server.list_resources())) >= 6
    assert len(asyncio.run(mcp_server.list_resource_templates())) >= 2
    unknown = asyncio.run(mcp_server.call_tool("no_such_tool", {}))
    assert mcp_server.tool_error(unknown)


def test_mcp_auth():
    import auth

    for path, method in [("/mcp/sse", "GET"), ("/mcp/messages/", "POST"), ("/api/mcp/call", "POST")]:
        assert auth.required_permission_for_path(path, method) == "admin:manage"


def test_helm_observation_without_secret_access(monkeypatch):
    import helm_manager as helm

    monkeypatch.setattr(helm, "_json_run", lambda *a, **kw: {"ok": False, "stderr": "Forbidden"})
    meta = {"namespace": "qa", "name": "replica", "labels": {"app.kubernetes.io/instance": "suite"}}
    rows = [
        {"metadata": meta, "kind": "Deployment", "spec": {"replicas": 0}},
        {"metadata": meta, "kind": "DaemonSet", "status": {"numberReady": 1, "desiredNumberScheduled": 2}},
        {"metadata": {**meta, "namespace": "other"}, "kind": "Deployment"},
    ]

    def kubectl(args, **kwargs):
        assert args[:2] == ["kubectl", "get"] and "secrets" not in str(args)
        assert "-A" not in args and "qa" in args
        return SimpleNamespace(stdout=json.dumps({"items": rows}))

    monkeypatch.setattr(helm.subprocess, "run", kubectl)
    result = helm.list_releases("qa")
    assert result["source"] == "workloads" and result["count"] == 1
    assert not result["write_enabled"]
    workloads = result["releases"][0]["workloads"]
    assert [(row["ready"], row["desired"]) for row in workloads] == [(0, 0), (1, 2)]

    def deny(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "kubectl")

    monkeypatch.setattr(helm.subprocess, "run", deny)
    assert helm.list_releases("qa")["error"]


def test_helm_detail_reports_denied_access(monkeypatch):
    import helm_manager as helm

    monkeypatch.setattr(helm, "_run", lambda *a, **kw: {"ok": False, "error": "forbidden"})
    assert "forbidden" in helm.release_detail("qa", "suite")["error"]


def test_keyword_search_is_explicit_and_bounded():
    from routers.rag import _bundled_search

    result = _bundled_search("CrashLoopBackOff", 1)
    assert result["mode"] == "bundled-keyword" and not result["available"]
    assert result["count"] == 1 and "CrashLoopBackOff" in result["hits"][0]["title"]
    assert _bundled_search("zz_nonexistent_982", 8)["hits"] == []
    assert _bundled_search(" ? ", 8)["hits"] == []


def test_inventory_does_not_replace_verified_results(monkeypatch):
    import supply_chain as sc
    import network_policy as np

    def unexpected(*args, **kwargs):
        pytest.fail("Inventory contacted a registry")

    prior = {"ts": "previous"}
    monkeypatch.setattr(sc, "_last_analysis", prior)
    monkeypatch.setattr(np, "_last_analysis", prior)
    monkeypatch.setattr(sc, "_get_running_images", lambda: [{"image": "test-api:1.2.3"}])
    for fn in ("_get_sbom", "_get_vuln_summary", "_check_cosign"):
        monkeypatch.setattr(sc, fn, unexpected)
    for fn in ("_get_network_policies", "_get_pods", "_get_namespaces", "_get_services"):
        monkeypatch.setattr(np, fn, lambda: [])
    monkeypatch.setattr(np, "_cross_reference_cves", unexpected)
    report = sc.run_analysis(False, False, False, persist=False)
    assert report["inventory_only"] and not report["images"][0]["vulns"]["scanned"]
    assert report["vuln_checks"] == report["signature_checks"] == report["sbom_checks"] == 0
    assert np.run_analysis(False, persist=False)["inventory_only"]
    assert sc.get_last_analysis() == prior and np.get_last_analysis() == prior


def test_planner_never_reports_noop_as_remediation(monkeypatch):
    import auto_remediation_engine as engine
    from routers import advanced_ai

    action = {"namespace": "qa", "problem_type": "OOMKilled", "target": "pod1"}
    monkeypatch.setattr(engine, "analyze", lambda: {"actions": [action], "summary": {"problems_detected": 1}})
    plan = advanced_ai._self_healing_workflow({"namespace": "qa", "problem": "OOMKilled", "dry_run": False})
    assert plan["status"] == "approval_required" and plan["actions_taken"] == 0
    assert plan["remediation_plan"] == [action]
    assert not advanced_ai._self_healing_workflow({"namespace": "other"})["remediation_plan"]


def test_incident_scope_and_confidence(monkeypatch):
    import unified_timeline as timeline
    from routers import advanced_ai

    row = {"entity": "qa/Pod/app", "source": "kubectl"}
    hyp = {"root_entity": row["entity"], "title": "Pod restarts", "confidence": 0.8}
    view = SimpleNamespace(timeline=[row], hypotheses=[hyp])
    monkeypatch.setattr(timeline, "build_unified_timeline", lambda **kw: view)
    result = advanced_ai._autonomous_rca_workflow({"namespace": "qa", "resource": "app"})
    assert result["root_cause"] == "Pod restarts" and result["timeline"] == [row]
    other = advanced_ai._autonomous_rca_workflow({"namespace": "qa", "resource": "unrelated"})
    assert other["root_cause"] == "unknown" and other["status"] == "insufficient_evidence"


def test_cost_projection_scopes_savings_and_rejects_bad_horizon(monkeypatch):
    from fastapi import HTTPException
    import finops
    from routers import advanced_ai

    monkeypatch.setattr(finops, "namespace_costs", lambda: [{"namespace": "qa", "cost_per_hour": 2}])
    pods = [{"namespace": "qa", "cost_save_month": 3}, {"namespace": "other", "cost_save_month": 40}]
    monkeypatch.setattr(finops, "get_rightsize_recommendations", lambda: {"pod_recommendations": pods})
    result = advanced_ai._predictive_cost_workflow({"namespace": "qa", "horizon_days": 7})
    assert result["predicted_cost_trend"]["estimated_cost"] == 336
    assert result["projected_savings"] == 3
    assert advanced_ai._predictive_cost_workflow({"namespace": "missing"})["status"] == "insufficient_data"
    with pytest.raises(HTTPException):
        advanced_ai._predictive_cost_workflow({"horizon_days": -1})


def test_trivy_full_report_survives_preview_limits(monkeypatch):
    import network_policy
    import supply_chain
    import trivy_scanner as scanner

    monkeypatch.setattr(scanner, "_SCAN_CACHE", {})
    monkeypatch.setattr(scanner, "is_available", lambda: True)
    assert "unknown" in scanner.build_llm_summary().lower()
    rows = [
        {"VulnerabilityID": f"fixture-{i}", "PkgName": "sample", "Severity": "HIGH", "FixedVersion": "2.0.1"}
        for i in range(15)
    ]
    rows[-1]["Severity"] = "CRITICAL"
    reply = {"Results": [{"Target": "fixture", "Vulnerabilities": rows}]}
    proc = subprocess.CompletedProcess(["trivy"], 0, json.dumps(reply), "")
    monkeypatch.setattr(scanner, "_run_trivy", lambda *a, **kw: proc)
    image = "registry.example.invalid/sample:2.0.0"
    report = scanner.scan_image(image, limit=2)
    assert len(report["vulnerabilities"]) == 2
    assert report["summary"]["fixable"] == 15
    assert "Fixable: 15/15" in scanner.build_scan_summary(report)
    result = supply_chain._get_vuln_summary(image)
    assert result["fixable"] == 15 and result["top_cves"][0]["id"] == "fixture-14"
    assert result["top_cves"][0]["package"] == "sample"
    pod = {"namespace": "qa", "name": "workload", "images": [image], "risk": "high", "exposure": "open"}
    exposure = network_policy._cross_reference_cves([pod])[0]
    assert exposure["cve_high"] == 14 and exposure["cve_critical"] == 1 and exposure["cve_total"] == 15
    assert scanner.scan_images()["total"] == 15
    for entry in scanner._SCAN_CACHE.values():
        entry["timestamp"] = 0
    assert "unknown" in scanner.build_llm_summary().lower()


@pytest.mark.parametrize("code,body", [(1, "fatal: TLS error"), (1, '{"Results": [{}]}'), (0, "{}")])
def test_scanner_does_not_reinterpret_errors_as_clean_or_weaken_tls(monkeypatch, code, body):
    import trivy_scanner as scanner

    monkeypatch.setattr(scanner, "_SCAN_CACHE", {})
    monkeypatch.setattr(scanner, "_TRIVY_INSECURE", False)
    monkeypatch.setattr(scanner, "is_available", lambda: True)
    proc = subprocess.CompletedProcess(["trivy"], code, body, "")
    monkeypatch.setattr(scanner, "_run_trivy", lambda *a, **kw: proc)
    monkeypatch.setattr(scanner.subprocess, "run", lambda *a, **kw: pytest.fail("Unexpected insecure retry"))
    image = "registry.example.invalid/sample:2.0.0"
    assert scanner.scan_image(image).get("error")
    assert scanner.get_sbom(image).get("error")
    assert not scanner._SCAN_CACHE
