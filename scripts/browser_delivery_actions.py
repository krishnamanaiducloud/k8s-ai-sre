#!/usr/bin/env python3
"""Exercise delivery failures and recoveries with isolated, loopback-only API responses."""

import argparse
import os
import re
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


def fixtures():
    return {
        "/api/maintenance": {"active": False},
        "/api/maintenance/history": {"windows": []},
        "/api/maintenance/suppressed": {
            "alerts": [{"alert_name": "QA alert", "severity": "critical", "namespace": "payments"}]
        },
        "/api/maintenance/disable": {"error": "Window is locked"},
        "/api/helm/releases": {
            "write_enabled": True,
            "source": "helm",
            "releases": [{"name": "worker", "namespace": "qa", "status": "deployed"}],
        },
        "/api/helm/release": {"manifest": "QA manifest", "history": []},
        "/api/helm/action": {"ok": True, "stderr": "QA warning", "stdout": "QA preview"},
        "/api/gitops-reconcile/summary": {"scanned": True, "ts": "2026-12-19T11:00:00Z"},
        "/api/gitops-reconcile/report": {"error": "Report temporarily unavailable"},
        "/api/gitops/status": {"available": True},
        "/api/gitops/applications": {"error": "Live apps offline"},
        "/api/gitops/deployments": {
            "deployments": [
                {
                    "id": 1,
                    "app_name": "checkout",
                    "namespace": "orders",
                    "status": "Error",
                    "message": "Revision rejected",
                },
                {
                    "id": 2,
                    "app_name": "billing",
                    "namespace": "accounts",
                    "status": "Succeeded",
                    "message": "Revision accepted",
                },
            ]
        },
        "/api/drift/summary": {"baseline_configured": True, "baseline_items": 3, "baseline_source": "qa-golden"},
        "/api/drift/history": {"drifts": []},
        "/api/drift/snapshot": {"error": "Snapshot unavailable"},
        "/api/drift/baseline/snapshot": {"error": "Snapshot required"},
        "/api/drift/compare": {"drifts": [], "resolved": []},
    }


def button(main, name):
    return main.get_by_role("button", name=name, exact=True)


def maintenance(page, main, fx):
    fx["/api/maintenance"] = {"error": "Unknown maintenance state"}
    check_route(page, "maintenance")
    expect(main).to_contain_text("Maintenance status unknown.")
    expect(main).not_to_contain_text("System Normal")
    expect(main.get_by_label("Maintenance duration")).to_have_count(0)
    fx["/api/maintenance"] = {
        "active": True,
        "window_id": 42,
        "reason": "QA upgrade",
        "seconds_remaining": 120,
        "suppressed_count": 1,
    }
    with page.expect_request("**/api/maintenance/suppressed*") as req:
        button(main, "Retry").click()
    assert parse_qs(urlsplit(req.value.url).query)["window_id"] == ["42"]
    expect(main).to_contain_text("QA alert")
    end = button(main, "End Maintenance")
    end.click()
    expect(main.get_by_role("alert")).to_contain_text("Window is locked")
    expect(main).to_contain_text("MAINTENANCE ACTIVE")
    fx["/api/maintenance/disable"] = {"ok": True}
    fx["/api/maintenance"] = {"active": False}
    end.click()
    expect(main).to_contain_text("System Normal")
    expect(main).not_to_contain_text("QA alert")
    print("PASS maintenance unknown state, scoped suppressed alerts, rejected end and retry")


def helm(page, main):
    check_route(page, "helm")
    main.get_by_role("button", name="qa/worker").click()
    expect(main).to_contain_text("QA manifest")
    revision = main.get_by_label("Helm revision")
    revision.fill("2")
    run = button(main, "Run")
    run.click()
    expect(main).to_contain_text("QA preview")
    expect(main).to_contain_text("QA warning")
    dry = main.get_by_role("checkbox", name="Dry-run")
    dry.uncheck()
    expect(main).not_to_contain_text("QA preview")
    revision.fill("1")
    expect(dry).to_be_checked()
    main.get_by_label("Helm action").select_option("upgrade")
    main.get_by_label("Helm chart").fill("qa/worker")
    with page.expect_request("**/api/helm/action") as request:
        run.click()
    payload = request.value.post_data_json
    assert payload["dry_run"] is True and payload["revision"] == "" and payload["chart"] == "qa/worker"
    expect(main).to_contain_text("QA preview")
    main.get_by_label("Helm chart").fill("qa/new")
    expect(main).not_to_contain_text("QA preview")
    print("PASS Helm preview, dry-run reset and action-specific request fields")


def gitops(page, main, fx):
    check_route(page, "gitops/overview")
    expect(main.get_by_role("alert")).to_contain_text("Report temporarily unavailable")
    main.get_by_role("tablist", name="GitOps").locator('[data-section="history"]').click()
    expect(main.get_by_role("alert")).to_contain_text("Live apps offline")
    select = main.get_by_label("Filter deployment history")
    select.select_option("orders")
    expect(main).to_contain_text("Revision rejected")
    expect(main).not_to_contain_text("Revision accepted")
    expect(main.get_by_text("Error", exact=True)).to_have_class(re.compile("text-red-400"))
    fx["/api/gitops/applications"] = {"applications": []}
    fx["/api/gitops/deployments"]["deployments"].pop(0)
    button(main, "Refresh GitOps").click()
    expect(main).to_contain_text("Revision accepted")
    expect(select).to_have_value("")
    expect(main.get_by_role("alert")).to_have_count(0)
    print("PASS GitOps report error, partial history and filter reconciliation")


def drift(page, main, fx):
    check_route(page, "drift")
    expect(main).to_contain_text("qa-golden")
    compare = button(main, "Compare")
    compare.click()
    expect(main).to_contain_text("No drift detected")
    for name, error in [("Set Baseline", "Snapshot required"), ("Snapshot", "Snapshot unavailable")]:
        button(main, name).click()
        expect(main.get_by_role("alert")).to_contain_text(error)
        expect(main).not_to_contain_text("No drift detected")
    fx["/api/drift/compare"] = {"drifts": []}
    compare.click()
    expect(main.get_by_role("alert")).to_contain_text("comparison report is incomplete")
    fx["/api/drift/compare"] = {"error": "No baseline configured"}
    compare.click()
    expect(main.get_by_role("alert")).to_contain_text("No baseline configured")
    fx["/api/drift/snapshot"] = {"ts": "2026-12-19T10:00:00Z", "counts": {"pods": 3}}
    button(main, "Snapshot").click()
    expect(main).to_contain_text("Snapshot captured.")
    expect(main.get_by_role("alert")).to_have_count(0)
    print("PASS drift action failures, incomplete reports, stale result removal and retry")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base = parser.parse_args().base_url.rstrip("/")
    origin = urlsplit(base)
    if (
        origin.scheme not in {"http", "https"}
        or origin.hostname not in {"localhost", "127.0.0.1", "::1"}
        or origin.username
        or origin.password
        or origin.path
        or origin.query
        or origin.fragment
    ):
        parser.error("Use only a loopback HTTP(S) origin")
    fx = fixtures()
    errors = []

    def intercept(route):
        url = urlsplit(route.request.url)
        if url[:2] != origin[:2]:
            return route.abort()
        if url.path in fx:
            return route.fulfill(json=fx[url.path])
        if url.path.startswith(("/api/maintenance", "/api/helm/", "/api/gitops", "/api/drift/")):
            errors.append(url.path)
            return route.abort()
        return route.fallback()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(service_workers="block")
        page.set_default_timeout(30000)
        expect.set_options(timeout=20000)
        page.route("**/*", intercept)
        page.on("pageerror", lambda error: errors.append(error.name))
        try:
            sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        except Exception:
            raise RuntimeError("Local sign-in failed") from None
        content = page.get_by_role("main")
        maintenance(page, content, fx)
        helm(page, content)
        gitops(page, content, fx)
        drift(page, content, fx)
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
