#!/usr/bin/env python3
"""Check incident navigation, analysis, SLO data and authenticated report downloads on loopback."""

import argparse
import json
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_operations import Fixtures, button
from browser_regression import check_route, sign_in


class IncidentFixtures(Fixtures):
    """Use the operations guard for all writes and a protected HTML report for the export."""

    report_html = "<!doctype html><html><body><h1>QA executive snapshot</h1></body></html>"
    reject_export = True

    def handle(self, route):
        req = route.request
        url = urlsplit(req.url)
        if req.method == "GET" and url[:2] == self.origin and url.path == "/api/executive/html":
            if not (req.header_value("Authorization") or "").startswith("Bearer "):
                self.errors.append("Executive export did not send the session header")
                route.abort()
            elif self.reject_export:
                route.fulfill(status=403, json={"detail": "Export denied"})
            else:
                route.fulfill(content_type="text/html", body=self.report_html)
            return
        super().handle(route)


def incidents(page, main, fx):
    pod = {"namespace": "qa-orders", "pod": "orders-0", "container": "api", "restart_count": 12}
    crash = {**pod, "pattern": "CrashLoopBackOff"}
    oom = {**pod, "pattern": "OOMKilled", "memory_limit": "128Mi"}
    runbooks = [
        {**oom, "title": "Memory guide", "diagnosis_steps": ["Inspect memory usage"]},
        {**crash, "title": "Startup guide", "diagnosis_steps": ["Inspect startup logs"]},
    ]
    report = {
        "ts": "2026-12-19T01:00:00Z",
        "total_incidents": 3,
        "runbook_count": 2,
        "crashloop_count": 2,
        "oomkilled_count": 1,
        "crashloops": [crash, {**crash, "namespace": "qa-archive"}],
        "oomkilled": [oom],
        "runbooks": runbooks,
        "correlations": [],
        "event_patterns": [],
    }
    fx.reads["/api/incidents/summary"] = {**report, "scanned": True}
    fx.reads["/api/incidents/report"] = report
    check_route(page, "incidents/crashloops")
    expect(main.get_by_role("row").filter(has_text="qa-archive")).to_contain_text("No matching runbook")
    button(main.get_by_role("row").filter(has_text="qa-orders"), "Runbook").click()
    expect(page).to_have_url(re.compile(r"#incidents/runbooks$"))
    expect(main).to_contain_text("Inspect startup logs")
    expect(main).not_to_contain_text("Inspect memory usage")
    button(main, "Back to runbook list").click()
    main.get_by_role("button", name=re.compile("Memory guide")).press("Enter")
    expect(main).to_contain_text("Inspect memory usage")
    main.get_by_role("tab", name="OOMKilled", exact=True).click()
    button(main, "Runbook").click()
    expect(main).to_contain_text("Inspect memory usage")
    analyze = button(main, "Analyze")
    fx.submit("/api/incidents/analyze", analyze, {}, {"error": "Fixture analysis unavailable"})
    expect(main.get_by_role("alert")).to_contain_text("Fixture analysis unavailable")
    expect(main).to_contain_text("Inspect memory usage")
    clean = {**report, "crashloops": [], "oomkilled": [], "runbooks": [], "runbook_count": 0, "total_incidents": 0}
    fx.submit("/api/incidents/analyze", analyze, {}, clean)
    expect(main).to_contain_text("No runbooks needed")
    expect(main).not_to_contain_text("Inspect memory usage")
    expect(main.get_by_role("alert")).to_have_count(0)
    print("PASS incident pattern and namespace match, keyboard selection and failed/successful reanalysis")


def correlation(page, main, fx):
    component = "orders-fixture"
    cause = {"component": component, "severity": "HIGH", "reason": "Queue saturation", "confidence": 0.9}
    datasets = {
        "summary": {"scanned": True},
        "history": {"history": []},
        "signals": {"signals": []},
        "timeline": {"timeline": []},
        "entity-graph": {"entities": [], "edges": []},
        "correlations": {},
        "rca": {"status": "RCA_COMPLETE", "root_cause": cause, "causal_chain": ["T0: Queue backlog"]},
        "problems": {
            "problems": [
                {
                    "problem_id": "QA-CORR-1",
                    "title": "Order processing stalled",
                    "affected_count": 1,
                    "affected_entities": ["pod:orders-worker"],
                    "signal_count": 1,
                    "signals": [{"entity": component, "severity": "HIGH", "description": "Lag increased"}],
                }
            ]
        },
    }
    fx.reads.update({f"/api/correlation/{key}": value for key, value in datasets.items()})
    check_route(page, "correlation/rca")
    expect(main).to_contain_text("Queue saturation")
    main.get_by_role("tab", name="Problems", exact=True).click()
    main.locator("summary").filter(has_text="Signals (1)").click()
    expect(main.get_by_text("Lag increased", exact=False).first).to_be_visible()
    main.locator("summary").filter(has_text="Affected entities (1)").click()
    expect(main.get_by_text("orders-worker", exact=True)).to_be_visible()
    main.get_by_role("tab", name="5-Whys Deep RCA").click()
    analyze = button(main, "Run 5-Whys Analysis")
    endpoint = "/api/rca/enhanced"
    payload = {"query": component}
    fx.submit(endpoint, analyze, payload, {"error": "Fixture inference denied"})
    expect(main.get_by_role("alert")).to_contain_text("Fixture inference denied")
    expect(main).not_to_contain_text("Why Levels")
    why = {"level": 1, "question": "Why did processing stop?", "answer": "The queue reached its limit."}
    fx.submit(endpoint, analyze, payload, {"five_whys": [why], "confidence": "medium", "duration_seconds": 2})
    expect(main).to_contain_text(why["answer"])
    expect(main.get_by_role("alert")).to_have_count(0)
    button(main, "Refresh data").click()
    expect(main).not_to_contain_text(why["answer"])
    print("PASS correlation signal and entity details, enhanced RCA failure, retry and refresh")


def dashboards(page, main, fx):
    def objective(name, total, percentage, budget):
        return {
            "slo": {"name": name},
            "objective_pct": 99.9,
            "compliance": {
                "window_days": 30,
                "total": total,
                "success_pct": percentage,
                "error_budget_remaining": budget,
            },
            "overall_status": "firing" if total and percentage == 0 else "healthy",
        }

    endpoint = "/api/slo/status"
    fx.reads[endpoint] = {
        "slos": [objective("QA gateway", 12, 0, 0), objective("QA worker", 0, None, None), objective("API", 10, 100, 1)]
    }
    check_route(page, "dashboard/slo-sla")
    row = main.get_by_role("row").filter(has_text="QA gateway")
    expect(row.get_by_role("cell", name="0%", exact=True)).to_have_count(2)
    expect(main.get_by_role("row").filter(has_text="QA worker")).to_contain_text("no data")
    search = main.get_by_label("Filter objectives")
    search.fill("gateway")
    export = button(main, "Export Report")
    with page.expect_download() as download:
        export.click()
    assert download.value.suggested_filename == "slo-status.json"
    rows = json.loads(download.value.path().read_text(encoding="utf-8"))["slos"]
    assert len(rows) == 1 and rows[0]["name"] == "QA gateway"
    assert rows[0]["success_pct"] == 0 and rows[0]["budget_remaining_pct"] == 0
    search.fill("missing-objective")
    expect(export).to_be_disabled()
    expect(main).to_contain_text("No matching objectives.")
    search.clear()
    fx.reads[endpoint] = {"error": "Objectives temporarily unavailable"}
    refresh = button(main, "Refresh objectives")
    refresh.click()
    expect(main.get_by_role("alert")).to_contain_text("Objectives temporarily unavailable")
    expect(export).to_be_disabled()
    fx.reads[endpoint] = {"slos": []}
    refresh.click()
    expect(main).to_contain_text("No service level objectives configured.")
    check_route(page, "dashboard/executive")
    download_report = button(main, "Export")
    download_report.click()
    expect(main.get_by_role("alert")).to_contain_text("Executive export unavailable")
    fx.reject_export = False
    with page.expect_download() as download:
        download_report.click()
    assert download.value.suggested_filename == "executive-report.html"
    assert download.value.path().read_text(encoding="utf-8") == fx.report_html
    expect(main.get_by_role("alert")).to_have_count(0)
    print("PASS SLO filter, zero vs no data, error, empty state and authenticated dashboard exports")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a local loopback HTTP(S) origin")
    page.set_default_timeout(15000)
    fx = IncidentFixtures(page, base)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    for check in (incidents, correlation, dashboards):
        check(page, main, fx)
        expect(main).not_to_contain_text("Something went wrong")
        assert not fx.errors, fx.errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 950}, service_workers="block")
            run(page, args.base_url.rstrip("/"))
        finally:
            browser.close()
