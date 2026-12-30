#!/usr/bin/env python3
"""Verify executive report recovery and incident drill-downs on a disposable local deployment."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_operations import Fixtures, button
from browser_regression import check_route, expect_api, sign_in


REPORT = "/api/executive/report"
WORKBENCH = "Executive Signal Workbench"
TIMESTAMP = "2026-12-21T12:00:00Z"


class DashboardFixtures(Fixtures):
    """Use deterministic read-only reports, blocking writes other than local sign-in."""

    def __init__(self, page, base):
        super().__init__(page, base)
        self.report = (503, {"detail": "Executive snapshot unavailable"})
        self.reads["/api/executive/trend"] = {"trend": []}
        sample = {"namespace": "qa-orders", "container": "api", "restart_count": 8}
        incidents = {
            "ts": TIMESTAMP,
            "total_incidents": 2,
            "crashloop_count": 1,
            "oomkilled_count": 1,
            "crashloops": [{**sample, "pod": "startup-qa", "pattern": "CrashLoopBackOff"}],
            "oomkilled": [{**sample, "pod": "memory-qa", "pattern": "OOMKilled"}],
            "correlations": [],
            "event_patterns": [],
            "runbooks": [],
        }
        self.reads["/api/incidents/summary"] = {**incidents, "scanned": True}
        self.reads["/api/incidents/report"] = incidents

    def handle(self, route):
        req = route.request
        url = urlsplit(req.url)
        if url[:2] == self.origin and url.path == REPORT and req.method == "GET":
            status, data = self.report
            return route.fulfill(status=status, json=data)
        return super().handle(route)


def recovery(page, main, fx):
    check_route(page, "dashboard/executive")
    error = main.get_by_role("alert").filter(has_text="Executive report did not load")
    expect(error).to_contain_text("Executive snapshot unavailable")
    expect(main).not_to_contain_text(WORKBENCH)
    retry = button(error, "Retry")
    refresh = button(main, "Refresh executive report")
    fx.report = (200, {"raw": "bad response"})
    expect_api(page, REPORT, retry.click)
    expect(error).to_contain_text("invalid executive report")
    expect(main).not_to_contain_text("No ranked risks reported")

    # A scoring failure includes a structured report. Its UNKNOWN state must
    # remain inspectable, even though the response also carries an error field.
    fx.report = (200, {
        "ts": TIMESTAMP, "backend_status": "ERROR", "evidence_available": False,
        "error": "Offline scoring engine", "summary_stats": {}, "composite_status": "UNKNOWN",
        "missing_checks": [{"name": "Evidence deliberately unavailable"}],
    })
    expect_api(page, REPORT, retry.click)
    expect(main).to_contain_text("Backend evidence unavailable")
    expect(main).to_contain_text("Evidence deliberately unavailable")
    expect(error).to_have_count(0)
    data = {
        "ts": TIMESTAMP,
        "backend_status": "OK",
        "summary_stats": {"incidents": 2, "crashloops": 1, "oomkilled": 1},
        "top_risks": [
            {"key": "oomkilled", "category": "Memory incidents", "count": 1, "evidence": "QA memory pressure"},
            {"key": "crashloops", "category": "Startup incidents", "count": 1, "evidence": "QA startup loop"},
        ],
    }
    fx.report = (200, data)
    expect_api(page, REPORT, refresh.click)
    expect(main).to_contain_text("QA memory pressure")
    expect(main).not_to_contain_text("Backend evidence unavailable")
    fx.report = (200, {"error": "Report service disconnected"})
    expect_api(page, REPORT, refresh.click)
    expect(error).to_contain_text("Report service disconnected")
    expect(main).not_to_contain_text(WORKBENCH)
    expect(main).not_to_contain_text("QA memory pressure")
    fx.report = (200, data)
    expect_api(page, REPORT, retry.click)
    expect(main).to_contain_text("QA startup loop")
    expect(error).to_have_count(0)
    print("PASS executive outage, malformed response, UNKNOWN evidence, stale result removal and recovery")


def drill_downs(page, main):
    links = [
        (re.compile(r"^Incidents\b", re.I), "incidents", "overview", "Runbooks Generated"),
        (re.compile(r"^CrashLoops\b", re.I), "incidents/crashloops", "crashloops", "startup-qa"),
        ("Memory incidents", "incidents/oomkilled", "oomkilled", "memory-qa"),
        ("Open CrashLoops", "incidents/crashloops", "crashloops", "startup-qa"),
    ]
    tabs = main.get_by_role("tablist", name="Incidents", exact=True)
    for name, target, section, evidence in links:
        link = main.get_by_role("link", name=name, exact=True)
        expect(link).to_have_attribute("href", "#" + target)
        link.press("Enter")
        expect(page).to_have_url(re.compile("#" + re.escape(target) + "$"))
        expect(tabs.locator('[aria-selected="true"]')).to_have_attribute("data-section", section)
        expect(main).to_contain_text(evidence)
        page.go_back()
        expect(page).to_have_url(re.compile("#dashboard/executive$"))
        expect(main).to_contain_text(WORKBENCH)
        expect(main).to_contain_text("QA memory pressure")
    print("PASS incident metrics, workload risk links, selected tabs and Back navigation")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a loopback HTTP(S) origin")
    page.set_default_timeout(15000)
    fx = DashboardFixtures(page, base)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.locator("main > div:last-child")
    recovery(page, main, fx)
    drill_downs(page, main)
    assert not fx.errors, fx.errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            run(browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block"),
                args.base_url.rstrip("/"))
        finally:
            browser.close()
