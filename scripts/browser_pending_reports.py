#!/usr/bin/env python3
"""Hold initial report reads while exercising local tab navigation and recovery."""

import argparse
import os
import re
import time
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


CASES = [
    ("capacity/forecast", "Forecast", "capacity", "workloads"),
    ("capacity/forecast/scaling", "Scaling", "scaling", "metrics"),
    ("multicluster", "Clusters", "multi-cluster", "connect"),
    ("capacity/rightsize", "VPA", "resources", "deployments"),
    ("compliance/policyengine", "Policies", "policy", "violations"),
    ("supplychain", "Supply chain", "supply-chain", "images"),
    ("netpol", "Network policy", "netpol", "policies"),
    ("incidents", "Incidents", "incidents", "crashloops"),
]
TS = "2026-12-21T00:00:00Z"


def exercise(page, base):
    errors, held, reads = [], [], []
    hold = None
    site = {"name": "QA East", "context": "east", "tenant": "blue", "region": "us", "environment": "staging"}
    fleet = {"context": "recovered-fleet", "reachable": True, "nodes": 2, "pods": 5, "risk_score": 10}
    fixtures = {
        "/api/multi-cluster/registered": {"clusters": [site]},
        "/api/multi-cluster/tenant-summary": {"scanned": True, "clusters": []},
        "/api/multi-cluster/summary": {"scanned": True, "ts": TS, "clusters": [fleet], "cluster_count": 1},
        "/api/multi-cluster/report": {"ts": TS, "clusters": [fleet]},
        "/api/capacity/report": {"ts": TS, "workloads": [{"deployment": "recovered-workload", "namespace": "qa"}]},
        "/api/scaling/report": {"ts": TS, "metrics": [{"name": "recovered-scaling", "namespace": "qa"}]},
    }

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        if url[:2] != urlsplit(base)[:2]:
            errors.append("Blocked external request")
            return route.abort()
        if req.method == "POST" and url.path == "/api/auth/login":
            return route.continue_()
        if req.method != "GET":
            errors.append("Unexpected write " + url.path)
            return route.fulfill(status=403, json={"error": "No changes allowed during navigation"})
        if url.path == hold:
            held.append(route)
            return
        reads.append(url.path)
        if url.path in fixtures:
            return route.fulfill(json=fixtures[url.path])
        if url.path.split("/")[-1] in {"summary", "report"} and url.path.split("/")[2] in {
            *(case[2] for case in CASES), "compliance",
        }:
            return route.fulfill(json={"scanned": True, "ts": TS})
        return route.continue_()

    page.route("**/*", guard)
    page.on("pageerror", lambda exc: errors.append("Browser script exception"))
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    for path, label, api, section in CASES:
        reads.clear()
        hold = f"/api/{api}/summary"
        check_route(page, path)
        deadline = time.monotonic() + 15
        while not held and time.monotonic() < deadline:
            page.wait_for_timeout(50)
        assert len(held) == 1, (label, "expected a pending summary request")
        bar = main.get_by_role("tablist", name=label, exact=True)
        tab = bar.locator(f'[data-section="{section}"]')
        expect(bar).to_be_visible(timeout=4000)
        tab.click()
        expect(tab).to_have_attribute("aria-selected", "true")
        expect(page).to_have_url(re.compile(rf"#{re.escape(path)}/{section}$"))
        if label == "Clusters":
            edit = main.get_by_role("button", name="Edit east", exact=True)
            expect(edit).to_be_enabled()
            edit.click()
            region = main.get_by_label("Registered region")
            region.fill("draft-west")
            expect(region).to_have_value("draft-west")
        assert not errors, errors
        print("PASS", label, "navigable before summary completes")
        pending = held.pop()
        summary_path, hold = hold, None
        message = f"{label} fixture unavailable"
        # Hold the pointer across the change from a pending to a failed report.
        # A notice above the strip used to move the target before pointerup.
        target = bar.locator('[data-section="overview"]')
        if label == "Network policy":
            target = bar.locator('[data-section="topology"]')
        target.scroll_into_view_if_needed()
        box = target.bounding_box()
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        page.mouse.down()
        try:
            pending.fulfill(status=503, json={"error": message})
            alert = main.get_by_role("alert").filter(has_text=message)
            expect(alert).to_be_visible()
            expect(tab).to_have_attribute("aria-selected", "true")
        finally:
            page.mouse.up()
        expect(target).to_have_attribute("aria-selected", "true")
        tab.click()
        expect(tab).to_have_attribute("aria-selected", "true")
        print("PASS", label, "kept pointer target during report failure")
        if label in {"Forecast", "Scaling", "Clusters"}:
            marker = {"Forecast": "recovered-workload", "Scaling": "recovered-scaling", "Clusters": "recovered-fleet"}[label]
            expect(main).not_to_contain_text(marker)
            if label == "Clusters":
                expect(region).to_have_value("draft-west")
                retry = main.get_by_role("button", name="Refresh cluster inventory")
            else:
                retry = alert.get_by_role("button", name="Retry")
            retry.click()
            expect(alert).to_have_count(0)
            if label == "Clusters":
                expect(region).to_have_value("draft-west")
                bar.locator('[data-section="overview"]').click()
            expect(main).to_contain_text(marker)
            assert summary_path in reads and f"/api/{api}/report" in reads
            print("PASS", label, "503, explicit retry and recovered report content")
        assert not errors and not held, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base_url = parser.parse_args().base_url.rstrip("/")
    if not re.fullmatch(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?", base_url):
        parser.error("Use a disposable loopback server")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            exercise(browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block"), base_url)
        finally:
            browser.close()
