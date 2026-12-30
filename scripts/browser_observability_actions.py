#!/usr/bin/env python3
"""Check probe targeting, clearing assertions and trace filtering on a loopback UI."""

import argparse
import base64
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_operations import Fixtures, button
from browser_regression import check_route, expect_api, sign_in


class ObservabilityFixtures(Fixtures):
    """Intercept every probe edit, run and deletion. Only local sign-in goes through."""

    change = None

    def handle(self, route):
        request = route.request
        url = urlsplit(request.url)
        if url[:2] == self.origin and url.path.startswith(("/api/synthetic/", "/api/traces/")):
            if request.method == "GET" and url.path not in self.reads:
                self.errors.append(("Unexpected read", url.path))
                route.fulfill(status=404, json={"error": "Unknown fixture"})
                return
            if self.change and not url.query and (request.method, url.path) == self.change[:2]:
                _, _, payload, reply = self.change
                self.change = None
                if (request.post_data_json if request.post_data else None) == payload:
                    route.fulfill(json=reply)
                    return
        super().handle(route)

    def intercept(self, method, path, control, payload=None, reply=None):
        self.change = (method, path, payload, reply or {"status": "ok"})
        expect_api(self.page, path, control.click, method)
        assert self.change is None and not self.errors, self.errors


def basic_auth(value):
    return {"Authorization": "Basic " + base64.b64encode(value.encode("utf-8")).decode("ascii")}


def probes(page, main, fx):
    path = "/api/synthetic/probes/47"
    probe = {
        "name": "Unsampled checker", "url": "https://fixture.invalid/health", "probe_type": "http",
        "method": "POST", "expected_status": 200, "body_regex": "old.*", "expected_text": "old",
        "expected_header": "X-Probe: old", "request_body": "old request", "ssl_verify": True,
        "follow_redirects": True, "slo_target_pct": 0, "slo_latency_ms": 1500, "tags": "test",
        "timeout_sec": 10, "interval_sec": 60, "headers": basic_auth("用户:hello:world"),
    }
    fx.reads["/api/synthetic/status"] = {"probes": [
        {"probe": dict(probe, id=47), "latest": None, "slo_24h": {}},
        {"probe": {"name": "Missing ID"}, "latest": None, "slo_24h": {}},
    ]}
    fx.reads[path + "/slo"] = {"probe_name": probe["name"], "slo_target_pct": 0, "slo_met": None}
    check_route(page, "synthetic")
    cards = main.locator(".synthetic-card")
    missing = cards.filter(has_text="Missing ID")
    for title in ("Run now", "SLO Report", "Clear result history", "Delete"):
        expect(missing.get_by_title(title, exact=True)).to_be_disabled()
    expect(button(missing, "Edit")).to_be_disabled()
    card = cards.filter(has_text=probe["name"])
    fx.submit(path + "/run", card.get_by_title("Run now"), {}, {"status": "up"})
    report = expect_api(page, path + "/slo", card.get_by_title("SLO Report").click)
    assert urlsplit(report.url).query == "window_hours=24"
    modal = main.locator(".synthetic-slo-modal")
    for value in (probe["name"], "No data", "0.0%"):
        expect(modal).to_contain_text(value)
    button(modal, "Close SLO report").click()
    button(card, "Edit").click()
    save = button(main, "Save Changes")
    name = main.get_by_placeholder("Probe name")
    name.fill("   ")
    expect(save).to_be_disabled()
    name.fill("  Edited checker  ")
    button(main, "Assertions").click()
    for placeholder in ("healthy", "Content-Type: application/json", "ok|healthy"):
        main.get_by_placeholder(placeholder, exact=True).fill("")
    button(main, "Body").click()
    main.get_by_placeholder('{"health": "check"}').fill("")
    button(main, "Auth ✓").click()
    expect(main.get_by_placeholder("username", exact=True)).to_have_value("用户")
    main.get_by_placeholder("••••••••", exact=True).fill("测试:123")
    updated = dict(probe, name="Edited checker", request_body="", expected_text="", expected_header="",
                   body_regex="", headers=basic_auth("用户:测试:123"))
    fx.intercept("PUT", path, save, updated, {"error": "Probe edit rejected"})
    expect(main).to_contain_text("Probe edit rejected")
    expect(save).to_be_enabled()
    fx.reads["/api/synthetic/status"]["probes"][0]["probe"] = dict(updated, id=47)
    fx.intercept("PUT", path, save, updated)
    expect(save).to_have_count(0)
    edited = cards.filter(has_text="Edited checker")
    expect(edited).to_be_visible()
    page.once("dialog", lambda dialog: dialog.accept())
    fx.intercept("DELETE", path + "/history", edited.get_by_title("Clear result history"),
                 reply={"error": "History unavailable"})
    expect(main.get_by_role("alert")).to_contain_text("History unavailable")
    page.once("dialog", lambda dialog: dialog.accept())
    fx.intercept("DELETE", path, edited.get_by_title("Delete"), reply={"error": "Delete rejected"})
    expect(main.get_by_role("alert")).to_contain_text("Delete rejected")
    expect(edited).to_be_visible()
    print("PASS unsampled probe targeting, missing IDs, assertion removal, Unicode auth and rejected changes")


def traces(page, main, fx):
    fx.reads["/api/traces/status"] = {"available": True, "backend": "jaeger"}
    fx.reads["/api/traces/services"] = {"services": ["orders"], "source": "tracing"}
    rows = [
        {"trace_id": name, "root_service": "orders", "root_operation": name + "-root",
         "duration_ms": duration, "span_count": 1, "spans": [{"operation": name + "-span"}]}
        for name, duration in (("instant", 0), ("measured", 12.5), ("unknown", None))
    ]
    fx.reads["/api/traces/orders/slow"] = {"traces": rows, "source": "tracing"}
    check_route(page, "traces/search")
    main.get_by_text("instant-root", exact=True).click()
    expect(main.get_by_text("instant-span", exact=True)).to_be_visible()
    low = main.get_by_placeholder("Min ms")
    high = main.get_by_placeholder("Max ms")
    low.fill("12.5")
    expect(main).to_contain_text("1 of 3 traces")
    expect(button(main, "measured")).to_be_visible()
    expect(main.get_by_text("measured-span", exact=True)).to_have_count(0)
    high.fill("0")
    expect(main.get_by_role("alert")).to_contain_text("Minimum duration cannot exceed")
    low.fill("")
    expect(button(main, "instant")).to_be_visible()
    for hidden in ("measured", "unknown"):
        expect(button(main, hidden)).to_have_count(0)
    for invalid in ("-1", "bad"):
        high.fill(invalid)
        expect(main.get_by_role("alert")).to_contain_text("non-negative numbers")
        expect(button(main, "instant")).to_have_count(0)
    main.get_by_placeholder("Operation", exact=True).fill("nothing")
    main.get_by_role("checkbox", name="Errors only").check()
    button(main, "Reset filters").click()
    expect(high).to_have_value("")
    expect(main.get_by_role("alert")).to_have_count(0)
    expect(main.get_by_role("checkbox", name="Errors only")).not_to_be_checked()
    for row in rows:
        expect(button(main, row["trace_id"])).to_be_visible()
    expect(main.get_by_text("instant-span", exact=True)).to_have_count(0)
    print("PASS trace expansion identity, missing vs zero duration, filter counts, range checks and reset")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a local loopback HTTP(S) origin")
    page.set_default_timeout(15000)
    fx = ObservabilityFixtures(page, base)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    for check in (probes, traces):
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
