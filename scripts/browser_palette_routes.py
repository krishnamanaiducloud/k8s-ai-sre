#!/usr/bin/env python3
"""Test command-palette aliases, section links, history and visibility on a local QA release."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_feature_matrix import BOUNDARY, PAGE_TITLES
from browser_regression import sign_in


def exercise(page, base):
    errors = []

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        if url[:2] != urlsplit(base)[:2]:
            errors.append("Blocked an external request")
            route.abort()
        elif req.method == "POST" and url.path == "/api/incidents/analyze":
            # The first visit on a fresh installation may auto-analyze.
            route.fulfill(json={"runbooks": [], "crashloops": [], "oomkilled": [], "event_patterns": []})
        elif req.method == "GET" or (req.method == "POST" and url.path == "/api/auth/login"):
            route.continue_()
        elif req.method == "POST" and url.path in {"/api/capacity/analyze", "/api/resources/analyze"}:
            route.fulfill(json={"error": "No saved report in the palette test"})
        else:
            errors.append(f"Unexpected request {req.method} {url.path}")
            route.abort()

    page.route("**/*", guard)
    page.on("pageerror", lambda exc: errors.append("Browser script exception"))
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    picker = page.locator(".sidebar-desktop").get_by_label("Select navigation page")
    expect(picker).to_have_value("dashboard")
    palette = page.get_by_role("dialog", name="Command palette")
    search = palette.get_by_role("combobox")
    choices = palette.get_by_role("option")

    def query(term):
        page.keyboard.press("Control+k")
        expect(search).to_be_focused()
        expect(search).to_have_value("")
        search.fill(term)

    def navigate(term, destination, click=False):
        query(term)
        expect(choices.first).to_have_attribute("aria-selected", "true")
        if click:
            choices.first.click()
        else:
            search.press("Enter")
        expect(palette).to_be_hidden()
        expect(page).to_have_url(re.compile(rf"#{re.escape(destination)}$"))
        parent, _, section = destination.partition("/")
        expect(picker).to_have_value(parent)
        expect(main).to_contain_text(PAGE_TITLES[parent], timeout=30000)
        if section:
            tab = main.locator(f'[role="tab"][data-section="{section}"]')
            expect(tab).to_have_attribute("aria-selected", "true", timeout=30000)
        expect(main).not_to_contain_text(BOUNDARY)
        assert not errors, errors
        print("PASS", term, destination)

    query("")
    expect(choices).to_have_count(picker.locator("option").count() + 2)
    expect(choices.first).to_contain_text("Dashboard")
    expect(choices.last).to_contain_text("New Chat Session")
    search.fill(" TOPOLOGY ")
    expect(choices).to_have_count(1)
    search.press("Escape")
    # The router commits the new page synchronously, but the browser can
    # deliver its hashchange after the user has opened the next search.
    page.evaluate("""() => {
        const hold = e => {
            if (!e.newURL.endsWith('#nodes')) return;
            window.removeEventListener('hashchange', hold, true);
            e.stopImmediatePropagation();
            window.resumeRoute = () => window.dispatchEvent(new HashChangeEvent('hashchange', e));
        };
        window.addEventListener('hashchange', hold, true);
    }""")
    navigate("Nodes", "nodes")
    page.wait_for_function("typeof window.resumeRoute === 'function'")
    query("Resource Browser")
    page.evaluate("() => window.resumeRoute()")
    page.evaluate("() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    expect(search).to_be_focused()
    expect(search).to_have_value("Resource Browser")
    search.press("Escape")
    print("PASS delayed navigation preserved the next search")
    for term, route in [
        ("Resource Browser", "resourcebrowser"),
        ("Rightsizing", "rightsizing"),
        ("Chat", "chat"),
        ("Remediation", "remediation"),
        ("Executive Summary", "dashboard/executive"),
        ("SLO", "dashboard/slo-sla"),
        ("Observability Status", "dashboard/observability"),
        ("CrashLoopBackOff", "incidents/crashloops"),
        ("OOM Killed", "incidents/oomkilled"),
        ("Runbooks", "incidents/runbooks"),
        ("Capacity Forecast", "capacity/forecast"),
        ("VPA Object Reader", "capacity/rightsize"),
        ("Service Map", "topology/service-map"),
        ("Topology Namespace", "topology/namespace"),
        ("Topology Workload", "topology/workload"),
        ("Topology Network", "topology/network"),
    ]:
        navigate(term, route)
    page.set_viewport_size({"width": 390, "height": 844})
    navigate("Storage", "topology/storage", click=True)
    page.go_back()
    expect(main.get_by_role("tab", name="Network", exact=True)).to_have_attribute("aria-selected", "true")
    page.go_forward()
    expect(main.get_by_role("tab", name="Storage", exact=True)).to_have_attribute("aria-selected", "true")

    # Supply a restricted UI identity and hide a feature without changing the deployment.
    page.set_viewport_size({"width": 1280, "height": 900})
    page.route("**/api/features", lambda r: r.fulfill(json={"features": [{"id": "capacity", "visible": False}]}))
    page.route("**/api/auth/me", lambda r: r.fulfill(json={
        "authenticated": True, "auth_enabled": True,
        "user": {"display_name": "QA", "permissions": ["cluster:read"], "roles": ["viewer"]},
    }))
    page.evaluate("location.hash = 'dashboard'")
    page.reload()
    expect(picker).to_have_value("dashboard")
    expect(picker.locator('option[value="capacity"]')).to_have_count(0)
    query("VPA Object Reader")
    expect(choices).to_have_count(0)
    search.fill("Service Map")
    expect(choices).to_have_count(0)
    search.fill("Executive Summary")
    expect(choices).to_have_count(1)
    search.press("Escape")
    assert not errors, errors
    print("PASS history, mobile pointer, hidden features and permission-limited section links")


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
