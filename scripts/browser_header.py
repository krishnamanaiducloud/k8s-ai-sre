#!/usr/bin/env python3
"""Check health, notifications, legacy links and sidebar navigation on the isolated local app."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_feature_matrix import PAGE_TITLES
from browser_regression import check_route, sign_in


def exercise(page, base):
    state = {"health": None, "incidents": None, "stats": None}
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)[:180]))

    def intercept(route):
        url = urlsplit(route.request.url)
        if url.netloc != urlsplit(base).netloc:
            return route.abort()
        key = {"/api/cluster/health": "health", "/api/cluster/stats": "stats", "/api/incidents": "incidents"}.get(url.path)
        if key and (key != "incidents" or url.query == "limit=5"):
            if state[key] is None:
                return route.fulfill(status=503, json={"detail": "Controlled test outage"})
            return route.fulfill(json=state[key])
        return route.fallback()

    page.route("**/*", intercept)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    header = page.get_by_role("banner")
    health = header.locator(".quick-health")
    bell = header.get_by_role("button", name=re.compile("^Notifications"))
    panel = page.get_by_role("region", name="Notifications panel")
    refresh = panel.get_by_role("button", name="Refresh notifications")
    nav = page.locator(".sidebar-desktop")
    picker = nav.get_by_role("combobox", name="Select navigation page")
    bell.click()
    print("Initial outage", health.inner_text(), panel.inner_text().replace("\n", " ")[:100])
    expect(health).to_have_text("Unavailable")
    expect(panel).to_contain_text("Cluster health unavailable")
    expect(panel).to_contain_text("Incidents unavailable")
    expect(panel).not_to_contain_text("No active alerts")
    dashboard = page.locator("main > div:last-child")
    expect(dashboard).to_contain_text("Cluster statistics unavailable")
    expect(dashboard).to_contain_text("Cluster health unavailable")
    expect(dashboard).not_to_contain_text("Live Data")
    bell.click()
    ok = {"pods": {"failing": 0, "pending": 0}, "nodes": {"not_ready": 0}, "status": "healthy", "warnings": []}
    state["stats"] = {"pods": {"total": 0, "failing_count": 0}, "nodes": {"total": 0}}
    state["health"] = ok
    dashboard.get_by_role("button", name="Refresh cluster dashboard").click()
    expect(dashboard).to_contain_text("Live Data")
    expect(dashboard).not_to_contain_text("unavailable. Refresh to retry.")
    bell.click()
    state["health"] = {**ok, "status": "degraded", "pods": {"failing": 0, "pending": 5}}
    refresh.click()
    expect(health).to_have_text("Degraded")
    expect(panel).to_contain_text("5 pending pods")
    expect(panel).to_contain_text("Incidents unavailable")
    state["health"] = {**ok, "warnings": ["kubectl get nodes failed"]}
    state["incidents"] = {"incidents": [{"id": 401, "question": "Inventory interrupted", "severity": "critical"}]}
    refresh.click()
    expect(health).not_to_have_text("Healthy")
    expect(panel).to_contain_text("Inventory interrupted")
    expect(panel).not_to_contain_text("Incidents unavailable")
    expect(panel).not_to_contain_text("5 pending pods")
    state["health"] = {**ok, "status": "critical", "nodes": {"not_ready": 1}, "pods": {"failing": 2}}
    refresh.click()
    expect(health).to_have_text("3 findings")
    node = panel.get_by_role("button", name=re.compile("1 node not ready"))
    node.focus()
    page.keyboard.press("Escape")
    expect(panel).to_be_hidden()
    expect(bell).to_be_focused()
    bell.click()
    node.press("Enter")
    expect(page).to_have_url(re.compile("#nodes$"))
    expect(panel).to_be_hidden()
    bell.click()
    panel.get_by_role("button", name=re.compile("2 failing pods")).click()
    expect(page).to_have_url(re.compile("#correlation/incidents$"))
    expect(page.locator('main [data-section="incidents"][aria-selected="true"]').first).to_be_visible()
    bell.click()
    state["incidents"] = {"incidents": []}
    state["health"] = ok
    refresh.click()
    expect(health).to_have_text("Healthy")
    expect(panel).to_contain_text("No active alerts")
    bell.click()
    print("Health and incident outages, independent recovery, status, alert actions and focus passed")

    for alias, target in {
        "problems": "correlation",
        "status": "dashboard",
        "executive": "dashboard",
        "resources": "capacity",
        "blockers": "maturity",
    }.items():
        check_route(page, alias)
        expect(picker).to_have_value(target)
        expect(header.locator(".breadcrumb")).not_to_contain_text("Unknown Route")
        expect(nav.locator('[aria-current="page"]')).to_have_count(1)
    print("All five legacy destinations matched the current navigation")
    items = nav.get_by_role("menuitem")
    routes = picker.locator("option").evaluate_all("opts=>opts.map(o=>o.value)")
    assert len(routes) == len(PAGE_TITLES) == items.count()
    for i, path in enumerate(routes):
        item = items.nth(i)
        item.click()
        expect(item).to_have_attribute("aria-current", "page")
        expect(picker).to_have_value(path)
        expect(page.locator("main > div:last-child")).to_contain_text(PAGE_TITLES[path], timeout=20000)
        expect(header.locator(".breadcrumb")).to_contain_text(item.locator(".nav-label").inner_text())
    print("All", len(routes), "sidebar buttons, current page labels and breadcrumbs passed")
    page.set_viewport_size({"width": 390, "height": 844})
    check_route(page, "dashboard")
    menu = page.get_by_role("button", name="Open navigation menu")
    expect(menu.locator("svg")).to_be_visible()
    icon = menu.locator("svg").element_handle()
    box = menu.bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    page.mouse.down()
    try:
        page.evaluate("location.hash = 'backstage'")
        expect(page.get_by_role("main")).to_contain_text(PAGE_TITLES["backstage"])
        assert icon.evaluate("svg => svg.isConnected"), "Another icon render replaced the active menu icon"
    finally:
        page.mouse.up()
    expect(page.locator(".sidebar-mobile")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(".sidebar-mobile")).to_be_hidden()
    print("PASS mobile menu press across a live route change")
    assert not errors, errors[:3]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    if urlsplit(args.base_url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback deployment")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            exercise(browser.new_page(viewport={"width": 1440, "height": 900}), args.base_url.rstrip("/"))
        finally:
            browser.close()
