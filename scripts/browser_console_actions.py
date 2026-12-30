#!/usr/bin/env python3
"""Exercise local UI controls. All maintenance mutations are intercepted in Chromium."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


def console(page, main):
    theme = page.get_by_label("Select application theme")
    old = theme.input_value()
    options = theme.locator("option").evaluate_all("els=>els.map(o=>o.value)")
    assert len(options) > 2
    for name in [*options, old]:
        theme.select_option(name)
        expect(page.locator("html")).to_have_attribute("data-theme", name)
    page.get_by_label("Collapse sidebar").click()
    page.get_by_label("Expand sidebar").click()
    palette = page.get_by_role("dialog", name="Command palette")
    search = palette.get_by_role("combobox")
    page.keyboard.press("Control+k")
    expect(search).to_be_focused()
    choices = palette.get_by_role("option")
    assert choices.count() >= 43
    search.press("ArrowUp")
    expect(choices.last).to_have_attribute("aria-selected", "true")
    expect(choices.last).to_be_in_viewport()
    search.press("ArrowDown")
    expect(choices.first).to_have_attribute("aria-selected", "true")
    search.fill("zzzz-no-matching-command")
    expect(choices).to_have_count(0)
    search.press("Enter")
    expect(palette).to_contain_text("No results found")
    search.fill("   TOPOLOGY  ")
    expect(choices).to_have_count(1)
    search.press("Enter")
    expect(page).to_have_url(re.compile("#topology$"))
    expect(main).to_contain_text("Service Topology")
    page.get_by_label("Open command palette").click()
    search.press("Escape")
    expect(palette).to_be_hidden()
    check_route(page, "chat")
    draft = main.get_by_placeholder(re.compile("Ask anything:"))
    sessions = main.get_by_title("Delete chat")
    expect(sessions.first).to_be_visible()
    count = sessions.count()
    draft.fill("Unsubmitted test draft")
    page.keyboard.press("Control+k")
    search.fill("new chat session")
    search.press("Enter")
    expect(sessions).to_have_count(count + 1)
    expect(draft).to_have_value("")
    expect(draft).to_be_focused()
    sessions.first.click()
    expect(sessions).to_have_count(count)
    print("PASS themes, sidebar, full command list, keyboard search and chat lifecycle", len(options))


def maintenance(page, main):
    changes = []

    def block_change(route):
        changes.append((urlsplit(route.request.url).path, route.request.post_data_json))
        route.fulfill(json={"error": "Simulated refusal. Window unchanged."})

    page.route("**/api/maintenance/*", lambda r: block_change(r) if r.request.method != "GET" else r.continue_())
    check_route(page, "maintenance")
    duration = main.get_by_label("Maintenance duration")
    reason = main.get_by_placeholder(re.compile("Deploying v2"))
    submit = main.get_by_role("button", name=re.compile("Enable Maintenance"))
    expect(main).not_to_contain_text("Checking maintenance status", timeout=30000)
    expect(submit).to_be_disabled()
    for label, minutes in (("Deploy 30min", 30), ("Patch 1h", 60), ("Emergency 15min", 15), ("Rollback 20min", 20)):
        main.get_by_role("button", name=label).click()
        expect(duration).to_have_value(str(minutes))
        expect(reason).not_to_be_empty()
    duration.select_option("0")
    custom = main.get_by_label("Custom minutes")
    for value in ("", "-2", "1.5", "0"):
        custom.fill(value)
        expect(submit).to_be_disabled()
    custom.fill("17")
    submit.click()
    expect(main.get_by_role("alert")).to_contain_text("Window unchanged")
    expect(reason).to_have_value("Rollback in progress")
    expect(custom).to_have_value("17")
    expect(submit).to_be_enabled()
    assert changes == [("/api/maintenance/enable", {"reason": "Rollback in progress", "duration_minutes": 17})]
    print("PASS all maintenance presets, invalid durations and rejected change with no live write")


def enterprise(page, main):
    check_route(page, "enterprise")
    copy = main.get_by_role("button", name="Copy Packet")
    generate = main.get_by_role("button", name="Generate Quote Packet")
    expect(copy).to_be_enabled(timeout=15000)
    clusters = main.locator('input[type="number"]').first
    clusters.fill("0")
    expect(generate).to_be_disabled()
    expect(copy).to_be_disabled()
    clusters.fill("3")
    expect(generate).to_be_enabled()
    with page.expect_response("**/api/commercial/quote") as response:
        generate.click()
    assert response.value.request.post_data_json["clusters"] == 3
    expect(main).to_contain_text(response.value.json()["quote_id"])
    expect(copy).to_be_enabled()
    main.get_by_role("button", name="HIPAA", exact=True).click()
    expect(copy).to_be_disabled()
    page.route("**/api/commercial/onboarding", lambda r: r.fulfill(json={"error": "Onboarding test failed"}), times=1)
    generate.click()
    expect(main).to_contain_text("Onboarding test failed")
    expect(copy).to_be_disabled()
    generate.click()
    expect(copy).to_be_enabled()
    print("PASS live quote sizing, stale packet invalidation, onboarding failure and retry")


def analysis(page, main):
    check_route(page, "clusteraudit")
    search = main.get_by_placeholder("filter findings")
    expect(main).to_contain_text(re.compile(r"[1-9]\d* shown"), timeout=30000)
    search.fill("qa-no-such-audit-resource")
    expect(main).to_contain_text("0 shown")
    search.clear()
    expect(main).to_contain_text(re.compile(r"[1-9]\d* shown"))
    for tab, endpoint, label in [
        ("clusteraudit", "cluster-audit/scan", "Scan"),
        ("rbac", "rbac/analyze", "Analyze"),
        ("compliance", "compliance/scan", "Run Scan"),
        ("capacity/forecast", "capacity/analyze", "Analyze"),
        ("capacity/rightsize", "resources/analyze", "Analyze"),
    ]:
        check_route(page, tab)
        action = main.get_by_role("button", name=label, exact=True).first
        expect(action).to_be_enabled(timeout=40000)
        path = "**/api/" + endpoint
        page.route(path, lambda r: r.fulfill(json={"error": "Unavailable for this test"}), times=1)
        action.click()
        alert = main.get_by_role("alert").filter(has_text="Unavailable for this test")
        expect(alert).to_be_visible()
        expect(action).to_be_enabled()
        with page.expect_response(path, timeout=90000) as reply:
            alert.get_by_role("button", name="Retry").click()
        assert reply.value.ok and reply.value.json().get("ts"), tab
        expect(action).to_be_enabled(timeout=40000)
        expect(alert).to_have_count(0)
        expect(main).not_to_contain_text("Something went wrong")
        print("PASS simulated failure, live retry and rendered result", tab)
    check_route(page, "correlation")
    page.route("**/api/correlation/run", lambda r: r.fulfill(json={"error": "Test correlation failure"}), times=1)
    run = main.get_by_role("button", name="Run Correlation", exact=True)
    run.click()
    expect(main.get_by_role("alert")).to_contain_text("Test correlation failure")
    expect(run).to_be_enabled()


def run(base):
    origin = urlsplit(base)
    if origin.hostname not in {"127.0.0.1", "localhost", "::1"} or origin.scheme not in {"http", "https"}:
        raise ValueError("Use a local test deployment")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block")
        page.set_default_timeout(30000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)[:170]))

        def guard(route):
            req = route.request
            url = urlsplit(req.url)
            if url[:2] != origin[:2] or (url.path.startswith("/api/maintenance") and req.method != "GET"):
                errors.append(["blocked", req.method, url.path])
                route.abort()
            else:
                route.continue_()

        page.route("**/*", guard)
        try:
            sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
            main = page.get_by_role("main")
            for exercise in (console, maintenance, enterprise, analysis):
                exercise(page, main)
                assert not errors, errors
        finally:
            browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    run(parser.parse_args().base_url.rstrip("/"))
