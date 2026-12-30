#!/usr/bin/env python3
"""Check the Insights catalog, real read-only results and isolated form submissions."""

import argparse
import json
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_feature_matrix import BOUNDARY
from browser_regression import check_route, sign_in


def forms(panel, tool, namespace, deployment):
    if tool == "nl-query":
        panel.get_by_placeholder("Ask in plain English...").fill("Count ready pods")
        panel.get_by_role("button", name="Generate & Run").click()
        expect(panel).to_contain_text("count(ready_pods)")
    elif tool == "auto-patch":
        generate = panel.get_by_role("button", name="Generate Patch")
        expect(generate).to_be_disabled()
        panel.locator("select").first.select_option(namespace)
        panel.get_by_placeholder("resource name").fill(deployment)
        panel.locator("textarea").fill("apiVersion: apps/v1\nkind: Deployment\n")
        generate.click()
        expect(panel).to_contain_text("preview only")
    elif tool == "compare":
        compare = panel.get_by_role("button", name="Compare", exact=True)
        expect(compare).to_be_disabled()
        for i in range(2):
            panel.locator("select").nth(i).select_option(namespace)
            panel.locator("input").nth(i).fill(deployment)
        compare.click()
    elif tool in {"owner-chain", "event-timeline"}:
        action = panel.get_by_role("button", name="Walk" if tool == "owner-chain" else "Run", exact=True)
        if tool == "owner-chain":
            expect(action).to_be_disabled()
        panel.locator("select").first.select_option(label="Deployment")
        panel.locator("select").last.select_option(namespace)
        panel.locator("input").first.fill(deployment)
        action.click()
    elif tool == "ask":
        field = panel.get_by_placeholder(re.compile("Ask about your cluster"))
        field.fill("What evidence is loaded?")
        field.press("Enter")
        expect(panel).to_contain_text("Local QA answer")


def run(page, base, namespace, deployment):
    errors = []
    requests = set()
    fixtures = {
        "nl-query": {"query": "count(ready_pods)", "target": "promql"},
        "auto-patch": {"patch_command": "preview only"},
        "ask": {"answer": "Local QA answer", "source": "qa"},
    }

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        tool = url.path.rsplit("/", 1)[-1]
        if url.netloc != urlsplit(base).netloc or url.scheme != urlsplit(base).scheme:
            errors.append("external request")
            route.abort()
        elif req.method == "POST" and url.path == "/api/insights/" + tool and tool in fixtures:
            requests.add(tool)
            route.fulfill(json=fixtures[tool])
        elif req.method in {"GET", "HEAD", "OPTIONS"} or (
            req.method == "POST" and url.path in {"/api/auth/login", "/api/insights/postmortem"}
        ):
            if url.path.startswith("/api/insights/"):
                requests.add(tool)
            route.continue_()
        else:
            errors.append((req.method, url.path))
            route.abort()

    page.on("pageerror", lambda error: errors.append(str(error)[:150]))
    page.route("**/*", guard)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    check_route(page, "insights")
    panel = page.get_by_role("region", name="Insight details")
    export = panel.get_by_title("Export JSON")
    expect(export).to_be_visible(timeout=45000)
    path = "**/api/insights/risk-heatmap"
    page.route(path, lambda r: r.fulfill(status=503, json={"detail": "QA temporary outage"}), times=1)
    panel.get_by_title("Refresh", exact=True).click()
    expect(panel.get_by_role("alert")).to_contain_text("QA temporary outage")
    expect(export).to_have_count(0)
    panel.get_by_role("button", name="Retry").click()
    with page.expect_download() as info:
        export.click()
    with info.value.path().open(encoding="utf-8") as f:
        assert "summary" in json.load(f)
    print("Failure, retry and JSON download passed")
    groups = page.locator("[data-insight-group]")
    expect(groups).to_have_count(8)
    for group in groups.all():
        group.click()
        expect(group).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-insight-tool]").first).to_be_visible()
    tools = page.locator("[data-insight-tool]")
    expect(tools).to_have_count(44)
    picker = page.get_by_label("Select insight tool")
    titles = picker.locator("option").evaluate_all("els=>Object.fromEntries(els.map(e=>[e.value,e.textContent]))")
    assert len(titles) == tools.count()
    failures = []
    for button in tools.all():
        tool = button.get_attribute("data-insight-tool")
        button.click()
        expect(panel).to_have_attribute("data-insight-id", tool)
        expect(panel.get_by_role("heading", name=titles[tool], exact=True)).to_be_visible()
        forms(panel, tool, namespace, deployment)
        expect(panel).to_have_attribute("aria-busy", "false", timeout=60000)
        expect(page.get_by_role("main")).not_to_contain_text(BOUNDARY)
        if panel.get_by_role("alert").count():
            failures.append(tool)
        elif tool != "ask":
            expect(export).to_be_visible()
        print(tool, "unavailable" if tool in failures else "ok")
    cards = page.locator(".insight-summary button")
    expect(cards).to_have_count(12)
    for card in cards.all():
        card.click()
        expect(panel).to_have_attribute("aria-busy", "false", timeout=45000)
        expect(page.locator('[data-insight-tool][aria-pressed="true"]')).to_have_attribute(
            "data-insight-tool", panel.get_attribute("data-insight-id")
        )
    page.set_viewport_size({"width": 390, "height": 844})
    expect(picker).to_be_visible()
    picker.select_option("network")
    expect(panel).to_have_attribute("data-insight-id", "network")
    assert panel.bounding_box()["width"] >= 320
    page.get_by_role("button", name="Summary", exact=True).click()
    expect(cards.first).to_be_visible()
    cards.first.click()
    expect(panel).to_have_attribute("data-insight-id", "risk-heatmap")
    expect(cards.first).to_be_hidden()
    page.get_by_role("button", name="Tools", exact=True).click()
    expect(groups.first).to_be_visible()
    page.locator('[data-insight-tool="owner-chain"]').click()
    expect(panel).to_be_visible()
    assert not errors, errors
    assert not failures, failures
    assert len(requests) == 44, len(requests)
    print("All 8 groups, 44 tools, 12 summary links and mobile picker passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    parser.add_argument("--namespace", default="ai-suite", help="Existing namespace in the disposable test inventory")
    parser.add_argument("--deployment", default="suite-k8s-ai-sre", help="Deployment in that namespace")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    url = urlsplit(base)
    if url.scheme not in {"http", "https"} or url.hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback server")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 1000}, service_workers="block")
        page.set_default_timeout(20000)
        run(page, base, args.namespace, args.deployment)
        browser.close()


if __name__ == "__main__":
    main()
