#!/usr/bin/env python3
"""Exercise local blueprint analysis, chart builds and isolated dashboard round trips."""

import argparse
import json
import os
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in


def button(main, name):
    return main.get_by_role("button", name=name, exact=True)


def blueprint(page, main):
    check_route(page, "blueprint/validator")
    draft = main.get_by_label("Architecture JSON", exact=True)
    validate = button(main, "Validate Architecture")
    draft.fill("{")
    validate.click()
    expect(main.get_by_role("alert")).to_contain_text("not valid JSON")
    graph = {"nodes": [{"id": "web", "label": "Checkout", "type": "deployment", "category": "app"}], "edges": []}
    draft.fill(json.dumps(graph))
    report = expect_api(page, "/api/platform-blueprint/validate", validate.click, method="POST").json()
    finding = report["validation"]["findings"][0]
    expect(main).to_contain_text(finding["title"])
    check_route(page, "blueprint/cost-analyzer")
    expect(draft).to_have_value(json.dumps(graph))
    estimate = button(main, "Estimate")
    cost = expect_api(page, "/api/platform-blueprint/cost", estimate.click, method="POST").json()["cost"]
    expect(main).to_contain_text("$" + f"{float(cost['monthly_total']):g}")
    draft.fill("[]")
    expect(main).to_contain_text("Not estimated")
    estimate.click()
    expect(main.get_by_role("alert")).to_contain_text("nodes array")
    draft.fill(json.dumps(graph))
    check_route(page, "blueprint/validator")
    expect(main).not_to_contain_text(finding["title"])
    check_route(page, "blueprint/architecture-diff")
    button(main, "Use current draft").click()
    expect(main.get_by_label("Current architecture", exact=True)).to_have_value(json.dumps(graph))
    compare = button(main, "Compare")
    compare.click()
    expect(main.get_by_role("alert")).to_contain_text("target architecture JSON")
    target = main.get_by_label("Target architecture", exact=True)
    graph["nodes"].append({"id": "worker", "label": "Queue worker", "type": "deployment", "category": "app"})
    target.fill(json.dumps(graph))
    diff = expect_api(page, "/api/platform-blueprint/diff", compare.click, method="POST").json()["diff"]
    assert any(n["id"] == "worker" for n in diff["added_nodes"])
    expect(main.locator("pre")).to_contain_text("Queue worker")
    target.fill("{}")
    expect(main).to_contain_text("No diff yet.")
    print("Blueprint validation, cost, diff and edited-draft invalidation passed")


def visualization(page, main):
    check_route(page, "visualizations/builder")
    title = main.get_by_label("Visualization title")
    owner = main.get_by_label("Visualization owner")
    tags = main.get_by_label("Visualization tags")
    title.fill("QA inventory")
    owner.fill("QA platform")
    tags.fill("qa, ops")
    main.get_by_label("Visualization metric").select_option("pod_count")
    main.get_by_label("Chart type", exact=True).select_option("bar")
    build = button(main, "Build Visualization")
    response = expect_api(page, "/api/viz/build", build.click, method="POST")
    assert response.request.post_data_json["tags"] == ["qa", "ops"]
    result = response.json()
    assert result["definition"]["metric"] == "pod_count" and result["rows"]
    expect(button(main, "CSV")).to_be_enabled()
    with page.expect_download() as csv:
        button(main, "CSV").click()
    assert len(csv.value.path().read_bytes().splitlines()) > 1
    check_route(page, "visualizations/dashboards")
    with page.expect_download() as archive:
        button(main, "Export Dashboard").click()
    raw = archive.value.path().read_bytes()
    dashboard = json.loads(raw)
    assert dashboard["title"] == "QA inventory" and dashboard["owner"] == "QA platform"
    assert dashboard["widgets"][0]["rows"] == result["rows"]
    upload = main.locator('input[type="file"]')

    def send(data):
        upload.set_input_files({"name": "qa.json", "mimeType": "application/json", "buffer": data})

    send(b"{")
    expect(main.get_by_role("alert")).to_contain_text("not valid JSON")
    send(b"{}")
    expect(main.get_by_role("alert")).to_contain_text("visualization definition")
    send(raw)
    expect(main).to_contain_text("1 widget(s) - QA platform")
    check_route(page, "visualizations/builder")
    title.fill("Unsaved edit")
    owner.fill("Unsaved owner")
    expect(button(main, "CSV")).to_be_disabled()
    check_route(page, "visualizations/dashboards")
    button(main, "Load").click()
    expect(title).to_have_value("QA inventory")
    expect(owner).to_have_value("QA platform")
    expect(tags).to_have_value("qa,ops")
    expect(button(main, "CSV")).to_be_enabled()
    print("Live chart build, CSV and dashboard downloads, isolated import, validation and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base = parser.parse_args().base_url.rstrip("/")
    url = urlsplit(base)
    if (
        url.scheme not in {"http", "https"}
        or url.hostname not in {"127.0.0.1", "localhost", "::1"}
        or url.username
        or url.password
        or url.path
        or url.query
        or url.fragment
    ):
        parser.error("Use a loopback HTTP(S) origin only")
    saved = []

    def intercept(route):
        req = route.request
        target = urlsplit(req.url)
        if (target.scheme, target.netloc) != (url.scheme, url.netloc):
            return route.abort()
        if target.path.startswith("/api/viz/saved"):
            if req.method == "POST":
                saved.append({**req.post_data_json["dashboard"], "id": "qa"})
            return route.fulfill(json={"dashboards": saved})
        return route.fallback()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(service_workers="block")
        page.set_default_timeout(35000)
        expect.set_options(timeout=30000)
        errors = []
        page.on("pageerror", lambda err: errors.append(err.name))
        page.route("**/*", intercept)
        try:
            sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        except Exception:
            raise RuntimeError("Local sign-in failed") from None
        content = page.get_by_role("main")
        blueprint(page, content)
        visualization(page, content)
        assert not errors and len(saved) == 1
        browser.close()


if __name__ == "__main__":
    main()
