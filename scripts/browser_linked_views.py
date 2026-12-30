#!/usr/bin/env python3
"""Exercise read-only visualization rendering and isolated blueprint and trace fixtures."""

import argparse
import json
import os
import re
import struct
from urllib.parse import unquote, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


def check_studio(page, main):
    check_route(page, "visualizations/exports")
    export = main.get_by_role("button", name="Export", exact=True)
    expect(export).to_be_disabled()
    check_route(page, "visualizations/ai-builder")
    prompt = main.get_by_placeholder("Show top namespaces consuming memory.")
    prompt.clear()
    prompt.press_sequentially("cluster overview", delay=45)
    expect(prompt).to_be_focused()
    expect(prompt).to_have_value("cluster overview")
    check_route(page, "visualizations/builder")
    formula = main.get_by_placeholder(re.compile(r"sum\(\), rate"))
    formula.clear()
    formula.press_sequentially("sum()", delay=45)
    expect(formula).to_be_focused()
    expect(formula).to_have_value("sum()")
    formula.clear()
    expect(main.get_by_role("textbox", name="Topology namespace")).to_have_count(0)
    print("PASS typing and focus in the AI and chart builders")
    check_route(page, "visualizations/topology")
    with page.expect_response(lambda r: urlsplit(r.url).path == "/api/viz/build", timeout=60000) as pending:
        main.get_by_role("button", name="namespace topology", exact=True).click()
    response = pending.value
    assert response.status == 200
    result = response.json()
    assert result["definition"]["topology_type"] == "namespace-topology"
    assert not result["summary"].get("fallback")
    graph = result["data"]
    ids = {node["id"] for node in graph["nodes"]}
    namespaces = [node for node in graph["nodes"] if node["kind"] == "namespace"]
    assert namespaces and all("namespace/" + node["name"] in ids for node in namespaces)
    assert all(edge["source"] in ids and edge["target"] in ids for edge in graph["edges"])
    # The empty state also contains an SVG toolbar icon.
    svg = main.locator(".viz-canvas-large svg:visible:has(circle):has(line)")
    expect(svg).to_be_visible()
    expect(svg.locator("circle")).to_have_count(len(ids))
    expect(svg.locator("line")).to_have_count(len(graph["edges"]))
    assert svg.evaluate(
        "svg => [...svg.querySelectorAll('circle')].every(n => Number.isFinite(n.cx.baseVal.value) && Number.isFinite(n.cy.baseVal.value))"
    )
    print("PASS rendered live namespace hierarchy", len(ids), "nodes and", len(graph["edges"]), "links")
    with page.expect_download() as pending_png:
        main.get_by_role("button", name="PNG", exact=True).click()
    data = pending_png.value.path().read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    width, height = struct.unpack(">II", data[16:24])
    assert width > 100 and height > 100
    print("PASS namespace diagram PNG download", width, "x", height)
    build = main.get_by_role("button", name="namespace topology", exact=True)
    png = main.get_by_role("button", name="PNG", exact=True)
    pattern = "**/api/viz/build"
    page.route(pattern, lambda route: route.fulfill(json={"error": "Fixture build failed"}), times=1)
    build.click()
    expect(main).to_contain_text("Fixture build failed")
    expect(png).to_be_disabled()
    expect(svg).to_have_count(0)
    expect(main).to_contain_text("Build, ask AI, or choose a topology template.")
    check_route(page, "visualizations/exports")
    expect(export).to_be_disabled()
    expect(main).not_to_contain_text(".png")
    check_route(page, "visualizations/topology")
    namespace = main.get_by_role("textbox", name="Topology namespace")
    namespace.fill("fixture-empty")
    empty = {**result, "data": {"nodes": [], "edges": [], "links": []}, "rows": [], "summary": {"row_count": 0}}
    page.route(pattern, lambda route: route.fulfill(json=empty), times=1)
    with page.expect_request(pattern) as request:
        build.click()
    assert request.value.post_data_json["filters"] == {"namespace": "fixture-empty"}
    expect(main).to_contain_text("No matching resources for the selected view.")
    expect(png).to_be_disabled()
    print("PASS topology namespace filter and export guards before build, after failure and with no matches")


def check_blueprint(page, main):
    check_route(page, "blueprint/export-center")
    expect(main).to_contain_text("Generate a blueprint to enable exports.")
    expect(main.get_by_role("button", name="Download", exact=True)).to_have_count(0)
    graph = {
        "nodes": [
            {"id": "fixture-app", "label": "Local workload", "type": "workload"},
            {"id": "fixture-db", "label": "Local database", "type": "database"},
        ],
        "edges": [],
    }
    fixture = {
        "architecture_json": graph,
        "react_flow": graph,
        "validation": {"findings": [], "summary": "Two local nodes"},
        "svg": (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 100">'
            '<text x="8" y="55">Local workload</text>'
            '<g data-node-id="fixture-db"><rect x="220" y="10" width="160" height="72"/></g></svg>'
        ),
    }
    page.route("**/api/platform-blueprint/generate", lambda route: route.fulfill(json=fixture))
    check_route(page, "blueprint/designer")
    main.get_by_role("button", name="Generate Blueprint", exact=True).click()
    image = main.get_by_role("img", name="Architecture SVG")
    expect(image).to_be_visible()
    assert image.evaluate("img => img.decode().then(() => img.naturalWidth > 0)")
    main.get_by_role("button", name="Select blueprint node fixture-db").click()
    expect(main.get_by_text("Label", exact=True).locator("..").locator("input")).to_have_value("Local database")
    source = main.get_by_role("textbox", name="Architecture SVG source")
    edited_svg = fixture["svg"].replace("Local workload", "Updated workload")
    source.fill(edited_svg)
    expect(image).to_have_attribute("src", re.compile(r"^data:image/svg\+xml;.*Updated%20workload"))
    assert unquote(image.get_attribute("src").split(",", 1)[1]) == edited_svg
    assert image.evaluate("img => img.decode().then(() => img.naturalWidth > 0)")
    expect(main.locator("svg [data-node-id='fixture-db']")).to_have_count(0)
    check_route(page, "blueprint/export-center")

    def editor(filename):
        return main.get_by_text(filename, exact=True).locator("../..").locator("textarea")

    document = editor("architecture.json")
    flow = editor("react-flow.json")
    svg = editor("architecture.svg")
    expect(svg).to_have_value(edited_svg)
    expect(editor("architecture.png").locator("..").get_by_role("button", name="Download")).to_be_disabled()
    svg_download = svg.locator("..").get_by_role("button", name="Download")
    with page.expect_download() as svg_file:
        svg_download.click()
    assert svg_file.value.path().read_text(encoding="utf-8") == edited_svg
    draft = json.dumps({**graph, "name": "Draft architecture"})
    edited = json.dumps({**graph, "viewport": {"zoom": 1.25}})
    document.fill(draft)
    expect(svg_download).to_be_disabled()
    expect(flow.locator("..").get_by_role("button", name="Download")).to_be_disabled()
    flow.fill(edited)
    expect(flow).to_have_value(edited)
    expect(document).to_have_value(draft)
    with page.expect_download() as downloaded:
        flow.locator("..").get_by_role("button", name="Download", exact=True).click()
    assert json.loads(downloaded.value.path().read_text()) == json.loads(edited)
    print("PASS blueprint SVG, draft preservation, React Flow JSON editing and download using a fixture")


def check_traces(page, main):
    trace_id = "00112233445566778899aabbccddeeff"
    service = "orders-linked-view-fixture"
    row = {"root_service": service, "source": "jaeger", "recent_trace_ids": [{"trace_id": trace_id, "duration_ms": 40}]}
    detail = {
        "trace_id": trace_id,
        "root_service": service,
        "duration_ms": 40,
        "span_count": 2,
        "spans": [
            {"span_id": "a", "service": service, "operation": "GET /fixture-orders", "duration_ms": 40},
            {
                "span_id": "b",
                "service": "db",
                "operation": "read fixture rows",
                "relative_start_ms": 10,
                "duration_ms": 20,
            },
        ],
    }
    page.route("**/api/traces/kubectl*", lambda route: route.fulfill(json={"traces": [row], "source": "jaeger"}))
    page.route(
        "**/api/traces/trace/" + trace_id, lambda route: route.fulfill(json={"trace": detail, "source": "jaeger"})
    )
    check_route(page, "traces/service-map")
    main.get_by_text(service, exact=True).first.click()
    main.get_by_title(f"Open trace {trace_id} waterfall").click()
    expect(page).to_have_url(re.compile("#traces/waterfall$"))
    expect(main).to_contain_text(trace_id)
    expect(main).to_contain_text("GET /fixture-orders")
    expect(main).to_contain_text("read fixture rows")
    print("PASS trace service map to a two-span waterfall using a fixture")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|\[::1\]|localhost)(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a loopback HTTP(S) origin without credentials, paths, queries or fragments")
    errors = []
    page.set_default_timeout(30000)
    page.on("pageerror", lambda err: errors.append(str(err)[:220]))
    page.on("response", lambda r: errors.append([urlsplit(r.url).path, r.status]) if r.status >= 500 else None)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    for check in (check_studio, check_blueprint, check_traces):
        check(page, main)
        expect(main).not_to_contain_text("Something went wrong")
        assert not errors, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            run(browser.new_page(viewport={"width": 1440, "height": 950}), args.base_url.rstrip("/"))
        finally:
            browser.close()
