#!/usr/bin/env python3
"""Exercise topology view changes, selection lifetimes and exports on a loopback UI."""

import argparse
import os
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in
from browser_topology import SNAPSHOT, check_png, graph, switch, topology_fixture


LIVE = "/api/topology/live"
NODE = "/api/topology/node"
CANVAS = "document.querySelector('[data-testid=topology-canvas]')._cyreg.cy"


def graph_preferences(page):
    main = page.get_by_role("main")
    display = main.get_by_role("button", name="Display", exact=True)
    reset = main.get_by_role("button", name="Reset filters", exact=True)

    def graph_type(label, choose=False):
        expect(display).to_be_visible(timeout=45000)
        if display.get_attribute("aria-expanded") != "true":
            display.click()
        button = main.get_by_title(label + " graph type", exact=True)
        if choose:
            button.click()
        expect(button).to_have_attribute("aria-pressed", "true")
        expect(main.locator('.topology-kind-btn[aria-pressed="true"]')).to_have_count(1)

    graph_type("Workload")
    graph_type("Versioned App", choose=True)
    switch(page, "namespace")
    graph_type("App")
    graph_type("Service", choose=True)
    switch(page, "service-map")
    graph_type("Versioned App")
    page.reload(timeout=60000)
    graph_type("Versioned App")
    graph(page, "Reloaded versioned map", lambda g: any(n.startswith("app-version:") for n in g["nodes"]))
    reset.click()
    graph_type("Workload")
    switch(page, "namespace")
    graph_type("Service")
    reset.click()
    graph_type("App")
    graph(page, "Reset namespace aggregation", lambda g: g["members"].get("app:shop/shop") == 2)
    switch(page, "service-map")
    graph_type("Workload")
    display.click()
    print("PASS independent map and namespace graph types, page reload and per-view reset")


def exercise(page, base):
    fixture = topology_fixture()
    isolated = "workload:shop/paused"
    fixture["nodes"].append(
        {"id": isolated, "namespace": "shop", "name": "paused", "type": "workload", "health": "unknown"}
    )
    observed = next(e for e in fixture["edges"] if e["type"] == "observed_traffic")
    observed["error_rate"] = 0
    fixture["edges"].append(
        {"type": "inferred_traffic", "source": "service:shop/web", "target": "service:ops/other"}
    )
    state = {"revision": 1, "failed": False}
    errors = []
    origin = urlsplit(base)

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        path = url.path
        query = parse_qs(url.query)
        if (url.scheme, url.netloc) != (origin.scheme, origin.netloc):
            route.abort()
        elif req.method == "POST" and path == "/api/auth/login":
            route.continue_()
        elif req.method not in {"GET", "HEAD", "OPTIONS"}:
            errors.append(path)
            route.abort()
        elif path == LIVE:
            if state["failed"]:
                route.fulfill(status=503, json={"detail": "Topology inventory unavailable"})
            else:
                route.fulfill(json={**fixture, "traffic_window": query["window"][0]})
        elif path == NODE:
            key = query["node_id"][0]
            window = query["window"][0]
            route.fulfill(
                json={
                    "node_id": key,
                    "window": window,
                    "pods": [{"name": f"detail-{state['revision']}-{window}", "phase": "Running", "ready": True}],
                }
            )
        elif path == "/api/topology/timeseries":
            route.fulfill(json={"points": []})
        elif path.startswith("/api/topology/"):
            errors.append(path)
            route.abort()
        else:
            route.continue_()

    page.route("**/*", guard)
    page.on("pageerror", lambda error: errors.append(type(error).__name__))
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    expect_api(page, LIVE, lambda: check_route(page, "topology/service-map"))
    graph_preferences(page)
    main = page.get_by_role("main")
    namespace = main.get_by_label("Topology namespace", exact=True)
    finder = main.get_by_label("Find topology node", exact=True)
    links = main.get_by_label("Topology link type", exact=True)
    health = main.get_by_label("Topology health", exact=True)
    panel = main.locator(".topology-detail-panel")
    png = main.get_by_title("Export as PNG", exact=True)
    refresh = main.get_by_role("button", name="Refresh topology", exact=True)

    namespace.select_option("shop")
    graph(
        page,
        "One-hop cross-namespace boundary",
        lambda g: "service:ops/other" in g["nodes"] and "service:ops/queue" not in g["nodes"],
    )
    finder.select_option("service:shop/web")
    expect(panel).to_contain_text("detail-1-5m")
    state["revision"] = 2
    expect_api(page, NODE, refresh.click)
    expect(panel).to_contain_text("detail-2-5m")
    expect(panel).not_to_contain_text("detail-1-5m")
    main.get_by_role("button", name="Display", exact=True).click()
    window = main.get_by_label("Metric window", exact=True)
    response = expect_api(page, NODE, lambda: window.select_option("10m"))
    assert parse_qs(urlsplit(response.url).query)["window"] == ["10m"]
    expect(panel).to_contain_text("detail-2-10m")
    main.get_by_label("Map content", exact=True).select_option("inventory")
    expect(panel).to_be_hidden()
    graph(page, "Raw inventory includes disconnected resources", lambda g: isolated in g["nodes"])
    health.select_option("unknown")
    graph(page, "Unknown health only", lambda g: g["nodes"] == [isolated])
    check_png(page)
    health.select_option("all")
    links.select_option("observed_traffic")
    main.get_by_label("Link metric", exact=True).select_option("error_rate")
    graph(page, "Measured error rate", lambda g: g["edges"] == ["observed_traffic"])
    page.wait_for_function(f"() => {CANVAS}.edges()[0]?.data('edge_label')?.includes('0.0%')")
    page.evaluate(f"() => {{ {CANVAS}.edges()[0].emit('tap'); }}")
    expect(panel).to_contain_text("0.0%")
    observed["error_rate"] = 3.5
    expect_api(page, LIVE, refresh.click)
    expect(panel).to_contain_text("3.5%")
    fixture["edges"].remove(observed)
    expect_api(page, LIVE, refresh.click)
    expect(panel).to_be_hidden()
    expect(links).to_have_value("observed_traffic")
    expect(main.get_by_text("No matching resources", exact=True)).to_be_visible()
    expect(png).to_be_disabled()
    assert not (page.evaluate(SNAPSHOT) or {}).get("nodes")
    links.select_option("all")
    switch(page, "workload")
    expect(namespace).to_have_value("shop")
    graph(page, "Workloads remain scoped", lambda g: all(":shop/" in n for n in g["nodes"]))
    main.get_by_label("Graph layout", exact=True).select_option("grid")
    main.get_by_role("button", name="Fit to screen", exact=True).click()
    page.evaluate(
        f"""() => {{
            const cy = {CANVAS};
            const original = cy.png;
            cy.png = () => {{ cy.png=original; throw new Error("fixture"); }};
        }}"""
    )
    png.click()
    expect(main.get_by_role("alert")).to_contain_text("PNG export failed")
    check_png(page)
    expect(main.get_by_role("alert")).to_have_count(0)

    fixture["nodes"] = [n for n in fixture["nodes"] if n["namespace"] == "ops"]
    fixture["edges"] = []
    fixture["namespaces"] = ["ops"]
    expect_api(page, LIVE, refresh.click)
    expect(namespace).to_have_value("shop")
    expect(namespace.locator("option:checked")).to_contain_text("no resources")
    expect(png).to_be_disabled()
    main.get_by_role("button", name="Reset filters", exact=True).click()
    switch(page, "service-map")
    graph(page, "Remaining namespace after reset", lambda g: set(g["nodes"]) == {"service:ops/other", "service:ops/queue"})
    state["failed"] = True
    expect_api(page, LIVE, refresh.click, status=503)
    expect(main.get_by_role("alert")).to_contain_text("Topology inventory unavailable")
    expect(png).to_be_disabled()
    state["failed"] = False
    expect_api(page, LIVE, main.get_by_role("button", name="Retry", exact=True).click)
    graph(page, "Recovered after service error", lambda g: len(g["nodes"]) == 2)
    expect(png).to_be_enabled()
    assert not errors, f"Unexpected requests or browser errors: {errors}"
    print("PASS topology filtering, refreshed details, metric window, view transitions and PNG recovery")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base = parser.parse_args().base_url.rstrip("/")
    origin = urlsplit(base)
    if origin.scheme not in {"http", "https"} or origin.hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback server")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 1000}, reduced_motion="reduce", service_workers="block")
        page.set_default_timeout(20000)
        exercise(page, base)
        browser.close()


if __name__ == "__main__":
    main()
