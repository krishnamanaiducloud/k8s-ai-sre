#!/usr/bin/env python3
"""Exercise the live topology and deterministic graph interactions in a local Chromium session."""

import argparse
import base64
import os
import re
import time
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


def topology_fixture(special=True):
    nodes, edges = [], []

    def node(kind, name, *, ns="shop", app=None, traced=False):
        ident = f"{kind}:{ns}/{name}"
        nodes.append(
            {
                "id": ident,
                "namespace": ns,
                "name": name,
                "type": kind,
                "kind": "Deployment" if kind == "workload" else kind,
                "app": app or name,
                "health": "healthy",
                "ready": True,
                "trace_count": 9 if special and traced else 0,
            }
        )
        return ident

    def edge(kind, source, target, **metadata):
        edges.append({"source": source, "target": target, "type": kind, **metadata})

    web = node("service", "web", traced=True)
    db = node("service", "db", traced=True)
    web1 = node("workload", "web-v1", app="shop")
    web2 = node("workload", "web-v2", app="shop")
    writer = node("workload", "writer")
    pod = node("pod", "writer-0", app="writer")
    other = node("service", "other", ns="ops")
    queue = node("service", "queue", ns="ops")
    edge("serves", web, web1)
    edge("serves", web, web2)
    edge("serves", db, writer)
    edge("owns", writer, pod)
    edge("endpoint", db, pod)
    edge("routes", node("ingress", "public"), web)
    edge("configured_traffic", web, db)
    edge("observed_traffic", web, db, rps=7, latency_ms=45, error_rate=0.1)
    edge("inferred_traffic", other, queue, evidence=["QUEUE_URL"], confidence=0.9)
    if special:
        claim = node("pvc", "db-data")
        nodes[-1].update(
            kind="PersistentVolumeClaim",
            phase="Bound",
            health="ok",
            storage_class="local-solid-state",
            capacity="16Gi",
            requested="12Gi",
            volume_name="pv-shop-writer",
            access_modes=["ReadWriteOnce"],
        )
        edge("mounts", pod, claim)
        edge("mounts", writer, claim)
    return {
        "nodes": nodes,
        "edges": edges,
        "namespaces": ["ops", "shop"],
        "prometheus_available": True,
        "prometheus_traffic": True,
        "inferred_traffic": True,
        "traffic_edge_count": 1,
        "inferred_traffic_edge_count": 1,
        "tracing_available": special,
        "tracing_status": "live" if special else "disabled",
        "tracing_backend": "jaeger" if special else "",
        "traffic_window": "5m",
    }


# Read the renderer, not the API response or the header's unfiltered totals.
SNAPSHOT = """() => {
    const host = document.querySelector('[data-testid="topology-canvas"]');
    const cy = host?._cyreg?.cy;
    if (!cy || cy.destroyed()) return null;
    const nodes = cy.nodes().filter(n => !n.data('isGroup') && n.visible());
    const bounds = host.getBoundingClientRect();
    return {
        nodes: nodes.map(n => n.id()),
        members: Object.fromEntries(nodes.map(n => [n.id(), n.data('member_count')])),
        claims: Object.fromEntries(nodes.filter(n => n.data('kind') === 'pvc')
            .map(n => [n.id(), [n.data('phase'), n.data('health')]])),
        measured: cy.edges().filter(e => e.visible() && e.data('type') === 'observed_traffic')
            .map(e => [e.source().id(), e.target().id(), e.data('rps')]),
        edges: cy.edges().filter(e => e.visible()).map(e => e.data('type')),
        onScreen: nodes.some(n => {
            const p = n.renderedPosition();
            return p.x >= 0 && p.x < bounds.width && p.y >= 0 && p.y < bounds.height;
        }),
        rendered: [...host.querySelectorAll('canvas')].some(c => c.width && c.height),
        width: bounds.width, height: bounds.height,
    };
}"""


def graph(page, label, accepts, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = page.evaluate(SNAPSHOT)
        if state and state["rendered"] and state["onScreen"] and accepts(state):
            print(label, len(state["nodes"]), "nodes,", len(state["edges"]), "edges", flush=True)
            return state
        page.wait_for_timeout(120)
    raise AssertionError(f"{label} did not render as expected: {str(state)[:550]}")


def switch(page, section):
    main = page.get_by_role("main")
    bar = main.get_by_role("tablist", name="Topology", exact=True)
    tab = bar.locator(f'[data-section="{section}"]')
    tab.click()
    expect(tab).to_have_attribute("aria-selected", "true")
    expect(page).to_have_url(re.compile(rf"#topology/{section}$"))
    expect(main).not_to_contain_text(re.compile("Something went wrong|Route not found"))


def load(page):
    check_route(page, "dashboard")
    with page.expect_response(lambda r: urlsplit(r.url).path == "/api/topology/live", timeout=60000) as pending:
        check_route(page, "topology/service-map")
    response = pending.value
    assert response.ok, f"Topology request failed with HTTP {response.status}"
    body = response.json()
    assert body.get("nodes") and not body.get("error"), "Topology returned no usable live inventory"
    expect(page.get_by_test_id("topology-canvas")).to_be_visible()


def check_png(page):
    with page.expect_download() as pending:
        page.get_by_role("main").get_by_title("Export as PNG").click()
    download = pending.value
    assert download.suggested_filename.endswith(".png")
    raw = download.path().read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n")
    # A syntactically valid but blank export is also a failure.
    valid = page.evaluate(
        """async b64 => {
        const img = new Image();
        img.src = 'data:image/png;base64,' + b64;
        await img.decode();
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = 128;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, 128, 128);
        const colors = new Set(new Uint32Array(ctx.getImageData(0, 0, 128, 128).data.buffer));
        return img.width > 64 && img.height > 64 && colors.size > 4;
    }""",
        base64.b64encode(raw).decode("ascii"),
    )
    assert valid, "Exported topology PNG was blank or too small"
    print("Decoded non-blank topology PNG", len(raw), "bytes", flush=True)


def check_service_mapping(page, main):
    display = main.get_by_role("button", name="Display", exact=True)
    display.click()
    services = main.get_by_role("button", name="Svc Nodes", exact=True)
    expect(services).to_have_attribute("aria-pressed", "true")
    services.click()
    expect(services).to_have_attribute("aria-pressed", "false")
    # web has two backends. Only db can be safely mapped to a unique workload.
    group = "backend-group:shop/web"
    graph(
        page,
        "No guessed backend for observed traffic",
        lambda s: s["measured"] == [[group, "workload:shop/writer", 7]] and s["members"].get(group) == 2,
    )
    main.get_by_label("Find topology node", exact=True).select_option(group)
    panel = main.locator(".topology-detail-panel")
    for member in ("workload:shop/web-v1", "workload:shop/web-v2"):
        expect(panel).to_contain_text(member)
    panel.get_by_title("Close", exact=True).click()
    expect(panel).to_be_hidden()
    services.click()
    display.click()
    graph(
        page,
        "Restored original service traffic",
        lambda s: s["measured"] == [["service:shop/web", "service:shop/db", 7]],
    )


def check_claim(page, main, finder, panel, fixture):
    claim_id = "pvc:shop/db-data"
    finder.select_option(claim_id)
    expect(panel).to_contain_text(claim_id)
    expect(panel.locator("dl dd")).to_have_text(
        ["Bound", "local-solid-state", "12Gi", "16Gi", "pv-shop-writer", "ReadWriteOnce"]
    )
    expect(panel).to_contain_text("writer-0")
    panel.get_by_title("Close", exact=True).click()
    expect(panel).to_be_hidden()

    # The workload still references this volume, but the claim is no longer visible.
    claim = next(n for n in fixture["nodes"] if n["id"] == claim_id)
    claim.update(
        phase="Unknown",
        health="unknown",
        reason="Referenced claim not visible",
        storage_class="",
        capacity="",
        requested="",
        volume_name="",
        access_modes=[],
    )
    with page.expect_response(lambda r: urlsplit(r.url).path == "/api/topology/live"):
        main.get_by_role("button", name="Refresh topology", exact=True).click()
    state = graph(page, "Unresolved mounted claim", lambda s: s["claims"].get(claim_id, [None])[0] == "Unknown")
    health = state["claims"][claim_id][1]
    assert health and health not in {"healthy", "ok"}, f"Unresolved PVC shown as {health!r}"
    finder.select_option(claim_id)
    expect(panel).to_contain_text("Referenced claim not visible")
    expect(panel).to_contain_text("its status could not be verified")
    expect(panel.locator("dl dd").first).to_have_text("Unknown")
    expect(panel).not_to_contain_text("pv-shop-writer")
    panel.get_by_title("Close", exact=True).click()
    expect(panel).to_be_hidden()


def exercise(page, base):
    errors = []
    origin = urlsplit(base)
    fixture = None

    def intercept(route):
        request = urlsplit(route.request.url)
        if (request.scheme, request.netloc) != (origin.scheme, origin.netloc):
            route.abort()
            return
        if fixture is not None and request.path == "/api/topology/live":
            route.fulfill(json=fixture)
        elif fixture is not None and request.path == "/api/topology/node":
            ident = parse_qs(request.query)["node_id"][0]
            detail = {"node_id": ident, "window": "5m"}
            if ident.startswith("pvc:"):
                claim = next(n for n in fixture["nodes"] if n["id"] == ident)
                if claim["phase"] == "Bound":
                    detail["claim"] = claim
                detail["pods"] = [{"name": "writer-0", "phase": "Running", "ready": True, "restarts": 0}]
            else:
                detail["inbound"] = {"rps": 7, "p95": 45}
            route.fulfill(json=detail)
        elif fixture is not None and request.path == "/api/topology/timeseries":
            route.fulfill(json={"points": []})
        else:
            route.continue_()

    page.route("**/*", intercept)
    page.on("pageerror", lambda err: errors.append(str(err)[:180]))
    page.on(
        "response",
        lambda res: (
            errors.append((res.status, urlsplit(res.url).path))
            if res.status >= 400 and "/api/topology/" in res.url
            else None
        ),
    )
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    load(page)
    graph(page, "Live service map", lambda s: s["nodes"] and s["edges"])
    switch(page, "workload")
    graph(page, "Live workloads", lambda s: any(n.startswith("workload:") for n in s["nodes"]))

    fixture = topology_fixture()
    load(page)
    switch(page, "service-map")
    graph(page, "Service traffic", lambda s: {"observed_traffic", "inferred_traffic"} <= set(s["edges"]))
    main = page.get_by_role("main")
    namespace = main.get_by_label("Topology namespace", exact=True)
    finder = main.get_by_label("Find topology node", exact=True)
    namespace.select_option("shop")
    graph(
        page,
        "Filtered service traffic",
        lambda s: "service:shop/web" in s["nodes"] and all(":shop/" in n for n in s["nodes"]),
    )
    finder.select_option("service:shop/web")
    panel = main.locator(".topology-detail-panel")
    expect(panel).to_be_visible()
    expect(panel).to_contain_text("service:shop/web")
    panel.get_by_title("Close", exact=True).click()
    expect(panel).to_be_hidden()
    expect(finder).to_have_value("")
    main.get_by_role("button", name="Reset filters", exact=True).click()
    expect(namespace).to_have_value("")
    graph(page, "Restored traffic", lambda s: "service:ops/other" in s["nodes"] and "service:shop/web" in s["nodes"])
    check_png(page)
    check_service_mapping(page, main)
    switch(page, "namespace")
    graph(page, "Namespace aggregation", lambda s: s["members"].get("app:shop/shop") == 2)
    switch(page, "workload")
    graph(page, "Workloads", lambda s: {"workload:shop/web-v1", "workload:shop/web-v2"} <= set(s["nodes"]))
    switch(page, "network")
    graph(page, "Network routing", lambda s: "routes" in s["edges"] or "configured_traffic" in s["edges"])
    switch(page, "storage")
    expected = {"pvc:shop/db-data", "workload:shop/writer"}
    graph(page, "Volume mounts", lambda s: set(s["nodes"]) == expected and "mounts" in s["edges"])
    check_claim(page, main, finder, panel, fixture)
    switch(page, "traces")
    graph(page, "Traced services", lambda s: set(s["nodes"]) == {"service:shop/web", "service:shop/db"})

    fixture = topology_fixture(special=False)
    load(page)
    graph(page, "Inventory without optional data", lambda s: "service:shop/web" in s["nodes"])
    for section, message in [("storage", "No persistent volume claims"), ("traces", "No matching traces")]:
        switch(page, section)
        expect(main.get_by_text(message, exact=True)).to_be_visible()
        state = page.evaluate(SNAPSHOT)
        assert not state or not state["nodes"], f"{section} retained stale nodes"
    page.set_viewport_size({"width": 390, "height": 844})
    switch(page, "service-map")
    graph(page, "Mobile map", lambda s: s["width"] >= 200 and s["height"] >= 120)
    canvas = page.get_by_test_id("topology-canvas")
    canvas.scroll_into_view_if_needed()
    expect(canvas).to_be_in_viewport()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "Viewport overflow"
    assert not errors, errors
    print("PASS topology live graphs, six views, selection, filters, export, empty states and mobile canvas")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    origin = urlsplit(base)
    if origin.scheme not in {"http", "https"} or origin.hostname not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("Use a local test deployment")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block")
            page.set_default_timeout(30000)
            exercise(page, base)
        finally:
            browser.close()
