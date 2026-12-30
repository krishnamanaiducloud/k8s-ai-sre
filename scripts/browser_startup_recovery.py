"""Exercise first-load failures, all themes and the mesh generator without an analysis."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


def startup(browser, base):
    context = browser.new_context(service_workers="block")
    try:
        page = context.new_page()
        # Stop the first required library, even if requests arrive out of order.
        doc = page.request.get(base + "/ui").text()
        required = re.search(r'<script src="(/static/vendor/[a-f0-9]{96}\.js)"', doc).group(1)
        page.clock.install()
        blocked = []

        def interrupt(route):
            if not blocked:
                blocked.append(route.request.url)
                return route.fulfill(status=429, body="limited", headers={"Retry-After": "5"})
            return route.continue_()

        page.route(base + required, interrupt)
        page.goto(base + "/ui#dashboard")
        assert blocked
        page.clock.fast_forward(16_000)
        expect(page.locator("#startup-help")).to_be_visible()
        page.unroute(base + required, interrupt)
        page.get_by_role("button", name="Reload console").click()
        expect(page.get_by_label("Bearer or API token", exact=True)).to_be_visible(timeout=30000)
        expect(page.locator("#startup-help")).to_have_count(0)
        print("PASS boot recovery after a vendor script is rate limited")
    finally:
        context.close()


def themes(page):
    selector = page.get_by_label("Select application theme", exact=True)
    options = selector.locator("option").evaluate_all("opts=>opts.map(o=>o.value)")
    assert len(options) == len(set(options)) == 7
    for width in [320, 390, 431, 768, 1440]:
        page.set_viewport_size({"width": width, "height": 850})
        for value in options:
            selector.select_option(value)
            expect(selector).to_have_value(value)
            assert page.evaluate("localStorage.getItem('sre_theme')") == value
            assert selector.evaluate("""el=>{
                const box=el.getBoundingClientRect();
                return box.width>=30 && box.left>=0 && box.right<=innerWidth &&
                    document.elementFromPoint(box.left+box.width/2,box.top+box.height/2)===el;
            }"""), (width, value)
        assert page.locator("header.topbar").evaluate("el=>el.scrollWidth<=el.clientWidth+1"), width
    page.reload()
    expect(selector).to_have_value(options[-1], timeout=20000)
    selector.select_option(options[0])
    print("PASS seven themes, five viewport widths, hit targets and persistence")


def mesh(page):
    held = []
    attempts = []
    scanned = False

    def handle(route):
        nonlocal scanned
        path = urlsplit(route.request.url).path
        if path == "/api/mesh/summary":
            return route.fulfill(json={"scanned": scanned, "mesh_type": "lab-mesh", "health_score": 82})
        if path == "/api/mesh/analyze":
            attempts.append(path)
            if len(attempts) == 1:
                held.append(route)
                return
            scanned = True
            return route.fulfill(json={"ts": "2026-12-21T12:00:00Z", "findings": []})
        if path == "/api/mesh/report":
            return route.fulfill(json={"ts": "2026-12-21T12:00:00Z", "findings": []})
        return route.abort()

    page.route("**/api/mesh/**", handle)
    main = page.get_by_role("main")
    check_route(page, "mesh")
    expect(main).to_contain_text("Analyzing service mesh")
    assert held
    tabs = main.get_by_role("tablist", name="Service mesh")
    expect(tabs.get_by_role("tab")).to_have_count(10)
    tabs.get_by_role("tab", name="Config Generator").click()
    expect(main.get_by_role("button", name="Generate YAML")).to_be_visible()
    held.pop().fulfill(status=503, json={"error": "Mesh data unavailable"})
    error = main.get_by_role("alert").filter(has_text="Analysis failed")
    expect(error).to_be_visible()
    expect(main.get_by_role("button", name="Generate YAML")).to_be_visible()
    tabs.get_by_role("tab", name="Overview").click()
    expect(main).not_to_contain_text("Health Score")
    error.get_by_role("button", name="Retry").click()
    expect(main).to_contain_text("lab-mesh")
    expect(main).to_contain_text("Health Score")
    expect(error).to_have_count(0)
    assert len(attempts) == 2
    print("PASS all ten mesh tabs available before analysis, generator usable through failure, retry restored report")


def run(base):
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            startup(browser, base)
            page = browser.new_page()
            page.set_default_timeout(20000)
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
            assets = page.evaluate("Array.from(document.scripts,s=>s.src).filter(p=>p.includes('/static/vendor/'))")
            assert len(assets) == 13
            for asset in assets:
                assert re.fullmatch(r"/static/vendor/[a-f0-9]{96}\.js", urlsplit(asset).path)
                assert urlsplit(asset).netloc == urlsplit(base).netloc
                response = page.request.head(asset)
                assert response.ok and "immutable" in response.headers.get("cache-control", "")
            assert "no-store" in page.request.get(base + "/ui").headers["cache-control"]
            print("PASS immutable caching for pinned assets and fresh HTML")
            themes(page)
            mesh(page)
            assert not errors, errors[:3]
        finally:
            browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    if urlsplit(args.base_url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback deployment")
    run(args.base_url.rstrip("/"))
