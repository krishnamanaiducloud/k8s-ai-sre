#!/usr/bin/env python3
"""Exercise the deployed UI with Chromium against a disposable local instance."""

import argparse
import os
import re
import time
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

from route_smoke import ROUTES


def sign_in(page, base_url, token):
    # Measure a cold browser separately from the subsequent interaction checks.
    # Running several engines on the lab host can delay the initial asset load.
    started = time.monotonic()
    page.goto(f"{base_url}/ui#dashboard", timeout=45000)
    page.get_by_placeholder("Paste admin, viewer, service, or OIDC token").fill(token)
    page.get_by_role("button", name="Sign in", exact=True).click()
    # A failed login leaves the token input visible. Avoid Playwright's full
    # accessibility snapshot in test logs for that state.
    try:
        page.get_by_role("button", name="Sign out").wait_for(state="visible", timeout=20000)
    except Exception:
        raise AssertionError("Local browser sign-in did not complete") from None
    print(f"Browser ready after sign-in in {time.monotonic() - started:.2f}s", flush=True)


def check_route(page, route):
    page.evaluate(
        """async route => {
            location.hash = route;
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        }""",
        route,
    )
    expect(page.get_by_role("main")).to_be_visible()
    expect(page.get_by_role("main")).not_to_contain_text(
        re.compile(r"Something went wrong|Route not found|Access denied")
    )


def exercise_navigation(page, route_delay_ms=0):
    nav = page.locator(".sidebar-desktop").get_by_role("combobox", name="Select navigation page")
    routes = nav.locator("option").evaluate_all("options => options.map(option => option.value)")
    assert len(routes) >= 40, f"Expected all navigation groups with Advanced and Labs, got {len(routes)} routes"
    for route in routes:
        if route_delay_ms:
            page.wait_for_timeout(route_delay_ms)
        nav.select_option(route)
        expect(page).to_have_url(re.compile(rf"#{re.escape(route)}(?:/|$)"))
        expect(page.get_by_role("main")).not_to_contain_text(
            re.compile(r"Something went wrong|Route not found|Access denied")
        )
    nested = [route for route in ROUTES if "/" in route]
    for route in nested:
        if route_delay_ms:
            page.wait_for_timeout(route_delay_ms)
        check_route(page, route)
    page.evaluate("location.hash = 'unknown-browser-regression-route'")
    expect(page.get_by_text("Route not found", exact=True)).to_be_visible()
    page.evaluate("location.hash = 'dashboard/%E0%A4%A'")
    expect(nav).to_have_value("dashboard")
    expect(page.get_by_role("main")).not_to_contain_text("Route not found")
    print(f"Navigation passed: {len(routes)} sidebar destinations and {len(nested)} nested routes")


def expect_api(page, path, action, method="GET", status=200, *, timeout=None):
    with page.expect_response(
        lambda res: urlsplit(res.url).path == path and res.request.method == method, timeout=timeout
    ) as request:
        action()
    response = request.value
    assert response.status == status, f"{method} {path}: expected {status}, got {response.status}"
    return response


def exercise_status_and_assistant(page):
    checks = [
        ("mcpstatus", "/api/mcp/status"),
        ("reactivemode", "/api/reactive/status"),
        ("ragknowledge", "/api/rag/status"),
        ("predictiveforecast", "/api/predictive/forecast"),
    ]
    for route, path in checks:
        expect_api(page, path, lambda: check_route(page, route))
    with page.expect_response(lambda res: urlsplit(res.url).path == "/api/rag/documents") as documents:
        check_route(page, "ragknowledge")
    assert documents.value.status == 200

    check_route(page, "chat")
    prompt = page.get_by_placeholder(re.compile("Ask anything:"))
    prompt.fill("What is a Kubernetes deployment?")
    response = expect_api(page, "/analyze", lambda: prompt.press("Enter"), "POST")
    assert response.request.header_value("x-idempotency-key")
    expect(page.get_by_role("main")).not_to_contain_text("Analyzing...", timeout=30000)
    chat = page.get_by_role("main")
    prompt.fill("Explain the root cause of this diagnostic fixture")
    # The server finishes root-cause analysis before returning the first
    # streaming response headers. Keep ordinary UI waits at the page default.
    response = expect_api(page, "/api/chat", lambda: prompt.press("Enter"), "POST", timeout=90000)
    assert response.request.header_value("x-idempotency-key")
    assert response.body(), "Streaming chat returned an empty body"
    expect(chat.get_by_text("Explain the root cause of this diagnostic fixture", exact=True).first).to_be_visible()
    print("Protected MCP, Reactive, RAG, Forecast and both assistant request modes passed")


def exercise_reactive_mode(page):
    check_route(page, "reactivemode")
    main = page.get_by_role("main")
    off = main.get_by_role("button", name="DISABLED", exact=True)
    on = main.get_by_role("button", name="ENABLED", exact=True)
    if on.is_visible():
        expect_api(page, "/api/reactive/toggle", on.click, "POST")
    enabled = expect_api(page, "/api/reactive/toggle", off.click, "POST").json()
    assert enabled["enabled"] is True
    expect(on).to_be_visible()
    page.reload()
    expect(on).to_be_visible()

    rejected = "**/api/reactive/toggle"
    page.route(rejected, lambda route: route.fulfill(status=403, json={"detail": "Fixture rejected the update"}))
    expect_api(page, "/api/reactive/toggle", on.click, "POST", status=403)
    expect(main.get_by_role("alert")).to_contain_text("Fixture rejected the update")
    expect(on).to_be_visible()
    page.unroute(rejected)
    expect_api(page, "/api/reactive/toggle", on.click, "POST")
    expect(off).to_be_visible()
    print("Reactive save, reload, rejection, and retry passed")


def require_session_header(page, route):
    token = page.evaluate("localStorage.getItem('sre_auth_session_token')")
    assert token and route.request.header_value("Authorization") == f"Bearer {token}", (
        f"Missing session header for {urlsplit(route.request.url).path}"
    )


def exercise_knowledge_and_enhanced_rca(page):
    fixtures = {
        "/api/rag/status": {
            "available": True,
            "stats": {"document_count": 0},
            "confluence": {"configured": True, "scoped": True},
        },
        "/api/rag/documents": {"documents": []},
        "/api/rag/initialize": {"message": "Fixture store initialized"},
        "/api/rag/confluence/test": {"ok": True, "message": "Fixture connection verified"},
        "/api/rag/confluence/sync": {"indexed": 1, "message": "Fixture page indexed"},
        "/api/rag/query": {"hits": [{"title": "Fixture runbook", "text": "A local search result", "score": 0.9}]},
        "/api/rca/enhanced": {"confidence": "high", "duration_seconds": 1, "five_whys": []},
    }

    def reply(route):
        require_session_header(page, route)
        route.fulfill(json=fixtures[urlsplit(route.request.url).path])

    pattern = re.compile(
        r"/api/(?:rag/(?:status|documents|initialize|confluence/test|confluence/sync|query)|rca/enhanced)(?:\?|$)"
    )
    page.route(pattern, reply)
    check_route(page, "ragknowledge")
    main = page.get_by_role("main")
    for button, message in [
        ("Initialize Store", "Fixture store initialized"),
        ("Test Connection", "Fixture connection verified"),
        ("Sync Pages", "Fixture page indexed"),
    ]:
        main.get_by_role("button", name=button, exact=True).click()
        expect(main).to_contain_text(message)
    main.get_by_placeholder("Search symptoms, objects, tools, or errors").fill("browser regression")
    main.get_by_role("button", name="Search", exact=True).click()
    expect(main.get_by_text("Fixture runbook", exact=True)).to_be_visible()
    check_route(page, "correlation")
    main.get_by_role("tab", name="5-Whys Deep RCA", exact=True).click()
    main.get_by_role("button", name="Run 5-Whys Analysis").click()
    expect(main).to_contain_text("Analysis Time")
    page.unroute(pattern)
    print(
        "Knowledge initialization, Confluence connection and sync, knowledge search, and enhanced RCA passed with fixtures"
    )


def check_file_previews(main, archive, generated):
    """Click each generated file and compare the displayed text with the ZIP."""
    names = set(archive.namelist())
    assert generated, "Generator did not return files"
    for item in generated:
        filename = item["path"]
        button = main.get_by_role("button", name=filename, exact=True)
        matches = [name for name in names if name == filename or name.endswith("/" + filename)]
        assert len(matches) == 1, (filename, matches)
        content = archive.read(matches[0]).decode("utf-8").strip()
        button.click()
        preview = button.locator("../following-sibling::div[1]").locator("pre")
        expect(preview).to_be_visible()
        assert preview.text_content().strip() == content, filename
    print("Verified all", len(generated), "generated file previews against the ZIP", flush=True)


def exercise_downloads(page):
    main = page.get_by_role("main")
    check_route(page, "pipeline_factory")
    main.get_by_role("button", name=re.compile("GitHub Actions")).first.click()
    main.get_by_role("button", name="GitHub", exact=True).click()
    main.get_by_placeholder("https://github.com/org/repo").fill("https://example.invalid/sample")
    pipeline = expect_api(
        page,
        "/api/pipeline_factory/generate",
        lambda: main.get_by_role("button", name="Generate Pipeline").click(),
        "POST",
    )
    with page.expect_download() as pipeline_download:
        main.get_by_role("button", name="Download ZIP").click()
    with ZipFile(pipeline_download.value.path()) as archive:
        assert any(name.endswith(".yml") for name in archive.namelist())
        check_file_previews(main, archive, pipeline.json()["files"])

    check_route(page, "terraform_factory")
    terraform = expect_api(
        page,
        "/api/terraform_factory/generate",
        lambda: main.get_by_role("button", name="Generate Terraform").click(),
        "POST",
    )
    with page.expect_download() as terraform_download:
        main.get_by_role("button", name="Download ZIP").first.click()
    with ZipFile(terraform_download.value.path()) as archive:
        assert any(name.endswith(".tf") for name in archive.namelist())
        check_file_previews(main, archive, terraform.json()["files"])
    print("Pipeline and Terraform generated ZIP downloads passed")


def exercise_scan_downloads(page):
    main = page.get_by_role("main")
    scan = {"image": "nginx:1.25", "summary": {"total": 0}, "by_severity": {}}
    fixtures = {
        "/api/security/scanners": {"scanners": {"grype": {"configured": True, "name": "Fixture Grype"}}},
        "/api/security/scan": scan,
        "/api/security/scanners/grype/scan": scan,
    }
    filenames = {
        "/api/security/scan/download": "fixture-trivy.json",
        "/api/security/scanners/grype/scan/download": "fixture-grype.json",
    }

    def reply(route):
        require_session_header(page, route)
        path = urlsplit(route.request.url).path
        if path in filenames:
            route.fulfill(
                json=scan,
                headers={"Content-Disposition": f'attachment; filename="{filenames[path]}"'},
            )
        else:
            route.fulfill(json=fixtures[path])

    pattern = re.compile(r"/api/security/(?:scan(?:/download)?|scanners(?:/grype/scan(?:/download)?)?)$")
    page.route(pattern, reply)
    check_route(page, "security")
    main.get_by_role("button", name="nginx:1.25", exact=True).click()
    main.get_by_role("button", name="Scan", exact=True).click()
    with page.expect_download() as native:
        main.get_by_role("button", name="JSON", exact=True).click()
    assert native.value.suggested_filename == "fixture-trivy.json"
    main.get_by_role("button", name=re.compile("Third-Party Scanner Integrations")).click()
    main.get_by_role("button", name="Fixture Grype", exact=True).click()
    main.get_by_role("button", name="Scan with Fixture Grype", exact=True).click()
    json_downloads = main.get_by_role("button", name="JSON", exact=True)
    expect(json_downloads).to_have_count(2)
    with page.expect_download() as external:
        json_downloads.last.click()
    assert external.value.suggested_filename == "fixture-grype.json"
    page.unroute(pattern)
    print("Built-in and external scanner report downloads passed with fixtures")


def watch_rate_limit(page, errors):
    def check(response):
        if response.status == 429:
            errors.append(f"HTTP 429 during {response.request.method} on {urlsplit(page.url).fragment.split('/')[0]}")

    page.on("response", check)


def exercise_session_and_mobile(browser, page, base_url, admin_token, paced=False):
    pattern = "**/api/predictive/forecast"
    page.route(pattern, lambda route: route.fulfill(status=401, json={"detail": "Expired fixture session"}))
    page.evaluate("location.hash = 'predictiveforecast'")
    expect(page.get_by_role("button", name="Sign in", exact=True)).to_be_visible()
    assert page.evaluate("localStorage.getItem('sre_auth_session_token')") is None
    page.unroute(pattern)
    sign_in(page, base_url, admin_token)
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_role("button", name="Sign in", exact=True)).to_be_visible()
    assert page.evaluate("localStorage.getItem('sre_auth_session_token')") is None

    viewer = browser.new_page(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    errors = []
    if paced:
        watch_rate_limit(viewer, errors)
    viewer.on("pageerror", lambda error: errors.append(str(error)))
    sign_in(viewer, base_url, os.environ["BROWSER_VIEWER_TOKEN"])
    viewer.get_by_role("button", name="Open navigation menu").click()
    sidebar = viewer.locator(".sidebar-mobile")
    expect(sidebar).to_be_visible()
    sidebar.get_by_role("combobox", name="Select navigation page").select_option("reactivemode")
    expect(sidebar).to_have_count(0)
    expect(viewer.get_by_role("heading", name="Reactive Mode")).to_be_visible()
    expect(viewer.get_by_role("button", name="DISABLED", exact=True)).to_be_disabled()
    expect(viewer.get_by_role("slider", name="Auto-refresh interval")).to_be_disabled()
    assert not errors, f"Uncaught mobile browser errors: {errors}"
    viewer.close()
    print("Expired-session recovery, sign-out and mobile viewer navigation and permissions passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18863")
    parser.add_argument("--open-url", help="Optional disposable instance with authentication disabled")
    parser.add_argument("--workflows-only", action="store_true")
    parser.add_argument(
        "--route-delay-ms",
        type=int,
        default=0,
        help="Space page changes on rate-limited test releases and fail on any HTTP 429.",
    )
    args = parser.parse_args()
    if args.route_delay_ms < 0:
        parser.error("--route-delay-ms must be non-negative")
    base_url = args.base_url.rstrip("/")
    for url in filter(None, [base_url, args.open_url]):
        if urlsplit(url).hostname not in {"127.0.0.1", "localhost", "::1"}:
            parser.error("Use a disposable server bound to loopback")
    token = os.environ["BROWSER_ADMIN_TOKEN"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.set_default_timeout(15000)
        errors = []
        if args.route_delay_ms:
            watch_rate_limit(page, errors)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "requestfailed",
            lambda req: (
                print(f"Browser request failed: {req.url}: {req.failure}") if req.resource_type == "script" else None
            ),
        )
        sign_in(page, base_url, token)
        exercise_status_and_assistant(page)
        if not args.workflows_only:
            exercise_navigation(page, args.route_delay_ms)
            exercise_reactive_mode(page)
            exercise_knowledge_and_enhanced_rca(page)
            exercise_downloads(page)
            exercise_scan_downloads(page)
            exercise_session_and_mobile(browser, page, base_url, token, paced=bool(args.route_delay_ms))
        if args.open_url:
            open_page = browser.new_page()
            if args.route_delay_ms:
                watch_rate_limit(open_page, errors)
            open_page.on("pageerror", lambda error: errors.append(str(error)))
            open_page.goto(f"{args.open_url.rstrip('/')}/ui#dashboard")
            expect(open_page.get_by_text("Auth Off", exact=True)).to_be_visible()
            exercise_status_and_assistant(open_page)
        assert not errors, f"Uncaught browser errors: {errors}"
        browser.close()


if __name__ == "__main__":
    main()
