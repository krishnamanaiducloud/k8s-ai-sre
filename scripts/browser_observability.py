#!/usr/bin/env python3
"""Read-only browser checks for a disposable loopback UI, followed by isolated API fixtures."""

import argparse
import os
from urllib.parse import parse_qs, unquote, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in


def live_reads(page):
    main = page.get_by_role("main")
    for route, path, title, key in [
        ("logs", "/api/k8s/namespaces", "Log Analytics", "namespaces"),
        ("traces/service-map", "/api/traces/kubectl", "Distributed Tracing", "traces"),
        ("synthetic", "/api/synthetic/status", "Synthetic Monitoring", "probes"),
        ("eventstream", "/api/events/stats", "Real-time Event Stream", "total_buffered"),
    ]:
        data = expect_api(page, path, lambda: check_route(page, route)).json()
        assert key in data and not data.get("error"), f"Invalid response for {path}"
        expect(main.get_by_text(title, exact=True)).to_be_visible()
        if route == "synthetic" and not data[key]:
            expect(main.get_by_text("No probes configured.", exact=False)).to_be_visible()
    # Wait for an actual buffer poll. The snapshot POST is stubbed because it emits signals.
    recent = expect_api(page, "/api/events/recent", lambda: None).json()
    assert isinstance(recent.get("events"), list)
    main.get_by_role("checkbox", name="Auto-refresh").uncheck()
    print("Live namespace, service map, probe status, event stats and buffer reads passed")


def fixtures(page):
    scope = page.get_by_role("main")
    alpha = {"namespace": "alpha", "severity": "critical", "reason": "BackOff", "message": "Restart limit exceeded"}
    beta = {"namespace": "beta", "severity": "info", "reason": "Started", "message": "Ready for work"}
    trace = {
        "trace_id": "abc123",
        "root_service": "alpha/cart",
        "root_operation": "checkout",
        "duration_ms": 950,
        "span_count": 1,
        "error_count": 1,
        "spans": [
            {"service": "cart", "operation": "readBasket", "duration_ms": 60, "process_tags": {"region": "east"}}
        ],
    }
    data = {
        "/api/k8s/namespaces": {"namespaces": ["alpha", "beta", "empty"]},
        "/api/k8s/deployments": {"deployments": ["cart"]},
        "/api/k8s/pods": {"pods": ["cart-1", "cart-2"]},
        "/api/loki/status": {"available": False},
        "/api/k8s/pod/logs": {"lines": ["cart log from Kubernetes"]},
        "/api/events/snapshot": {"events": [alpha, beta]},
        "/api/events/recent": {"events": [alpha, beta]},
        "/api/events/stats": {"total_buffered": 2, "by_severity": {"critical": 1, "info": 1}},
        "/api/traces/status": {"available": True, "backend": "jaeger"},
        "/api/traces/services": {"services": ["alpha/cart", "beta/store"], "source": "tracing"},
        "/api/traces/alpha/cart/slow": {"traces": [trace], "source": "tracing"},
        "/api/traces/trace/abc123": {"trace": trace, "source": "tracing"},
        "/api/synthetic/status": {"probes": []},
    }
    failures = set()
    tails = []

    def intercept(route):
        req = route.request
        url = urlsplit(req.url)
        path = unquote(url.path)
        if path in failures:
            route.fulfill(status=503, json={"detail": "Fixture unavailable"})
        elif path == "/api/k8s/pod/logs/stream":
            tails.append((bool(req.header_value("authorization")), parse_qs(url.query)))
            route.fulfill(
                content_type="text/event-stream",
                body='data: {"line":"info boot","pod":"cart-2"}' + "\n\n"
                + 'data: {"line":"error retry","pod":"cart-2"}' + "\n\n",
            )
        elif path in data:
            route.fulfill(json=data[path])
        else:
            route.fallback()

    page.route("**/api/**", intercept)

    def button(name):
        return scope.get_by_role("button", name=name, exact=True)

    def choose(label, value):
        button(label).first.click()
        scope.get_by_role("textbox", name=f"Filter {label}").fill(value)
        button(value).click()

    check_route(page, "logs")
    button("Pod").last.click()
    expect(scope.locator(".log-message")).to_have_text("cart log from Kubernetes")
    choose("Pod", "cart-2")
    button("Live Tail").click()
    button("Start Tail").click()
    expect(scope.locator(".log-message")).to_have_count(2)
    assert len(tails) == 1 and tails[0][0] and tails[0][1] == {"namespace": ["alpha"], "pod": ["cart-2"]}
    stream_filter = scope.get_by_label("Filter live logs")
    stream_filter.select_option("error")
    expect(scope.locator(".log-message")).to_have_text("error retry")
    stream_filter.select_option("cart-2")
    expect(scope.locator(".log-message")).to_have_count(2)
    failures.add("/api/k8s/pod/logs/stream")
    button("Start Tail").click()
    expect(scope.get_by_role("alert")).to_contain_text("HTTP 503")
    print("Log fallback, searchable pod selection, authenticated SSE, filtering and failure passed")

    check_route(page, "traces/search")
    expect(button("abc123")).to_be_visible()
    scope.get_by_placeholder("Operation", exact=True).fill("does-not-exist")
    expect(scope.get_by_text("No traces match these filters.")).to_be_visible()
    scope.get_by_placeholder("Operation", exact=True).fill("checkout")
    scope.get_by_placeholder("tag=value").fill("region=east")
    scope.get_by_role("checkbox", name="Errors only").check()
    button("abc123").click()
    expect(scope.get_by_text("readBasket", exact=True)).to_be_visible()
    check_route(page, "traces/search")
    choose("Namespace", "empty")
    expect(scope.get_by_text("No matching services", exact=True)).to_be_visible()
    expect(button("Search")).to_be_disabled()
    expect(button("abc123")).to_have_count(0)
    failures.add("/api/traces/alpha/cart/slow")
    choose("Namespace", "alpha")
    expect(scope.get_by_role("alert")).to_contain_text("Fixture unavailable")
    failures.clear()
    button("Search").click()
    expect(button("abc123")).to_be_visible()
    print("Trace search, tags, errors, waterfall, namespace isolation and retry passed")

    check_route(page, "eventstream")
    scope.get_by_role("checkbox", name="Auto-refresh").uncheck()
    scope.get_by_label("Event namespace").select_option("alpha")
    scope.get_by_label("Event severity").select_option("info")
    expect(scope.get_by_text("No events for the selected filters.")).to_be_visible()
    scope.get_by_label("Event namespace").select_option("beta")
    scope.locator("details summary", has_text="Ready for work").click()
    expect(scope.get_by_text("Ready for work", exact=True)).to_be_visible()
    failures.add("/api/events/snapshot")
    button("Refresh events").click()
    expect(scope.get_by_role("alert")).to_contain_text("Fixture unavailable")
    expect(scope.locator("details summary", has_text="Ready for work")).to_be_visible()
    failures.clear()
    button("Refresh events").click()
    expect(scope.get_by_role("alert")).to_have_count(0)
    print("Event pause, filters, message details, failure recovery and retained data passed")

    check_route(page, "synthetic")
    upload = scope.locator("input[type=file]")
    for contents, error in [(b"{", "Cannot read this file as JSON"), (b"{}", "Invalid Postman collection")]:
        upload.set_input_files({"name": "invalid.json", "mimeType": "application/json", "buffer": contents})
        expect(scope.get_by_role("alert")).to_contain_text(error)
        expect(upload).to_have_value("")
    failures.add("/api/synthetic/status")
    button("Refresh probes").click()
    expect(scope.get_by_text("Fixture unavailable", exact=True)).to_be_visible()
    expect(scope.get_by_text("No probes configured.", exact=False)).to_have_count(0)
    failures.clear()
    button("Refresh probes").click()
    expect(scope.get_by_text("No probes configured.", exact=False)).to_be_visible()
    print("Synthetic invalid JSON, wrong collection shape and status failure recovery passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    origin = urlsplit(base)
    if origin.hostname not in {"localhost", "127.0.0.1", "::1"} or origin.scheme not in {"http", "https"}:
        parser.error("Use a disposable loopback server")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 1000}, service_workers="block")
        page.set_default_timeout(20000)
        errors = []
        writes = []
        page.on("pageerror", lambda error: errors.append(type(error).__name__))

        def guard(route):
            req = route.request
            url = urlsplit(req.url)
            if (url.scheme, url.netloc) != (origin.scheme, origin.netloc):
                route.abort()
            elif url.path == "/api/auth/login" and req.method == "POST":
                route.continue_()
            elif url.path == "/api/events/snapshot":
                route.fulfill(json={"events": []})
            elif req.method not in {"GET", "HEAD", "OPTIONS"}:
                writes.append((req.method, url.path))
                route.abort()
            else:
                route.continue_()

        page.route("**/*", guard)
        sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        live_reads(page)
        fixtures(page)
        assert not writes, f"Blocked unexpected writes: {writes}"
        assert not errors, f"Browser errors: {errors}"
        browser.close()


if __name__ == "__main__":
    main()
