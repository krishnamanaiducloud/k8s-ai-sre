#!/usr/bin/env python3
"""Exercise analytics workflows on a disposable loopback UI without scanning or modifying the cluster."""

import argparse
import os
import re
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in


def open_data(page, route, path):
    response = expect_api(page, path, lambda: check_route(page, route))
    result = response.json()
    assert isinstance(result, dict) and not result.get("error"), f"Invalid data at {path}"
    return result


def verify_read_retry(page, main, path, button, message, previous):
    path_pattern = "**" + path
    page.route(path_pattern, lambda r: r.fulfill(status=503, json={"detail": "Test outage"}), times=1)
    expect_api(page, path, button.click, status=503)
    expect(main.get_by_role("alert")).to_contain_text(message)
    expect(main).not_to_contain_text(previous)
    expect_api(page, path, button.click)
    expect(main).to_contain_text(previous)
    expect(main).not_to_contain_text(message)
    print("PASS failed read and recovery", path)


def maturity(page, main):
    path = "/api/features/maturity"
    features = open_data(page, "maturity", path)["features"]
    assert features, "Maturity catalog is empty"
    chosen = features[0]

    def select(all_label, value):
        main.locator("select").filter(has=page.get_by_role("option", name=all_label, exact=True)).select_option(value)

    select("All categories", chosen["category"])
    select("All levels", chosen["level"])
    count = sum(f["category"] == chosen["category"] and f["level"] == chosen["level"] for f in features)
    expect(main.get_by_text(f"{count} shown", exact=True)).to_be_visible()
    select("All features", chosen["id"])
    expect(main.get_by_text("1 shown", exact=True)).to_be_visible()
    expect(main.get_by_text(chosen["name"], exact=True).first).to_be_visible()
    expect_api(page, path, main.get_by_role("button", name="Refresh", exact=True).click)
    expect(main.get_by_text("1 shown", exact=True)).to_be_visible()
    select("All features", "all")
    select("All categories", "all")
    select("All levels", "all")
    expect(main.get_by_text(f"{len(features)} shown", exact=True)).to_be_visible()
    verify_read_retry(
        page, main, path, main.get_by_role("button", name="Refresh", exact=True),
        "Readiness report unavailable", "Category Readiness",
    )
    print("Maturity category, level, feature, refresh and reset passed")


def finops(page, main):
    open_data(page, "finops", "/api/finops/summary")
    expect(main.get_by_text("Monthly Cost", exact=True)).to_be_visible()
    tabs = main.get_by_role("tablist", name="FinOps")
    for slug, label, content in [
        ("overprov", "Over-Provisioned", r"No over-provisioned pods|using <30%"),
        ("orphans", "Orphan Resources", "Unused PVCs"),
        ("rightsize", "Right-Size", "Pod Savings"),
        ("spot", "Spot Candidates", "Already Spot"),
    ]:
        tab = tabs.get_by_role("tab", name=label, exact=True)
        result = expect_api(page, f"/api/finops/{slug}", tab.click).json()
        assert not result.get("error"), f"FinOps {slug} request failed"
        expect(tab).to_have_attribute("aria-selected", "true")
        expect(main).to_contain_text(re.compile(content, re.I))
    refresh = main.get_by_role("button", name="Refresh FinOps report")
    expect_api(page, "/api/finops/spot", refresh.click)
    expect(main).to_contain_text("Already Spot")
    tabs.get_by_role("tab", name="Spot Candidates", exact=True).press("Home")
    expect(main.get_by_text("Monthly Cost", exact=True)).to_be_visible()
    print("FinOps live summary, four cost tabs and keyboard navigation passed")


def backstage(page, main):
    path = "/api/backstage/catalog"
    catalog = open_data(page, "backstage", path)
    expect(main.get_by_text("Product workflows", exact=True)).to_be_visible()
    if catalog.get("entities"):
        expect(main.get_by_role("table").first).to_contain_text(catalog["entities"][0]["name"])
    else:
        expect(main).to_contain_text("No Kubernetes entities discovered")
    if catalog.get("prompt_pack"):
        expect(main).to_contain_text(catalog["prompt_pack"][0]["title"])
    expect_api(page, path, main.locator('[data-tooltip="Refresh Backstage status"]').click)
    verify_read_retry(
        page, main, path, main.get_by_role("button", name="Refresh Backstage status"),
        "Backstage catalog unavailable", "Product workflows",
    )
    link = main.get_by_role("link", name="Runbook grounding", exact=True)
    expect(link).to_have_attribute("href", "#ragknowledge")
    expect_api(page, "/api/rag/documents", link.click)
    expect(page).to_have_url(re.compile(r"#ragknowledge(?:/|$)"))
    print("Backstage live catalog, refresh and runbook navigation passed")


def rightsizing(page, main):
    path = "/api/right-sizing/summary"
    open_data(page, "rightsizing", path)
    expect(main.get_by_label("Lookback window", exact=True)).to_be_visible()

    def workload(kind, name, verdict):
        container = {
            "name": "worker",
            "cpu_verdict": {"status": verdict},
            "current": {"cpu_request": "800m", "mem_request": "256Mi"},
            "recommendation": {"samples": 97, "target": {"cpu": "300m", "memory": "192Mi"}},
            "guaranteed_patch": "fixture-guaranteed",
            "burstable_patch": "fixture-burstable",
        }
        return {"kind": kind, "name": name, "containers": [container]}

    workloads = [
        workload("Deployment", "billing-qa", "over_provisioned"),
        workload("StatefulSet", "inventory-qa", "under_provisioned"),
    ]

    def summary(route):
        params = parse_qs(urlsplit(route.request.url).query)
        route.fulfill(
            json={
                "namespaces": [{"namespace": "scope-qa", "workloads": workloads}],
                "meta": {"source": "fixture", "window": params["window"][0], "step": params["step"][0]},
            }
        )

    page.route("**/api/right-sizing/summary?*", summary)
    for label, key, value in [
        ("Lookback window", "window", "6h"),
        ("Metric step", "step", "5m"),
        ("Namespace filter", "namespace", "scope-qa"),
        ("Label scope", "only_labeled", "true"),
        ("System namespaces", "include_system", "false"),
    ]:
        option = {"only_labeled": "labeled", "include_system": "exclude"}.get(key, value)
        control = main.get_by_label(label, exact=True)
        response = expect_api(page, path, lambda: control.select_option(option))
        assert parse_qs(urlsplit(response.url).query)[key] == [value]
    rows = main.locator("tbody tr")
    expect(rows).to_have_count(2)
    kind = main.get_by_label("Workload type filter")
    kind.select_option("Deployment")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("billing-qa")
    kind.select_option("")
    main.get_by_label("Recommendation verdict filter").select_option("under_provisioned")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("inventory-qa")
    rows.click()
    expect(main.get_by_text("scope-qa/StatefulSet/inventory-qa", exact=True)).to_be_visible()
    for text in ("fixture-guaranteed", "fixture-burstable"):
        expect(main.get_by_text(text, exact=True)).to_be_visible()
    print("Rightsizing live load, query parameters, verdicts, workload filters and patch details passed")


def forecast(page, main):
    path = "/api/predictive/forecast"
    live = open_data(page, "predictiveforecast", path)
    expect(main.get_by_text("Overall Risk", exact=True)).to_be_visible()
    if not live["forecasts"]:
        expect(main).to_contain_text("No forecast samples available")
    data = {
        "overall_risk_score": 0.72,
        "trend_direction": "degrading",
        "alerts_predicted_24h": 9,
        "confidence": 0.92,
        "forecasts": [
            {"metric": "QA CPU saturation", "trend": "rising", "severity": "high", "window": "6h", "probability": 0.87},
            {"metric": "QA CPU requests", "window": "6 steps", "value": 760, "unit": "m", "probability": None},
        ],
        "recommended_actions": ["Review the QA workload budget"],
    }
    page.route("**/api/predictive/forecast", lambda route: route.fulfill(json=data))
    refresh = main.get_by_role("button", name="Refresh", exact=True)
    page.route(
        "**/api/predictive/forecast",
        lambda route: route.fulfill(status=503, json={"detail": "Forecast offline"}),
        times=1,
    )
    expect_api(page, path, refresh.click, status=503)
    expect(main.get_by_role("alert")).to_contain_text("Forecast offline")
    expect(main).not_to_contain_text("NaN")
    expect_api(page, path, refresh.click)
    expect(main.get_by_role("alert")).to_have_count(0)
    for text in ("QA CPU saturation", "87%", "760m", "Review the QA workload budget"):
        expect(main.get_by_text(text, exact=True).first).to_be_visible()
    data.clear()
    data.update({"available": False, "forecasts": [], "overall_risk_score": None, "confidence": None})
    expect_api(page, path, refresh.click)
    expect(main).to_contain_text("No forecast samples available")
    expect(main.get_by_text("Not available", exact=True)).to_have_count(4)
    expect(main).not_to_contain_text("NaN")
    print("Predictive forecast live read, refresh, probabilities and actions passed")


def anomalies(page, main):
    items = [
        {"id": 75, "pod": "qa-stalled", "severity": "critical", "metric": "cpu", "value": 94, "score": 0.87},
        {"id": 76, "pod": "qa-historical", "severity": "warning", "metric": "cpu", "resolved": True},
    ]

    def anomaly_api(route):
        url = urlsplit(route.request.url)
        active = [item for item in items if not item.get("resolved")]
        if url.path == "/api/anomalies" and route.request.method == "GET":
            active_only = parse_qs(url.query).get("active_only") == ["true"]
            route.fulfill(json={"anomalies": active if active_only else items})
        elif url.path == "/api/anomalies/summary":
            route.fulfill(json={"active_total": len(active), "total": len(items)})
        elif url.path == "/api/anomalies/75/resolve" and route.request.method == "POST":
            items[0]["resolved"] = True
            route.fulfill(json={"resolved": True})
        elif url.path == "/api/anomalies/scan" and route.request.method == "POST":
            route.fulfill(json={"source": "qa-fixture"})
        else:
            route.fallback()

    page.route(re.compile(r"/api/anomalies(?:/|\?|$)"), anomaly_api)
    check_route(page, "anomalies")
    expect(main.get_by_text("qa-stalled", exact=True)).to_be_visible()
    historical = main.get_by_text("qa-historical", exact=True)
    expect(historical).to_have_count(0)
    toggle = main.get_by_role("checkbox", name="Show active only")
    toggle.uncheck()
    expect(historical).to_be_visible()
    scan = main.get_by_role("button", name="Scan Cluster", exact=True)
    expect_api(page, "/api/anomalies/scan", scan.click, "POST")
    expect(main).to_contain_text("source: qa-fixture")
    resolve = main.get_by_role("button", name="Resolve", exact=True)
    expect_api(page, "/api/anomalies/75/resolve", resolve.click, "POST")
    expect(main.get_by_text("Resolved", exact=True)).to_have_count(2)
    toggle.check()
    expect(main.get_by_text("No anomalies detected", exact=True)).to_be_visible()
    print("Anomalies active/history filters, simulated scan, resolve and empty state passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base = parser.parse_args().base_url.rstrip("/")
    origin = urlsplit(base)
    if origin.scheme not in {"http", "https"} or origin.hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback server")
    errors = []
    writes = []

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        if (url.scheme, url.netloc) != (origin.scheme, origin.netloc):
            route.abort()
        elif req.method == "POST" and url.path == "/api/auth/login":
            route.continue_()
        elif req.method not in {"GET", "HEAD", "OPTIONS"}:
            writes.append((req.method, url.path))
            route.abort()
        else:
            route.continue_()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 1000}, service_workers="block")
        page.set_default_timeout(30000)
        page.on("pageerror", lambda error: errors.append(type(error).__name__))
        page.route("**/*", guard)
        sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        for workflow in (maturity, finops, backstage, rightsizing, forecast, anomalies):
            workflow(page, page.get_by_role("main"))
        assert not errors, f"Browser errors: {errors}"
        assert not writes, f"Unexpected writes blocked: {writes}"
        browser.close()


if __name__ == "__main__":
    main()
