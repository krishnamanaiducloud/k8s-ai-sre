#!/usr/bin/env python3
"""Check an authenticated local deployment with Advanced and Labs enabled, without internet access."""

import argparse
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import ROUTES, check_route, sign_in

# Require route-specific content inside the page, independent of the global
# predictive strip, navigation labels and the URL fragment.
PAGE_TITLES = {
    "dashboard": "Dashboards",
    "incidents": "Incident Correlation & Runbooks",
    "nodes": "Nodes",
    "resourcebrowser": "Resource Browser",
    "topology": "Service Topology",
    "logs": "Log Analytics",
    "traces": "Distributed Tracing",
    "eventstream": "Real-time Event Stream",
    "synthetic": "Synthetic Monitoring",
    "mesh": "Service Mesh Intelligence",
    "chat": "SRE Assistant",
    "correlation": "Correlation Engine",
    "insights": "Insights",
    "anomalies": "Anomaly Detection",
    "reactivemode": "Reactive Mode",
    "predictiveforecast": "Predictive Forecast",
    "remediation": "Auto-Remediation",
    "gitops": "GitOps Reconciliation",
    "drift": "Drift Detection",
    "maintenance": "Maintenance Windows",
    "helm": "Helm Releases",
    "security": "Container Security",
    "rbac": "RBAC & Identity",
    "compliance": "Compliance & Policy",
    "netpol": "Network Policy",
    "supplychain": "Supply Chain & SBOM",
    "clusteraudit": "Cluster Audit",
    "finops": "FinOps",
    "rightsizing": "Resource Right-Sizing",
    "capacity": "Capacity Planning",
    "openshift": "OpenShift Operations",
    "multicluster": "Multi-Cluster Federation",
    "backstage": "Backstage",
    "mcpstatus": "MCP Server Status",
    "ragknowledge": "RAG Knowledge Base",
    "maturity": "Maturity & Readiness",
    "enterprise": "Enterprise Agent",
    "terraform_factory": "Terraform Factory",
    "pipeline_factory": "Pipeline Factory",
    "blueprint": "Platform Blueprint Studio",
    "chaos": "AI Chaos Engineering",
    "visualizations": "Visualization Studio",
    "dockerfile": "Dockerfile Generator",
}

GROUPS = {
    "traces": "Traces",
    "topology": "Topology",
    "visualizations": "Visualizations",
    "blueprint": "Blueprint",
    "supplychain": "Supply chain",
    "netpol": "Network policy",
    "dashboard": "Dashboard",
    "dashboard/executive": "Executive dashboard",
    "capacity": "Capacity",
    "capacity/forecast": "Forecast",
    "capacity/forecast/scaling": "Scaling",
    "capacity/rightsize": "VPA",
    "incidents": "Incidents",
    "incidents/executor": "Runbook executor",
    "rbac": "Access review",
    "rbac/attackpaths": "Attack paths",
    "compliance": "Compliance",
    "compliance/policyengine": "Policies",
    "finops": "FinOps",
    "openshift": "OpenShift",
    "gitops": "GitOps",
    "chaos": "Chaos",
    "mesh": "Service mesh",
    "multicluster": "Clusters",
    "correlation": "Correlation",
    "drift": "Drift",
    "enterprise": "Enterprise",
}
BOUNDARY = re.compile(r"Something went wrong|Route not found|Access denied|Minified React error")


def exercise_group(page, path, name, *, navigate=True):
    if navigate:
        check_route(page, path)
    group = page.get_by_role("tablist", name=name, exact=True)
    expect(group).to_be_visible(timeout=20000)
    sections = group.get_by_role("tab").evaluate_all("tabs => tabs.map(t => t.dataset.section)")
    assert len(set(sections)) == len(sections) and all(sections), sections
    for section in sections:
        tab = group.locator(f'[data-section="{section}"]')
        expect(tab).to_have_accessible_name(re.compile(r"\S"))
        tab.click()
        expect(tab).to_have_attribute("aria-selected", "true")
        expect(page).to_have_url(re.compile(rf"#{re.escape(path)}/{re.escape(section)}(?:/|$)"))
        page.wait_for_timeout(250)
        expect(page.get_by_role("main")).not_to_contain_text(BOUNDARY)
        expect(group.locator('[aria-selected="true"]')).to_have_count(1)
        expect(tab).to_be_in_viewport()
        expect(page.locator("main > div:last-child")).not_to_contain_text(
            re.compile(r"\[object Object\]|\bNaN(?:%|\b)|\bundefined (?:items|pods|nodes)\b")
        )
    return sections


def pending_reconciliation(page):
    """History and settings stay usable before any reconciliation report exists."""
    check_route(page, "dashboard")
    main = page.get_by_role("main")
    held = []
    routes = {
        "**/api/gitops-reconcile/summary": lambda route: route.fulfill(json={"scanned": False}),
        "**/api/gitops-reconcile/analyze": lambda route: held.append(route),
        "**/api/gitops/status": lambda route: route.fulfill(json={"available": True}),
        "**/api/gitops/applications": lambda route: route.fulfill(json={"applications": []}),
        "**/api/gitops/deployments?*": lambda route: route.fulfill(json={"deployments": []}),
    }
    for pattern, handler in routes.items():
        page.route(pattern, handler)
    try:
        with page.expect_request("**/api/gitops-reconcile/analyze"):
            check_route(page, "gitops/overview")
        tabs = main.get_by_role("tablist", name="GitOps", exact=True)
        expect(tabs.get_by_role("tab")).to_have_count(8)
        tabs.locator('[data-section="history"]').click()
        expect(main).to_contain_text("Deployment History")
        tabs.locator('[data-section="config"]').click()
        expect(main).to_contain_text("ARGOCD_URL")
        tabs.locator('[data-section="overview"]').click()
        expect(main).to_contain_text("Loading reconciliation analysis")
        assert len(held) == 1
        held.pop().fulfill(json={"error": "Reconciliation test unavailable"})
        expect(main.get_by_role("alert")).to_contain_text("Reconciliation test unavailable")
        expect(main.get_by_role("button", name="Analyze", exact=True)).to_be_enabled()
        print("GitOps tabs accessible during pending analysis and after an analysis failure")
    finally:
        for request in held:
            request.abort()
        for pattern, handler in routes.items():
            page.unroute(pattern, handler)


def exercise_workflows(page, result):
    main = page.get_by_role("main")
    check_route(page, "helm")
    search = main.get_by_role("textbox", name="Filter Helm releases")
    first = main.locator("button[aria-pressed]").first
    expect(main).not_to_contain_text("Loading releases…", timeout=20000)
    expect(first).to_be_visible()
    search.fill("no-such-release-qa-777")
    expect(main).to_contain_text("No matching releases.")
    search.clear()
    first.click()
    expect(first).to_have_attribute("aria-pressed", "true")
    expect(main).to_contain_text("Workload readiness")
    expect(main).to_contain_text(re.compile(r"\d+/\d+ ready"))
    result["helm"] = True
    print("Read-only Helm inventory and filtering passed")
    check_route(page, "ragknowledge")
    query = main.get_by_placeholder("Search symptoms, objects, tools, or errors")
    expect(main).to_contain_text("Keyword search is ready")
    query.fill("CrashLoopBackOff")
    query.press("Enter")
    expect(main).to_contain_text("Keyword matches from bundled guides only.")
    expect(main).to_contain_text("Troubleshooting CrashLoopBackOff")
    query.fill("unknownword60318")
    query.press("Enter")
    expect(main).to_contain_text("No matching documents found")
    result["keyword"] = True
    print("Offline runbook search and no-match handling passed")
    check_route(page, "dockerfile")
    main.get_by_role("button", name="Generate Dockerfile", exact=True).click()
    files = exercise_group(page, "dockerfile", "Generated files", navigate=False)
    result["sections"]["Generated files"] = files
    print("Dockerfile generation and", len(files), "generated sections passed")


def history(page):
    check_route(page, "dashboard")
    group = page.get_by_role("tablist", name="Dashboard", exact=True)
    tabs = group.get_by_role("tab")
    tabs.first.focus()
    tabs.first.press("End")
    expect(tabs.last).to_be_focused()
    expect(tabs.last).to_have_attribute("aria-selected", "true")
    last = page.url
    tabs.last.press("ArrowRight")
    expect(tabs.first).to_be_focused()
    expect(tabs.first).to_have_attribute("aria-selected", "true")
    first = page.url
    assert first != last
    page.go_back()
    expect(page).to_have_url(last)
    expect(tabs.last).to_have_attribute("aria-selected", "true")
    page.go_forward()
    expect(page).to_have_url(first)
    expect(tabs.first).to_have_attribute("aria-selected", "true")


def run(browser, base, output, groups_only=False):
    origin = urlsplit(base)
    if origin.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Only run the feature audit against a disposable local deployment")
    page = browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block")
    page.set_default_timeout(20000)
    result = {"pages": [], "sections": {}, "errors": [], "responses": [], "assets": []}

    def intercept(route):
        url = urlsplit(route.request.url)
        if url.netloc != origin.netloc or url.scheme != origin.scheme:
            result["errors"].append(["external", url.hostname, url.path])
            route.abort()
        else:
            route.continue_()

    def response(res):
        path = urlsplit(res.url).path
        if path.startswith("/static/vendor/"):
            result["assets"].append(path)
        if res.status >= 400:
            row = [res.status, path, urlsplit(page.url).fragment]
            result["responses"].append(row)
            result["errors"].append(row)

    page.route("**/*", intercept)
    page.on("response", response)
    page.on("pageerror", lambda error: result["errors"].append(["JavaScript", str(error)[:240]]))
    try:
        sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        assert result["assets"], "Expected self-hosted browser scripts"
        if not groups_only:
            nav = page.locator(".sidebar-desktop").get_by_role("combobox", name="Select navigation page")
            pages = nav.locator("option").evaluate_all("options => options.map(o => o.value)")
            assert set(pages) == set(PAGE_TITLES), set(pages) ^ set(PAGE_TITLES)
            for path in pages + [route for route in ROUTES if "/" in route]:
                check_route(page, path)
                panel = page.locator("main > div:last-child")
                expect(panel).to_contain_text(PAGE_TITLES[path.split("/")[0]], timeout=20000)
                page.wait_for_timeout(550)
                expect(page.get_by_role("main")).not_to_contain_text(BOUNDARY)
                assert panel.evaluate("el => el.clientWidth > 0 && el.clientHeight > 0"), path
                result["pages"].append(path)
            print("Checked", len(result["pages"]), "routes", flush=True)
        for path, name in GROUPS.items():
            try:
                ids = exercise_group(page, path, name)
                result["sections"][name] = ids
                print(name, len(ids), ids, flush=True)
            except Exception as exc:
                result["errors"].append([name, str(exc)[:400]])
                print("FAILED", name, page.url, str(exc)[:240], flush=True)
        exercise_workflows(page, result)
        pending_reconciliation(page)
        result["gitops_pending"] = True
        history(page)
        result["history"] = True
        page.wait_for_timeout(900)
    finally:
        output.write_text(json.dumps(result, indent=2))
        page.close()
    print(sum(map(len, result["sections"].values())), "section tabs checked")
    assert not result["errors"], result["errors"][:8]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    parser.add_argument("--output", type=Path, default=Path("browser-features.json"))
    parser.add_argument("--groups-only", action="store_true")
    args = parser.parse_args()
    origin = urlsplit(args.base_url)
    if origin.scheme not in {"http", "https"} or origin.hostname not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("Use a local test deployment")
    with sync_playwright() as pw:
        chromium = pw.chromium.launch()
        try:
            run(chromium, args.base_url.rstrip("/"), args.output, args.groups_only)
        finally:
            chromium.close()
