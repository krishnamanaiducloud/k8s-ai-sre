#!/usr/bin/env python3
"""Check local Kubernetes inventory flows. Simulate every release or fleet action."""

import argparse
import os
import re
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in

IMAGE = "localhost:5443/team/api:2.4.1"


def fixtures(route, origin, state):
    req = route.request
    url = urlsplit(req.url)
    path = url.path
    query = parse_qs(url.query)
    if (url.scheme, url.netloc) != origin:
        return route.abort()
    if path == "/api/k8s/resources" and query.get("search") == ["qa-simulated-denial"]:
        return route.fulfill(status=503, json={"error": "Fixture resource denial"})
    if path == "/api/nodes/list" and "nodes" in state:
        return route.fulfill(json=state["nodes"])
    if path == "/api/helm/releases" and state.get("helm"):
        releases = [
            {"namespace": "qa", "name": name, "status": "deployed", "chart": "demo-1.2.3"}
            for name in ("alpha", "bravo")
        ]
        return route.fulfill(json={"source": "helm", "releases": releases, "write_enabled": False})
    if path == "/api/helm/release" and state.get("helm"):
        return route.fulfill(json={"history": [{"revision": 2, "status": "deployed"}], "manifest": "fixture-manifest"})
    if path == "/api/helm/action":
        state["actions"].append(req.post_data_json)
        return route.fulfill(json={"ok": True, "stdout": "Validated Helm preview"})
    if path.startswith("/api/multi-cluster/"):
        endpoint = path.rsplit("/", 1)[1]
        if endpoint == "summary":
            return route.fulfill(json={"scanned": False, "clusters": []})
        if endpoint == "report":
            state["cold_report"] = True
            return route.fulfill(json={"error": "Unexpected cold report"})
        if endpoint == "analyze":
            return route.fulfill(
                json={
                    "ts": "2026-12-18T12:34:56Z",
                    "cluster_count": 1,
                    "clusters": [],
                    "total_nodes": 1,
                    "total_pods": 2,
                    "reachable": 1,
                    "avg_risk_score": 20,
                }
            )
        if endpoint == "search-image":
            q = query.get("q", [""])[0]
            if q == "qa-failure":
                return route.fulfill(status=503, json={"error": "Fixture image failure"})
            results = [{"cluster": "qa-cluster", "image": IMAGE, "risk_score": 12}] if q == IMAGE else []
            return route.fulfill(json={"results": results})
        if endpoint == "install-manifest":
            return route.fulfill(json={"error": "Fixture manifest rejected"})
    if path.startswith(("/api/helm/", "/api/multi-cluster/", "/api/k8s/", "/api/nodes/")) and req.method != "GET":
        state["blocked"].append(path)
        return route.abort()
    return route.continue_()


def resources(page, main):
    check_route(page, "resourcebrowser")
    first = main.locator("tbody button").first
    expect(first).to_be_visible()
    name = first.inner_text()
    namespace = first.locator("xpath=ancestor::tr").locator("td").nth(1).inner_text()
    expect_api(page, "/api/k8s/resource", first.click)
    expect(main.get_by_text("Pod / " + name, exact=True)).to_be_visible()
    expect(main.get_by_text("Manifest", exact=True)).to_be_visible()
    ns = main.get_by_label("Resource namespace")
    ns.select_option(namespace)
    search = main.get_by_label("Search resources")
    with page.expect_response(
        lambda r: (
            urlsplit(r.url).path == "/api/k8s/resources" and parse_qs(urlsplit(r.url).query).get("search") == [name]
        )
    ):
        search.fill(name)
    expect(main.locator("tbody button")).to_have_count(1)
    expect(first).to_have_text(name)
    expect(main).to_contain_text("Select a resource.")
    search.fill("qa-not-a-real-pod-zz")
    expect(main).to_contain_text("No resources found.")
    search.fill("qa-simulated-denial")
    expect(main.get_by_role("alert")).to_contain_text("Fixture resource denial")
    expect(main).not_to_contain_text("No resources found.")
    search.fill("")
    main.get_by_label("Resource kind", exact=True).select_option("nodes")
    expect(ns).to_be_disabled()
    expect(main.locator("tbody td").first).to_have_text("Node")
    print("Resource search, detail, empty, error and cluster scope passed")


def nodes(page, main, state):
    check_route(page, "nodes")
    picker = main.get_by_label("Select node", exact=True)
    picker.locator("option").nth(1).wait_for(state="attached")
    picker.select_option(index=1)
    tab = main.get_by_role("tablist", name="Node details").locator('[data-section="pods"]')
    tab.click()
    ns = main.get_by_label("Filter pods by namespace")
    ns_value = ns.select_option(index=1)[0]
    pod = main.get_by_label("Filter pods by name", exact=True)
    pod_value = pod.select_option(index=1)[0]
    assert pod_value.startswith(ns_value + "/")
    main.get_by_label("Sort node pods").select_option("restarts")
    rows = main.locator("tbody tr")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text([pod_value.split("/")[1]])
    with page.expect_response(lambda r: urlsplit(r.url).path.startswith("/api/nodes/") and not r.url.endswith("/list")):
        main.get_by_label("Refresh node details").click()
    expect(tab).to_have_attribute("aria-selected", "true")
    expect(ns).to_have_value(ns_value)
    expect(pod).to_have_value(pod_value)
    expect(main.get_by_label("Sort node pods")).to_have_value("restarts")
    main.get_by_label("Back to nodes").click()
    state["nodes"] = {"error": "Fixture node list unavailable"}
    main.get_by_label("Refresh nodes").click()
    expect(main.get_by_role("alert")).to_contain_text("Fixture node list unavailable")
    state["nodes"] = {"nodes": [], "ready": 0, "total": 0, "not_ready": 0}
    main.get_by_label("Refresh nodes").click()
    expect(main).to_contain_text("No nodes found.")
    del state["nodes"]
    print("Node pod filters, sorting, detail refresh and list recovery passed")


def helm(page, main, state):
    check_route(page, "helm")
    release = main.locator("button[aria-pressed]").first
    release.click()
    expect(release).to_have_attribute("aria-pressed", "true")
    if main.get_by_text("read-only", exact=True).count():
        expect(main).to_contain_text("Workload readiness")
        expect(main).to_contain_text(re.compile(r"\d+/\d+ ready"))
    search = main.get_by_label("Filter Helm releases")
    search.fill("qa-unknown-release-zz")
    expect(main).to_contain_text("No matching releases.")
    expect(main).to_contain_text("Select a release to inspect it.")
    search.fill("")
    state["helm"] = True
    main.get_by_role("button", name="Refresh", exact=True).click()
    main.get_by_role("button", name="qa/alpha").click()
    expect(main).to_contain_text("fixture-manifest")
    dry_run = main.get_by_role("checkbox", name="Dry-run")
    expect(dry_run).to_be_checked()
    expect(dry_run).to_be_disabled()
    run = main.get_by_role("button", name="Run", exact=True)
    main.get_by_label("Helm revision").fill("bad")
    run.click()
    expect(main.get_by_role("alert")).to_contain_text("Revision must be a positive integer")
    action = main.get_by_label("Helm action")
    action.select_option("upgrade")
    run.click()
    expect(main.get_by_role("alert")).to_contain_text("Enter a chart to upgrade.")
    main.get_by_label("Helm chart").fill("demo/chart")
    run.click()
    expect(main).to_contain_text("Validated Helm preview")
    (payload,) = state["actions"]
    assert payload["dry_run"] is True and payload["release"] == "alpha" and payload["chart"] == "demo/chart"
    main.get_by_role("button", name="qa/bravo").click()
    expect(action).to_have_value("rollback")
    expect(main).not_to_contain_text("Validated Helm preview")
    print("Helm browsing, filtering, validation and isolated dry-run passed")


def fleet(page, main, state):
    check_route(page, "multicluster")
    main.get_by_role("tab", name="Image Search", exact=True).click()
    image = main.get_by_label("Search cluster images")
    for query, expected in [
        (IMAGE, "qa-cluster"),
        ("no-match", "No clusters found running images matching"),
        ("qa-failure", "Fixture image failure"),
    ]:
        image.fill(query)
        image.press("Enter")
        expect(main).to_contain_text(expected)
    expect(main).not_to_contain_text("No clusters found running images matching")
    image.fill("")
    expect(main).not_to_contain_text("Fixture image failure")
    main.get_by_role("tab", name="Connect Cluster", exact=True).click()
    name = main.get_by_label("Cluster name", exact=True)
    connect = main.get_by_role("button", name="Connect Cluster", exact=True)
    name.fill("   ")
    expect(connect).to_be_disabled()
    name.fill("qa-test")
    connect.click()
    expect(main).to_contain_text("Paste the kubeconfig YAML")
    main.get_by_role("button", name="In-cluster Agent", exact=True).click()
    main.get_by_role("button", name="Generate Install Manifest", exact=True).click()
    expect(main).to_contain_text("Fixture manifest rejected")
    assert not state.get("cold_report")
    print("Fleet cold start, image search and isolated connection validation passed")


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
        parser.error("Supply a loopback HTTP(S) origin only")
    state = {"actions": [], "blocked": []}
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(service_workers="block")
        page.set_default_timeout(25000)
        expect.set_options(timeout=20000)
        errors = []
        page.on("pageerror", lambda err: errors.append(err.name))
        page.route("**/*", lambda route: fixtures(route, (url.scheme, url.netloc), state))
        try:
            sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        except Exception:
            raise RuntimeError("Local sign-in failed. Check the disposable instance and its admin token.") from None
        content = page.get_by_role("main")
        resources(page, content)
        nodes(page, content, state)
        helm(page, content, state)
        fleet(page, content, state)
        assert not errors and not state["blocked"], (errors, state["blocked"])
        browser.close()


if __name__ == "__main__":
    main()
