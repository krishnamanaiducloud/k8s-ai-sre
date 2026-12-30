#!/usr/bin/env python3
"""Verify OpenShift operations locally without contacting an image registry or reading TLS secrets."""

import argparse
import os
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in

IMAGE = "registry.invalid/team/app:2.1.3"
SECOND_IMAGE = "registry.invalid/ops/worker:2.1.4"
CLUSTER_RESOURCES = {"persistentvolumes", "storageclasses", "volumeattachments"}


def intercept(route, origin, state):
    req = route.request
    url = urlsplit(req.url)
    if (url.scheme, url.netloc) != origin:
        return route.abort()
    path = url.path
    args = dict((k, v[0]) for k, v in parse_qs(url.query).items())
    ns = args.get("namespace", "")
    if path.startswith(("/api/k8s/", "/api/images/", "/api/certificates/", "/api/openshift/")) and req.method != "GET":
        state["blocked"].append(path)
        return route.abort()
    if path == "/api/images/filesystem":
        if args.get("image") == SECOND_IMAGE:
            return route.fulfill(json={"entries": [{"type": "file", "path": "worker.py"}]})
        if args.get("image") != IMAGE:
            return route.fulfill(json={"error": "Fixture image unavailable"})
        query = args.get("q", "")
        files = ["policy.yaml", "flags.json"] if args.get("path") == "/etc/app" else ["main.py"]
        entries = [{"type": "file", "path": f, "mode": "0644", "size": 42} for f in files if query in f]
        return route.fulfill(json={"entries": entries})
    if path == "/api/images/inventory":
        if state.get("unavailable"):
            return route.fulfill(status=503, json={"detail": "Inventory temporarily unavailable"})
        image = IMAGE if ns == state.get("scope") else SECOND_IMAGE
        return route.fulfill(
            json={
                "filesystem_available": True,
                "count": 1,
                "images": [{"image": image, "containers": 1, "namespaces": [ns]}],
            }
        )
    if path == "/api/certificates/summary":
        return route.fulfill(json={"count": 1, "counts": {"warning": 1}})
    if path == "/api/certificates/tls":
        cert = {
            "namespace": ns,
            "secret": ns + "-tls",
            "status": "warning",
            "days_remaining": state["days"],
            "ingresses": ["shop-ingress"],
        }
        return route.fulfill(json={"certificates": [cert], "counts": {"warning": 1}})
    if state.get("scope"):
        if path == "/api/k8s/resources":
            resource = args["resource"]
            state["scopes"][resource] = ns
            if resource == "routes" and not state.get("retry"):
                return route.fulfill(status=403, json={"error": "Fixture route permission denied"})
            items = (
                [] if resource == "buildconfigs" else [{"name": resource + "-qa", "namespace": ns, "status": "Ready"}]
            )
            return route.fulfill(json={"items": items})
        if path == "/api/k8s/deployments":
            return route.fulfill(
                json={"deployments": [{"name": ns + "-api", "namespace": ns, "ready": 1, "replicas": 2}]}
            )
        if path == "/api/k8s/pods":
            return route.fulfill(json={"pods": [{"name": ns + "-pod", "namespace": ns, "phase": "Pending"}]})
        if path == "/api/k8s/services":
            return route.fulfill(json={"services": [{"name": ns + "-svc", "namespace": ns, "type": "ClusterIP"}]})
    return route.fallback()


def exercise(page, state):
    main = page.get_by_role("main")
    check_route(page, "openshift")
    tabs = main.get_by_role("tablist", name="OpenShift", exact=True)

    def switch(section):
        target = tabs.locator(f'[data-section="{section}"]')
        target.click()
        expect(target).to_have_attribute("aria-selected", "true")

    selector = main.locator('select:has(option:text-is("All namespaces"))')
    selector.locator("option").nth(1).wait_for(state="attached")
    refresh = main.locator('[data-tooltip="Reload current OpenShift tab"]')
    with page.expect_response(lambda r: urlsplit(r.url).path == "/api/k8s/pods") as result:
        main.locator('select:has(option:text-is("Auto refresh off"))').select_option("0")
    assert result.value.ok
    pods = result.value.json()["pods"]
    expect(main).to_contain_text(f"degraded deployments, {len(pods)} pods")
    print("Live OpenShift overview matches Kubernetes pod inventory")

    ns = selector.locator("option").nth(1).get_attribute("value")
    assert ns
    state["scope"] = ns
    selector.select_option(ns)
    expect(main).to_contain_text("1 degraded deployments, 1 pods")
    expect(main.get_by_text(ns + "-pod", exact=True)).to_be_visible()
    switch("workloads")
    expect(main).to_contain_text("daemonsets-qa")
    expect(main).to_contain_text("1 not running")
    switch("network")
    expect(main).to_contain_text("Fixture route permission denied")
    expect(main).to_contain_text(ns + "-svc")
    state["retry"] = True
    refresh.click()
    expect(main.get_by_text("routes-qa", exact=True)).to_be_visible()
    expect(main).not_to_contain_text("Fixture route permission denied")
    switch("storage")
    for resource in CLUSTER_RESOURCES | {"persistentvolumeclaims"}:
        expect(main.get_by_text(resource + "-qa", exact=True)).to_be_visible()
    switch("platform")
    expect(main).to_contain_text("No OpenShift BuildConfigs found.")
    expect(main).to_contain_text("clusterserviceversions-qa")
    assert len(state["scopes"]) == 17
    for resource, scope in state["scopes"].items():
        assert scope == ("" if resource in CLUSTER_RESOURCES else ns), resource
    print("OpenShift namespace and cluster scope, workload alerts, network retry, storage and operators passed")

    switch("certificates")
    row = main.get_by_role("row").filter(has_text=ns + "-tls")
    expect(row).to_contain_text("7d")
    expect(row).to_contain_text("shop-ingress")
    state["days"] = 3
    main.get_by_role("button", name="Reload", exact=True).click()
    expect(row).to_contain_text("3d")
    state["days"] = 2
    refresh.click()
    expect(row).to_contain_text("2d")
    switch("images")
    expect(main.get_by_text("main.py", exact=True)).to_be_visible()
    images = main.locator('select:has(option[value="__custom__"])')
    selector.select_option(index=2)
    expect(images).to_have_value(SECOND_IMAGE)
    expect(main.get_by_text("worker.py", exact=True)).to_be_visible()
    expect(main).not_to_contain_text("main.py")
    state["unavailable"] = True
    refresh.click()
    expect(main).to_contain_text("Inventory temporarily unavailable")
    expect(images).to_have_value("")
    expect(main).not_to_contain_text("worker.py")
    state["unavailable"] = False
    main.get_by_role("button", name="Refresh image inventory").click()
    expect(main.get_by_text("worker.py", exact=True)).to_be_visible()
    selector.select_option(ns)
    expect(images).to_have_value(IMAGE)
    expect(main.get_by_text("main.py", exact=True)).to_be_visible()
    main.get_by_placeholder("path", exact=True).fill("/etc/app")
    expect(main).to_contain_text("flags.json")
    query = main.get_by_placeholder("find", exact=True)
    query.fill("policy")
    expect(main).to_contain_text("policy.yaml")
    expect(main).not_to_contain_text("flags.json")
    query.fill("missing")
    expect(main).to_contain_text("No files returned.")
    main.locator('select:has(option[value="__custom__"])').select_option("__custom__")
    browse = main.get_by_role("button", name="Browse", exact=True)
    expect(browse).to_be_disabled()
    main.get_by_placeholder("image", exact=True).fill("registry.invalid/other:1.2.3")
    browse.click()
    expect(main).to_contain_text("Fixture image unavailable")
    expect(main).not_to_contain_text("No files returned.")
    print("Isolated certificate refresh, image path, filtering, empty and custom image failure passed")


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
    state = {"blocked": [], "scopes": {}, "days": 7}
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(service_workers="block")
        page.set_default_timeout(30000)
        expect.set_options(timeout=30000)
        errors = []
        page.on("pageerror", lambda err: errors.append(err.name))
        page.route("**/*", lambda route: intercept(route, (url.scheme, url.netloc), state))
        try:
            sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        except Exception:
            raise RuntimeError("Local sign-in failed") from None
        exercise(page, state)
        assert not errors and not state["blocked"], (errors, state["blocked"])
        browser.close()


if __name__ == "__main__":
    main()
