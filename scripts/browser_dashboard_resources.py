#!/usr/bin/env python3
"""Check Dashboard pending-resource links in a disposable, authenticated local deployment."""

import argparse
import os
import re
from urllib.parse import parse_qsl, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import sign_in


CLAIMS = "persistentvolumeclaims"
KINDS = {"pods": "Pod", CLAIMS: "PersistentVolumeClaim"}


def exercise(page, base, live_claim=None):
    errors, lists, details = [], [], []
    count = 0
    fail = None

    def guard(route):
        nonlocal fail
        req = route.request
        url = urlsplit(req.url)
        login = req.method == "POST" and url.path == "/api/auth/login"
        if url[:2] != urlsplit(base)[:2] or (req.method != "GET" and not login):
            errors.append("Blocked a non-local or write request")
            return route.abort()
        if not count:
            return route.continue_()
        query = dict(parse_qsl(url.query))
        if url.path == "/api/cluster/stats":
            return route.fulfill(json={
                "pods": {"by_status": {"Pending": count}, "total": count + 1},
                "storage": {"pvc_by_status": {"Pending": count}},
                "nodes": {"total": 1},
            })
        if url.path == "/api/k8s/resource-kinds":
            return route.fulfill(json={"kinds": [
                {"name": resource, "kind": kind, "namespaced": True} for resource, kind in KINDS.items()
            ]})
        if url.path not in {"/api/k8s/resource", "/api/k8s/resources"}:
            return route.continue_()
        resource = query["resource"]
        listing = url.path == "/api/k8s/resources"
        (lists if listing else details).append(query)
        if fail == ("list" if listing else "detail"):
            message = f"Simulated {fail} failure"
            fail = None
            return route.fulfill(status=503, json={"error": message})
        summary = {"kind": KINDS[resource], "namespace": "qa"}
        if not listing:
            name = query["name"]
            return route.fulfill(json={
                "found": True, "summary": {**summary, "name": name}, "yaml": f"metadata:\n  name: {name}",
            })
        items = [{**summary, "name": f"{resource}-{i}", "status": "Pending"} for i in range(count)]
        if not query.get("status"):
            items.append({**summary, "name": f"{resource}-ready", "status": "Running" if resource == "pods" else "Bound"})
        return route.fulfill(json={"items": items, "total": len(items)})

    page.route("**/*", guard)
    page.on("pageerror", lambda exc: errors.append("Browser script exception"))
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    kind = main.get_by_label("Resource kind", exact=True)
    chip = main.get_by_role("button", name="Clear Pending status filter")
    refresh = main.get_by_role("button", name="Refresh resources")
    rows = main.locator("tbody button")
    picker = page.locator(".sidebar-desktop").get_by_label("Select navigation page")

    if live_claim:
        namespace, name = live_claim.split("/")
        main.get_by_role("link", name=re.compile(r"^\d+ PVCs? Pending")).click(timeout=30000)
        expect(kind).to_have_value(CLAIMS)
        expect(chip).to_be_visible()
        row = main.get_by_role("row").filter(has=page.get_by_text(namespace, exact=True)).filter(
            has=page.get_by_role("button", name=name, exact=True)
        )
        expect(row).to_contain_text("Pending", timeout=30000)
        row.get_by_role("button", name=name, exact=True).click()
        expect(main.get_by_text(f"PersistentVolumeClaim / {name}", exact=True)).to_be_visible(timeout=30000)
        expect(main.get_by_text("Manifest", exact=True)).to_be_visible()
        print("PASS live Dashboard claim, namespace, pending state and manifest", live_claim)

    def verify(resource, pending):
        expect(kind).to_have_value(resource)
        expect(chip).to_have_count(int(pending))
        expect(rows).to_have_count(count if pending else count + 1)
        expect(rows.first).to_have_text(f"{resource}-0")
        assert lists[-1]["resource"] == resource
        assert lists[-1].get("status") == ("Pending" if pending else None)
        if not pending:
            expect(rows.last).to_have_text(f"{resource}-ready")
        assert not errors, errors

    def refresh_changed_inventory(resource):
        # Hold the new inventory while the user clicks where the previous row
        # used to be. A stale click must not restore a removed item's manifest.
        old = rows.first
        old.scroll_into_view_if_needed()
        box = old.bounding_box()
        assert box
        before = len(details)
        held = []
        page.route("**/api/k8s/resources?*", lambda route: held.append(route), times=1)
        with page.expect_request(lambda req: urlsplit(req.url).path == "/api/k8s/resources"):
            refresh.click()
        expect(main).to_contain_text("Loading resources")
        page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        assert len(held) == 1
        replacement = {"name": resource + "-replacement", "namespace": "qa", "kind": KINDS[resource], "status": "Pending"}
        held[0].fulfill(json={"items": [replacement], "total": 1})
        expect(rows).to_have_count(1)
        expect(rows.first).to_have_text(replacement["name"])
        assert len(details) == before, "A stale resource row was still interactive during refresh"
        expect(main.get_by_text("Select a resource.", exact=True)).to_be_visible()
        expect(main.get_by_text("Manifest", exact=True)).to_have_count(0)
        rows.first.click()
        expect(main.locator("pre")).to_contain_text("name: " + replacement["name"])
        print("PASS refresh invalidated the previous row and manifest for", resource)

    for count in (1, 2):
        for resource, noun in (("pods", "Pod"), (CLAIMS, "PVC")):
            if picker.input_value() == "dashboard":
                main.get_by_role("button", name="Refresh cluster dashboard").click()
            else:
                picker.select_option("dashboard")
            label = f"{count} {noun}{'s' if count > 1 else ''} Pending"
            link = main.get_by_role("link", name=re.compile("^" + label))
            target = f"#resourcebrowser/{resource}/Pending"
            expect(link).to_have_attribute("href", target)
            link.click()
            expect(page).to_have_url(base + "/ui" + target)
            verify(resource, True)
            if count == 1:
                name = f"{resource}-0"
                fail = "detail"
                rows.first.click()
                expect(main.get_by_role("alert")).to_have_text("Simulated detail failure")
                rows.first.click()
                expect(main.get_by_text(f"{KINDS[resource]} / {name}", exact=True)).to_be_visible()
                expect(main.locator("pre")).to_contain_text("name: " + name)
                assert details[-1] == {"name": name, "namespace": "qa", "resource": resource}
                fail = "list"
                refresh.click()
                expect(main.get_by_role("alert")).to_have_text("Simulated list failure")
                expect(rows).to_have_count(0)
                expect(main.get_by_text("Manifest", exact=True)).to_have_count(0)
                expect(main).not_to_contain_text("No resources found.")
                refresh.click()
                verify(resource, True)
                expect(main.get_by_role("alert")).to_have_count(0)
                refresh_changed_inventory(resource)
            chip.click()
            verify(resource, False)
            page.go_back()
            verify(resource, True)
            page.go_forward()
            verify(resource, False)
            page.go_back()
            verify(resource, True)
            other = CLAIMS if resource == "pods" else "pods"
            kind.select_option(other)
            verify(other, False)
            expect(page).to_have_url(base + "/ui#resourcebrowser")
            print("PASS", label, "click, filter, clear, history and kind change")
    print("PASS pending resource list and detail failure recovery for pods and claims")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    parser.add_argument("--live-claim", default=os.environ.get("BROWSER_PENDING_CLAIM"), metavar="NAMESPACE/NAME")
    args = parser.parse_args()
    base_url = args.base_url.rstrip("/")
    if not re.fullmatch(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?", base_url):
        parser.error("Use a disposable loopback server")
    if args.live_claim and not re.fullmatch(r"[a-z0-9-]+/[a-z0-9.-]+", args.live_claim):
        parser.error("Specify a test claim as NAMESPACE/NAME")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            exercise(browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block"),
                     base_url, args.live_claim)
        finally:
            browser.close()
