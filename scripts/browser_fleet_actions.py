#!/usr/bin/env python3
"""Loopback-only fleet and access review tests. Every operation is simulated."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_operations import Fixtures, button
from browser_regression import check_route, expect_api, sign_in


FLEET = "/api/multi-cluster/"
RBAC = "/api/rbac/"
TIMESTAMP = "2026-12-19T00:00:00Z"
IDENTITIES = ["ServiceAccount:qa/collector", "User:qa-reviewer"]


class FleetFixtures(Fixtures):
    change = None

    def handle(self, route):
        req = route.request
        url = urlsplit(req.url)
        if url[:2] == self.origin and url.path.startswith((FLEET, RBAC, "/api/rbac-attack/")):
            if req.method == "GET" and url.path not in self.reads:
                self.errors.append(("Unexpected read", url.path))
                route.fulfill(status=404, json={"error": "Unexpected read"})
                return
            if self.change and not url.query and (req.method, url.path) == self.change[:2]:
                _, _, payload, reply = self.change
                self.change = None
                if req.post_data_json == payload:
                    route.fulfill(json=reply)
                    return
        super().handle(route)

    def modify(self, method, endpoint, control, payload, reply):
        self.change = (method, FLEET + endpoint, payload, reply)
        expect_api(self.page, FLEET + endpoint, control.click, method)
        assert self.change is None and not self.errors, self.errors


def tab(main, name):
    main.get_by_role("tab", name=name, exact=True).click()


def fleet(page, main, fx, base):
    cluster = {"name": "QA East", "context": "east", "tenant": "blue", "region": "us",
               "environment": "staging", "reachable": True}
    tenant = dict(cluster, isolation_score=90, ns_quota_coverage=100, ns_limits_coverage=80,
                  ns_netpol_coverage=90, total_user_ns=2, crd_count=5)
    fx.reads.update({
        FLEET + "summary": {"scanned": True, "ts": TIMESTAMP, "clusters": [], "cluster_count": 1},
        FLEET + "report": {"ts": TIMESTAMP, "clusters": []},
        FLEET + "tenant-summary": {"scanned": True, "clusters": [tenant], "avg_isolation_score": 90},
        FLEET + "tenant-detail": {"context": "east", "namespaces": []},
        FLEET + "registered": {"clusters": [cluster]},
        FLEET + "tenants": {"tenants": []},
        FLEET + "contexts": {"contexts": []},
        FLEET + "providers": {"providers": []},
    })
    check_route(page, "multicluster")
    tab(main, "Tenant Isolation")
    response = expect_api(page, FLEET + "tenant-detail", button(main, "Details").click)
    assert urlsplit(response.url).query == "context=east"
    expect(main).to_contain_text("east — Detail")
    fx.reads[FLEET + "tenant-summary"] = {"error": "Tenant inventory unavailable"}
    button(main, "Refresh cluster inventory").click()
    expect(main.get_by_role("alert")).to_contain_text("Tenant inventory unavailable")
    expect(main).not_to_contain_text("east — Detail")
    expect(button(main, "Details")).to_have_count(0)
    tab(main, "Connect Cluster")
    edit = button(main, "Edit east")
    expect(edit).to_be_enabled()
    fx.reads[FLEET + "registered"] = {"error": "Registry unavailable"}
    refresh = button(main, "Refresh registrations")
    refresh.click()
    expect(main.get_by_role("alert")).to_contain_text("Registry unavailable")
    expect(main).not_to_contain_text("No clusters registered")
    expect(edit).to_have_count(0)
    fx.reads[FLEET + "registered"] = {"clusters": [cluster]}
    refresh.click()
    edit.click()
    main.get_by_label("Registered region").fill("europe")
    update = {"context": "east", "tenant": "blue", "region": "europe", "environment": "staging"}
    save = button(main, "Save east")
    fx.modify("PUT", "update", save, update, {"error": "Update rejected"})
    expect(main.get_by_role("alert")).to_contain_text("Update rejected")
    expect(main.get_by_label("Registered region")).to_have_value("europe")
    cluster.update(update)
    fx.modify("PUT", "update", save, update, {"updated": True})
    expect(main.get_by_text("europe", exact=True)).to_be_visible()
    expect(main.get_by_role("alert")).to_have_count(0)
    remove = button(main, "Remove east")
    page.once("dialog", lambda dialog: dialog.dismiss())
    remove.click()
    page.once("dialog", lambda dialog: dialog.accept())
    fx.modify("DELETE", "remove", remove, {"context": "east"}, {"error": "Removal rejected"})
    expect(main.get_by_role("alert")).to_contain_text("Removal rejected")
    expect(edit).to_be_enabled()
    refresh.click()
    expect(edit).to_be_enabled()
    button(main, "In-cluster Agent").click()
    main.get_by_label("Cluster name", exact=True).fill("  qa-west  ")
    interval = main.get_by_label("Collection interval in seconds")
    interval.fill("0")
    generate = button(main, "Generate Install Manifest")
    generate.click()
    expect(main).to_contain_text("Collection interval must be a positive whole number.")
    interval.fill("90")
    image = main.get_by_placeholder(re.compile(r"k8s-ai-remote-agent:")).input_value()
    payload = {"cluster_name": "qa-west", "central_url": base, "tenant": "", "region": "",
               "namespace": "ai-sre", "environment": "production", "collect_interval": 90,
               "image": image, "agent_token": ""}
    yaml = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: qa-west\n"
    fx.submit(FLEET + "install-manifest", generate, payload,
              {"cluster_name": "qa-west", "manifest": yaml, "central_url": base, "agent_token": "fixture-only"})
    download = button(main, "Download")
    with page.expect_download() as pending:
        download.click()
    assert pending.value.suggested_filename == "remote-agent-qa-west.yaml"
    assert pending.value.path().read_text(encoding="utf-8") == yaml
    interval.fill("91")
    expect(download).to_have_count(0)
    expect(main).not_to_contain_text("fixture-only")
    print("PASS tenant and registry recovery, confirmed cluster edits, manifest validation and download")


def rbac(page, main, fx):
    fx.reads.update({
        RBAC + "summary": {"ts": TIMESTAMP, "scanned": True, "total_identities": 2},
        RBAC + "report": {"ts": TIMESTAMP, "identities": [
            {"identity": name, "risk": "low", "kind": name.split(":")[0]} for name in IDENTITIES
        ], "crds": []},
        RBAC + "roles": {"error": "Roles unavailable"},
        RBAC + "bindings": {"bindings": []},
        RBAC + "crds": {"error": "Definitions unavailable"},
    })
    check_route(page, "rbac")
    tab(main, "Roles & Bindings")
    expect(main.get_by_role("alert")).to_contain_text("Roles unavailable")
    expect(main).not_to_contain_text("Roles (0)")
    fx.reads[RBAC + "roles"] = {"roles": [{"name": "qa-source-reader", "kind": "Role"}]}
    button(main, "Retry details").click()
    expect(main).to_contain_text("qa-source-reader")
    tab(main, "CRDs")
    expect(main.get_by_role("alert")).to_contain_text("Definitions unavailable")
    fx.reads[RBAC + "crds"] = {"count": 1, "crds": [{"kind": "FleetWidget", "group": "qa.invalid"}]}
    button(main, "Retry details").click()
    expect(main).to_contain_text("FleetWidget")
    tab(main, "All Identities")
    main.get_by_text(IDENTITIES[0], exact=True).click()
    target = main.get_by_label("Simulation identity")
    expect(target).to_have_value(IDENTITIES[0])
    simulate = button(main, "Simulate")
    fx.submit(RBAC + "blast-radius", simulate, {"identity": IDENTITIES[0]},
              {"found": True, "identity": IDENTITIES[0], "risk": "low", "reasons": ["First simulation"]})
    expect(main).to_contain_text("First simulation")
    target.select_option(IDENTITIES[1])
    expect(main).not_to_contain_text("First simulation")
    fx.submit(RBAC + "blast-radius", simulate, {"identity": IDENTITIES[1]}, {"error": "Simulation rejected"})
    expect(main.get_by_role("alert")).to_contain_text("Simulation rejected")
    button(main, "Refresh data").click()
    expect(target).to_have_value("")
    expect(simulate).to_be_disabled()
    expect(main.get_by_role("alert")).to_have_count(0)
    print("PASS RBAC details recovery, real identity keys, simulation and stale selection reset")


def viewer(page, main, fx, base):
    fx.reads["/api/auth/me"] = {
        "auth_enabled": True, "authenticated": True,
        "user": {"subject": "qa-viewer", "roles": ["viewer"], "permissions": ["security:read", "gitops:read"]},
    }
    fx.reads[FLEET + "tenant-summary"] = {"scanned": False}
    # A hash-only navigation would retain the previous user's AuthContext.
    page.goto(base + "/ui?fixture=viewer#multicluster")
    tab(main, "Tenant Isolation")
    expect(button(main, "Analyze Isolation")).to_be_disabled()
    tab(main, "Connect Cluster")
    expect(button(main, "Edit east")).to_be_disabled()
    main.get_by_label("Cluster name", exact=True).fill("viewer-test")
    button(main, "In-cluster Agent").click()
    expect(button(main, "Generate Install Manifest")).to_be_disabled()
    fx.reads[RBAC + "summary"] = {"scanned": False}
    check_route(page, "rbac")
    expect(button(main, "Run RBAC Analysis")).to_be_disabled()
    expect(main).to_contain_text("Read-only access")
    fx.reads["/api/rbac-attack/summary"] = {"scanned": False}
    tab(main, "Attack Paths")
    expect(main.get_by_role("tablist", name="Attack paths", exact=True)).to_be_visible()
    expect(button(main, "Run Analysis")).to_be_disabled()
    expect(main.get_by_role("tab", name="Findings", exact=True)).to_be_visible()
    fx.reads["/api/compliance/posture"] = {"scanned": False}
    fx.reads["/api/cluster-audit/summary"] = {"scanned": False}
    for path, action in (("compliance", "Run Scan"), ("clusteraudit", "Scan"),
                         ("supplychain", "Analyze"), ("netpol", "Analyze")):
        check_route(page, path)
        expect(button(main, action)).to_be_disabled()
    print("PASS viewer restrictions on registration, enrollment, RBAC and automatic analysis")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a loopback HTTP(S) origin")
    page.set_default_timeout(15000)
    fx = FleetFixtures(page, base)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    # Exclude the persistent forecast strip, which has its own Details action.
    main = page.locator("main > div:last-child")
    fleet(page, main, fx, base)
    rbac(page, main, fx)
    viewer(page, main, fx, base)
    expect(main).not_to_contain_text("Something went wrong")
    assert not fx.errors and not fx.change and not fx.pending, fx.errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 950}, service_workers="block")
            run(page, args.base_url.rstrip("/"))
        finally:
            browser.close()
