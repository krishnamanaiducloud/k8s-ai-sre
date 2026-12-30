#!/usr/bin/env python3
"""Exercise local operations screens with isolated responses for every operation."""

import argparse
import os
import re
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in


class Fixtures:
    """Allow one exact operation at a time. Never forward an operation to the server."""

    def __init__(self, page, base):
        self.page = page
        self.origin = urlsplit(base)[:2]
        self.pending = None
        self.errors = []
        self.reads = {
            "/api/k8s/namespaces": {"namespaces": [{"name": "default"}, {"name": "qa-orders"}]},
            "/api/chaos/summary": {"enabled": True, "experiment_types": ["pod-kill", "cpu-stress"]},
            "/api/chaos/experiments": {"experiments": []},
            "/api/remediation/config": {"enabled": True, "dry_run": True, "circuit_open": False, "max_per_hour": 5},
            "/api/remediation/log": {"log": []},
            "/api/drift/summary": {"baseline_configured": False, "cadence_min": 30},
            "/api/drift/history": {"drifts": []},
            "/api/mesh/summary": {"scanned": True, "mesh_type": "istio", "mtls_mode": "STRICT"},
            "/api/mesh/report": {"ts": "2026-12-21T12:00:00Z", "findings": []},
        }
        page.on("pageerror", lambda err: self.errors.append(str(err)[:180]))
        page.route("**/*", self.handle)

    def handle(self, route):
        req = route.request
        url = urlsplit(req.url)
        path = url.path
        if url[:2] != self.origin:
            route.abort()
            return
        if req.method == "GET":
            if path == "/api/k8s/deployments":
                ns = parse_qs(url.query).get("namespace", [""])[0]
                name = {"default": "default-web", "qa-orders": "orders-api"}.get(ns)
                rows = [{"name": name, "ready": 2, "replicas": 2}] if name else []
                route.fulfill(json={"deployments": rows})
            elif path == "/api/k8s/pods":
                route.fulfill(json={"pods": [{"name": "orders-pod", "phase": "Running"}]})
            elif path in self.reads:
                route.fulfill(json=self.reads[path])
            elif path.startswith(("/api/chaos/", "/api/remediation/", "/api/drift/", "/api/mesh/")):
                self.errors.append(("Unexpected read", path))
                route.fulfill(status=404, json={"error": "Unexpected fixture read"})
            else:
                route.continue_()
            return
        if req.method == "POST" and path == "/api/auth/login":
            route.continue_()
            return
        if req.method == "POST" and self.pending and path == self.pending[0] and not url.query:
            _, expected, reply = self.pending
            self.pending = None
            if req.post_data_json == expected:
                route.fulfill(json=reply)
                return
        self.errors.append(("Blocked unexpected operation or payload", req.method, path))
        route.fulfill(status=409, json={"error": "Operation blocked by browser fixture"})

    def submit(self, path, control, payload, reply):
        self.pending = (path, payload, reply)
        expect_api(self.page, path, control.click, "POST")
        assert self.pending is None and not self.errors, self.errors


def button(main, name):
    return main.get_by_role("button", name=name, exact=True)


def option(main, value):
    return main.locator(f'select:has(option[value="{value}"])')


def chaos(page, main, fx):
    check_route(page, "chaos")
    main.get_by_role("tab", name="Run Experiment").click()
    dry = button(main, "Dry Run")
    expect(main.get_by_role("checkbox", name="Dry Run")).to_be_checked()
    expect(dry).to_be_disabled()
    option(main, "cpu-stress").select_option("cpu-stress")
    option(main, "qa-orders").select_option("qa-orders")
    target = option(main, "orders-api")
    target.select_option("orders-api")
    expect(target.locator('option[value="default-web"]')).to_have_count(0)
    params = {"namespace": "qa-orders", "deployment": "orders-api"}
    prediction = {"predicted_affected_services": ["qa-checkout"], "predicted_affected_pods": 2, "risk_level": "low"}
    fx.submit("/api/chaos/predict", button(main, "Predict Blast Radius"), params, prediction)
    expect(main).to_contain_text("qa-checkout")
    option(main, "qa-orders").select_option("default")
    expect(dry).to_be_disabled()
    expect(button(main, "Predict Blast Radius")).to_be_disabled()
    expect(main).not_to_contain_text("qa-checkout")
    expect(option(main, "default-web")).to_have_value("")
    option(main, "qa-orders").select_option("qa-orders")
    target.select_option("orders-api")
    payload = {"type": "cpu-stress", "params": {**params, "duration_sec": 30}, "dry_run": True}
    experiment = {**payload, "status": "dry_run_complete", "id": "qa-chaos-1", "risk": "low"}
    fx.reads["/api/chaos/experiments"]["experiments"] = [experiment]
    fx.submit("/api/chaos/run", dry, payload, experiment)
    main.get_by_role("tab", name=re.compile(r"History \(1\)")).click()
    expect(main).to_contain_text("qa-orders/orders-api")
    expect(main).to_contain_text("dry_run_complete")
    main.get_by_role("tab", name="Resilience Score").click()
    option(main, "qa-orders").select_option("qa-orders")
    fx.submit(
        "/api/chaos/resilience",
        button(main, "Check Resilience"),
        {"namespace": "qa-orders"},
        {"score": 67, "level": "medium", "findings": ["Add a disruption budget for orders-api"]},
    )
    expect(main).to_contain_text("Add a disruption budget for orders-api")
    option(main, "qa-orders").select_option("default")
    expect(main).not_to_contain_text("Add a disruption budget for orders-api")
    print("PASS Chaos namespace, target, prediction, dry-run history and resilience fixtures")


def remediation(page, main, fx):
    check_route(page, "remediation")
    execute = button(main, "Execute (Dry Run)")
    expect(execute).to_be_disabled()
    action = option(main, "scale_deployment")
    action.select_option("scale_deployment")
    option(main, "qa-orders").select_option("qa-orders")
    option(main, "orders-api").select_option("orders-api")
    replicas = main.get_by_placeholder("Replicas")
    for invalid in ("", "-1", "51", "1.5"):
        replicas.fill(invalid)
        expect(execute).to_be_disabled()
        expect(main.get_by_role("alert")).to_contain_text("0 to 50")
    replicas.fill("0")
    payload = {
        "action": "scale_deployment",
        "namespace": "qa-orders",
        "target": "orders-api",
        "triggered_by": "manual",
        "params": {"replicas": 0},
    }
    reply = {**payload, "success": True, "dry_run": True, "id": "qa-scale", "output": "Preview orders-api count 0"}
    fx.reads["/api/remediation/log"]["log"] = [reply]
    fx.submit("/api/remediation/execute", execute, payload, reply)
    expect(main).to_contain_text("Preview orders-api count 0")
    expect(main).to_contain_text("[dry-run]")
    action.select_option("kill_pod")
    expect(execute).to_be_disabled()
    expect(main.get_by_placeholder("Replicas")).to_have_count(0)
    option(main, "orders-pod").select_option("orders-pod")
    expect(execute).to_be_enabled()
    option(main, "qa-orders").select_option("default")
    expect(execute).to_be_disabled()
    action.select_option("restart_deployment")
    option(main, "default-web").select_option("default-web")
    expect(execute).to_be_enabled()
    fx.reads["/api/remediation/config"]["enabled"] = False
    main.get_by_text("Auto-Remediation", exact=True).locator("../..").get_by_role("button").click()
    expect(main).to_contain_text("Remediation disabled")
    expect(execute).to_be_disabled()
    print("PASS Remediation dry-run payload, log, target type and namespace reset fixtures")


def drift(page, main, fx):
    check_route(page, "drift")
    expect(main).to_contain_text("No Baseline Configured")
    fx.submit("/api/drift/snapshot", button(main, "Snapshot"), {}, {"ok": True})
    fx.reads["/api/drift/summary"].update(baseline_configured=True, baseline_source="qa-baseline")
    fx.submit("/api/drift/baseline/snapshot", button(main, "Set Baseline"), {}, {"ok": True})
    expect(main).to_contain_text("qa-baseline")
    expect(main).not_to_contain_text("No Baseline Configured")
    item = {
        "resource": "Deployment",
        "item_key": "orders-api",
        "namespace": "qa-orders",
        "drift_type": "modified",
        "status": "new",
        "audit_user": "qa-reviewer",
    }
    resolved = {**item, "item_key": "orders-worker", "drift_type": "resolved", "status": "resolved"}
    compare = button(main, "Compare")
    fx.submit("/api/drift/compare", compare, {}, {"drifts": [item], "resolved": [resolved]})
    for key in ("orders-api", "orders-worker"):
        expect(main.get_by_role("row").filter(has_text=key)).to_contain_text("qa-reviewer")
    fx.submit("/api/drift/compare", compare, {}, {"drifts": [], "resolved": []})
    expect(main).to_contain_text("No drift detected")
    expect(main).not_to_contain_text("orders-worker")
    print("PASS Drift snapshot, baseline, modified and resolved rows and clean comparison fixtures")


def mesh(page, main, fx):
    check_route(page, "mesh")
    main.get_by_role("tab", name="Config Generator").click()
    main.get_by_text("VirtualService", exact=True).click()
    option(main, "qa-orders").select_option("qa-orders")
    main.get_by_placeholder("my-resource").fill("orders-routing")
    main.get_by_placeholder("my-service").fill("orders-api")
    main.get_by_placeholder("10s").fill("7s")
    payload = {
        "config_type": "virtual_service",
        "namespace": "qa-orders",
        "name": "orders-routing",
        "version": "v1",
        "params": {"hosts": ["orders-api"], "timeout": "7s"},
    }
    yaml = (
        "apiVersion: networking.istio.io/v1\nkind: VirtualService\nmetadata:\n"
        "  name: orders-routing\n  namespace: qa-orders\nspec:\n  hosts: [orders-api]\n"
        "  http:\n  - timeout: 7s\n    route:\n    - destination:\n        host: orders-api\n"
    )
    fx.submit("/api/mesh/generate", button(main, "Generate YAML"), payload, {"yaml": yaml})
    expect(main.locator("pre").filter(has_text="orders-routing")).to_contain_text("timeout: 7s")
    with page.expect_download() as pending:
        button(main, "Download").click()
    assert pending.value.path().read_text(encoding="utf-8") == yaml
    main.get_by_placeholder("my-resource").fill("orders-next")
    expect(button(main, "Download")).to_have_count(0)
    expect(main.locator("pre").filter(has_text="orders-routing")).to_have_count(0)
    payload["name"] = "orders-next"
    refreshed = {"yaml": yaml.replace("orders-routing", "orders-next")}
    fx.submit("/api/mesh/generate", button(main, "Generate YAML"), payload, refreshed)
    expect(main.locator("pre").filter(has_text="orders-next")).to_be_visible()
    option(main, "qa-orders").select_option("default")
    expect(button(main, "Download")).to_have_count(0)
    main.get_by_text("DestinationRule", exact=True).click()
    expect(button(main, "Download")).to_have_count(0)
    expect(main.get_by_placeholder("my-service")).to_have_value("")
    print("PASS Service Mesh form, generated VirtualService YAML, download and template reset fixtures")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a local loopback HTTP(S) origin")
    page.set_default_timeout(15000)
    fx = Fixtures(page, base)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    for check in (chaos, remediation, drift, mesh):
        check(page, main, fx)
        expect(main).not_to_contain_text("Something went wrong")
        assert not fx.errors, fx.errors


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
