#!/usr/bin/env python3
"""Browser regressions with all security reads, scans and downloads confined to fixtures."""

import argparse
import json
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


IMAGE = "fixture.invalid/cart:1.2.3"
OTHER = "fixture.invalid/worker:1.2.4"
STAMP = "2026-12-18T00:00:00Z"


def fixtures():
    inventory = {
        "ts": STAMP,
        "inventory_only": True,
        "total_images": 2,
        "scanned_images": 2,
        "images": [
            {"image": IMAGE, "namespaces": ["alpha"], "eol": {"matched": False}, "risk": "medium"},
            {"image": OTHER, "namespaces": ["beta"], "eol": {"matched": True, "eol": True}, "risk": "high"},
        ],
    }
    full = {
        **inventory,
        "inventory_only": False,
        "vuln_checks": 1,
        "signature_checks": 1,
        "sbom_checks": 1,
        "total_components": 17,
        "images": [
            {
                **inventory["images"][0],
                "vulns": {"scanned": True, "total": 0},
                "cosign": {"checked": True, "signed": True, "method": "cosign-tree"},
                "sbom": {"available": True, "source": "syft", "total_components": 17, "top_licenses": ["MIT"]},
            },
            inventory["images"][1],
        ],
    }
    pods = [
        {"namespace": "alpha", "name": "cart-44", "images": [IMAGE], "risk": "high"},
        {"namespace": "beta", "name": "worker-45", "images": [OTHER], "risk": "high"},
    ]
    network = {
        "ts": STAMP,
        "total_pods": 2,
        "covered_pods": 0,
        "uncovered_pods": 2,
        "coverage_pct": 0,
        "inventory_only": True,
        "uncovered": pods,
        "topology": {"edges": [{"from": "alpha", "to": "beta", "direction": "egress", "ports": "TCP/8080"}]},
    }
    cross = {
        **pods[0],
        "combined_risk": "high",
        "cve_high": 6,
        "cve_critical": 0,
        "top_cves": [{"id": f"QA-{i}", "severity": "HIGH", "package": "libcart", "fixed": "2.3.4"} for i in range(6)],
    }
    return {
        "/api/security/settings": {"trivy_available": True, "insecure": False},
        "/api/security/scanners": {"scanners": {"grype": {"name": "Fixture Grype", "configured": True}}},
        "/api/images/inventory": {"images": [{"image": IMAGE}, {"image": OTHER}]},
        "/api/supply-chain/summary": {"scanned": False},
        "/api/supply-chain/inventory": inventory,
        "/api/supply-chain/analyze": full,
        "/api/netpol/summary": {"scanned": False},
        "/api/netpol/inventory": network,
        "/api/netpol/analyze": {**network, "inventory_only": False, "cve_crossref": [cross], "cve_at_risk_count": 1},
    }


def exercise(page, data, failures):
    main = page.get_by_role("main")

    def button(name):
        return main.get_by_role("button", name=name, exact=True)

    def tab(name):
        main.get_by_role("tab", name=name, exact=True).click()

    check_route(page, "security")
    image = main.get_by_label("Image to scan")
    image.select_option(IMAGE)
    scan = "/api/security/scan"
    data[scan] = {"image": IMAGE, "summary": {"total": 0}, "by_severity": {"HIGH": [{"package": "qa-lib"}]}}
    button("Scan").click()
    expect(main.get_by_role("alert")).to_contain_text("conflicts")
    expect(main).not_to_contain_text("No vulnerabilities found")
    data[scan]["summary"] = {"total": 1, "high": 1}
    button("Scan").click()
    expect(main.get_by_text("qa-lib", exact=True)).to_be_visible()
    button("High (1)").click()
    expect(main.get_by_text("qa-lib", exact=True)).to_have_count(0)
    button("High (1)").click()
    failures.add(scan + "/download")
    button("JSON").click()
    expect(main.get_by_role("alert")).to_contain_text("Download failed")
    failures.clear()
    button("SBOM").click()
    expect(button("JSON")).to_have_count(0)
    data[scan] = {
        "image": IMAGE,
        "total_components": 2,
        "components": [{"name": "qs", "licenses": ["MIT"]}, {"name": "qs-extra", "licenses": ["MIT-0"]}],
    }
    button("Generate SBOM").click()
    selector = main.get_by_label("Component or license")
    for value in ("MIT", "qs"):
        selector.select_option(value)
        expect(main.locator("tbody tr")).to_have_count(1)
        expect(main.get_by_role("cell", name="qs", exact=True)).to_be_visible()
    with page.expect_download() as download:
        button("JSON").click()
    payload = json.loads(download.value.path().read_text())
    assert payload == {"image": IMAGE, "mode": "sbom", "format": "json"}
    button("CVE Scan").click()
    expect(button("Scan")).to_be_visible()
    expect(selector).to_have_count(0)
    expect(button("JSON")).to_have_count(0)
    button("SBOM").click()
    button("Generate SBOM").click()
    expect(selector).to_be_visible()
    image.select_option(OTHER)
    expect(button("JSON")).to_have_count(0)
    main.get_by_role("button", name=re.compile("Third-Party Scanner Integrations")).click()
    button("Fixture Grype").click()
    data["/api/security/scanners/grype/scan"] = {"image": OTHER, "summary": {"total": 0}, "by_severity": {}}
    button("Scan with Fixture Grype").click()
    expect(button("JSON")).to_have_count(1)
    image.select_option(IMAGE)
    expect(button("JSON")).to_have_count(0)
    print("Security report integrity, CVE details, SBOM filters, download and image changes passed")

    check_route(page, "supplychain")
    expect(main).to_contain_text("Inventory only")
    tab("All Images")
    main.get_by_label("Filter supply chain images").fill("alpha")
    expect(main.locator("tbody tr")).to_have_count(1)
    expect(main.locator("tbody")).to_contain_text("Unknown")
    expect(main.locator("tbody")).to_contain_text("Not scanned")
    button("Analyze").click()
    expect(main.locator("tbody")).to_contain_text("Unverified signature")
    expect(main.get_by_role("cell", name="0", exact=True)).to_be_visible()
    tab("EOL Images")
    expect(main.locator("tbody")).to_contain_text("Not scanned")
    tab("SBOM")
    expect(main).to_contain_text("17 components")
    failures.add("/api/supply-chain/summary")
    button("Refresh data").click()
    expect(main.get_by_role("alert")).to_contain_text("previous snapshot")
    expect(main).to_contain_text("17 components")
    failures.clear()
    print("Supply chain inventory, filters, partial checks, EOL, SBOM and failed refresh passed")

    check_route(page, "netpol")
    expect(main).to_contain_text("Network coverage only")
    tab("Exposed Pods")
    filter_box = main.get_by_label("Filter exposed pods")
    filter_box.fill("cart:")
    expect(main.locator("tbody tr")).to_have_count(1)
    expect(main.locator("tbody")).to_contain_text("cart-44")
    filter_box.fill("missing")
    expect(main).to_contain_text("No exposed pods match this filter")
    tab("Topology")
    expect(main).to_contain_text("TCP/8080")
    tab("CVE Cross-Ref")
    expect(main).to_contain_text("CVE checks have not run")
    button("Analyze").click()
    expect(main.get_by_text("QA-5", exact=True)).to_be_visible()
    data["/api/netpol/inventory"] = {"ts": STAMP, "total_pods": 0, "uncovered": [], "inventory_only": True}
    button("Refresh data").click()
    expect(main).to_contain_text("No pods assessed")
    expect(main).not_to_contain_text("QA-5")
    tab("Overview")
    expect(main).to_contain_text("No pods assessed")
    print("Network exposure filtering, topology edges, CVE details and absent coverage passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base = parser.parse_args().base_url.rstrip("/")
    origin = urlsplit(base)
    if origin.scheme not in {"http", "https"} or origin.hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback server")
    data, failures, errors = fixtures(), set(), []

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        path = url.path
        if (url.scheme, url.netloc) != (origin.scheme, origin.netloc):
            route.abort()
        elif path in failures:
            route.fulfill(status=503, json={"detail": "Fixture unavailable"})
        elif path == "/api/security/scan/download":
            route.fulfill(json=req.post_data_json, headers={"Content-Disposition": 'attachment; filename="fixture.json"'})
        elif path in data:
            route.fulfill(json=data[path])
        elif path.startswith(("/api/security/", "/api/netpol/", "/api/supply-chain/")):
            errors.append(path)
            route.abort()
        elif req.method in {"GET", "HEAD", "OPTIONS"} or (req.method == "POST" and path == "/api/auth/login"):
            route.continue_()
        else:
            errors.append(path)
            route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1500, "height": 1000}, service_workers="block")
        page.set_default_timeout(20000)
        page.on("pageerror", lambda error: errors.append(type(error).__name__))
        page.route("**/*", guard)
        sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
        exercise(page, data, failures)
        assert not errors, f"Unexpected browser errors or blocked calls: {errors}"
        browser.close()


if __name__ == "__main__":
    main()
