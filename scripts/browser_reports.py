"""Follow the cold-start empty states through to a populated report for each feature."""

from argparse import ArgumentParser
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in

REPORTS = {
    "cluster-audit": ("clusteraudit", "scan"),
    "capacity": ("capacity", "analyze"),
    "compliance": ("compliance", "scan"),
    "incidents": ("incidents", "analyze"),
    "multi-cluster": ("multicluster", "analyze"),
    "rbac": ("rbac", "analyze"),
    "resources": ("capacity/rightsize", "analyze"),
}
CORRELATION = ("timeline", "correlations", "entity-graph", "signals", "rca")


def verify(page, base):
    assert urlsplit(base).hostname in {"localhost", "127.0.0.1", "::1"}
    page.set_default_timeout(45000)
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)[:160]))
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    # Correlation does not generate these reports. Visit each owning page and
    # wait for its first analysis or its saved report before navigating away.
    for name, (route, action) in REPORTS.items():
        paths = {f"/api/{name}/report", f"/api/{name}/{action}"}
        with page.expect_response(lambda res, paths=paths: urlsplit(res.url).path in paths, timeout=150000) as pending:
            check_route(page, route)
        result = pending.value
        assert result.status == 200, (name, result.status)
        body = result.json()
        assert body and not body.get("error"), name
        if name == "cluster-audit":
            assert body.get("ts")
            expect(main.get_by_text("Score", exact=True).locator("..")).to_contain_text(
                re.compile(r"\d"), timeout=30000
            )
        expect(main.get_by_role("alert")).to_have_count(0)
        print("Report ready", name, result.request.method)
    check_route(page, "correlation")
    run = main.get_by_role("button", name="Run Correlation", exact=True)
    with page.expect_response(lambda res: urlsplit(res.url).path == "/api/correlation/run", timeout=150000) as pending:
        run.click()
    response = pending.value
    assert response.status == 200 and not response.json().get("error"), response.status
    expect(run).to_be_enabled(timeout=30000)
    print("Live correlation completed")
    group = main.get_by_role("tablist", name="Correlation", exact=True)
    for section in group.get_by_role("tab").all():
        section.click()
        expect(section).to_have_attribute("aria-selected", "true")
        expect(main).not_to_contain_text("Something went wrong")
    headers = {"Authorization": "Bearer " + os.environ["BROWSER_ADMIN_TOKEN"]}
    endpoints = [f"/api/{key}/report" for key in REPORTS] + [f"/api/correlation/{key}" for key in CORRELATION]
    for endpoint in endpoints:
        response = page.request.get(base + endpoint, headers=headers)
        assert response.status == 200, (endpoint, response.status)
        body = response.json()
        assert not isinstance(body, dict) or not body.get("error"), endpoint
        print("PASS", endpoint, response.status)
    assert not errors, errors
    print("All 12 reports available after analysis")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            verify(browser.new_page(viewport={"width": 1440, "height": 960}), args.base_url.rstrip("/"))
        finally:
            browser.close()
