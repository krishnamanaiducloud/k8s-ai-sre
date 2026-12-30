"""Verify access checks and session changes against a disposable authenticated release."""

import argparse
import os
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def sign_in_on_form(page, login, token):
    login.fill(token)
    page.get_by_role("button", name="Sign in", exact=True).click()
    # Wait for the session check before asserting permissions. A Playwright
    # snapshot of a pending sign-in could include the value of the token field.
    try:
        page.get_by_role("button", name="Sign out").wait_for(timeout=30000)
    except Exception:
        raise AssertionError("Sign-in did not complete on the local release") from None


def exercise(context, base):
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    checks = []
    workspace = []
    failures = [(503, {"error": "Temporary failure"}), (200, {}), (200, {"auth_enabled": False})]
    failures.extend([
        (200, {"auth_enabled": True, "authenticated": True, "user": {}}),
        (200, {"auth_enabled": True, "authenticated": True, "user": {"roles": [], "permissions": "read"}}),
    ])
    invalid_count = len(failures)

    def api(route):
        path = urlsplit(route.request.url).path
        if path == "/api/auth/me":
            checks.append(path)
            if failures:
                status, body = failures.pop(0)
                return route.fulfill(status=status, json=body)
        elif path != "/api/auth/login":
            workspace.append(path)
        route.continue_()

    page.route("**/api/**", api)
    page.goto(base + "/ui#dashboard")
    login = page.get_by_label("Bearer or API token", exact=True)
    for attempt in range(invalid_count):
        expect(page.get_by_role("alert")).to_contain_text("Unable to verify access")
        expect(page.get_by_role("main")).to_have_count(0)
        expect(page.get_by_text("Auth Off", exact=True)).to_have_count(0)
        assert len(checks) == attempt + 1 and not workspace
        page.get_by_role("button", name="Retry access check").click()
    expect(login).to_be_visible()
    assert len(checks) == invalid_count + 1 and not workspace
    print("PASS failed and incomplete identity checks, workspace isolation and explicit retry")

    sign_in_on_form(page, login, os.environ["BROWSER_ADMIN_TOKEN"])
    assert len(checks) == invalid_count + 2, "Expected one access check after login"
    other = context.new_page()
    other.on("pageerror", lambda exc: errors.append(str(exc)))
    other.goto(base + "/ui#chat")
    expect(other.get_by_role("button", name="Sign out")).to_be_visible(timeout=30000)

    # A limited response must not replay a write or erase a valid session.
    writes = []

    def limited(route):
        if route.request.method == "POST":
            writes.append(1)
            return route.fulfill(status=429, headers={"Retry-After": "2"}, json={"error": "Busy"})
        route.continue_()

    page.route("**/api/reactive/toggle", limited)
    page.evaluate("location.hash='reactivemode'")
    toggle = page.get_by_role("main").get_by_role("button", name="DISABLED", exact=True)
    expect(toggle).to_be_enabled()
    toggle.click()
    notice = page.get_by_role("status").filter(has_text="Request limit reached")
    expect(notice).to_contain_text("2 seconds")
    expect(notice).to_have_count(0, timeout=10000)
    assert len(writes) == 1
    expect(toggle).to_be_enabled()
    print("PASS rate limit feedback without replaying changes")

    page.get_by_role("button", name="Sign out").click()
    expect(login).to_be_visible()
    expect(other.get_by_label("Bearer or API token")).to_be_visible()
    expect(other.get_by_role("main")).to_have_count(0)
    sign_in_on_form(page, login, os.environ["BROWSER_VIEWER_TOKEN"])
    expect(toggle).to_be_disabled()
    expect(other.get_by_role("button", name="Sign out")).to_be_visible()
    other.evaluate("location.hash='reactivemode'")
    expect(other.get_by_role("main").get_by_role("button", name="DISABLED", exact=True)).to_be_disabled()
    other.get_by_role("button", name="Sign out").click()
    expect(login).to_be_visible()
    assert not errors, errors[:2]
    print("PASS sign-out, identity switch and viewer permissions across tabs")

    # Hold the first tab's successful response until another tab has signed
    # in. A stale response must not switch either tab back to that account.
    pending = []
    page.route("**/api/auth/login", lambda route: pending.append(route))
    login.fill(os.environ["BROWSER_ADMIN_TOKEN"])
    with page.expect_request("**/api/auth/login"):
        page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("button", name="Signing in...")).to_be_disabled()
    sign_in_on_form(other, other.get_by_label("Bearer or API token"), os.environ["BROWSER_VIEWER_TOKEN"])
    expect(toggle).to_be_disabled()
    assert len(pending) == 1
    with page.expect_response("**/api/auth/login") as delayed:
        pending[0].continue_()
    assert delayed.value.ok
    delayed.value.finished()
    # Let the fetch continuation and storage event run in both tabs.
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
    for tab in (page, other):
        expect(tab.get_by_role("main").get_by_role("button", name="DISABLED", exact=True)).to_be_disabled()
    print("PASS late sign-in cannot replace the newer viewer session")
    other.get_by_role("button", name="Sign out").click()
    expect(login).to_be_visible()
    page.unroute("**/api/auth/login")

    # Browsers may allow reading site data but refuse a write when full.
    page.evaluate("""() => {
        const write = Storage.prototype.setItem;
        Storage.prototype.setItem = function(key, value) {
            if (key === 'sre_auth_session_token') throw new DOMException('Storage full', 'QuotaExceededError');
            return write.call(this, key, value);
        };
    }""")
    login.fill(os.environ["BROWSER_VIEWER_TOKEN"])
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("alert")).to_contain_text("browser storage")
    assert not login.input_value()
    expect(page.get_by_role("main")).to_have_count(0)
    assert not errors, errors[:2]
    print("PASS unavailable browser storage gives a recovery message without opening the workspace")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    if urlsplit(args.base_url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable server on loopback")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            exercise(browser.new_context(service_workers="block"), args.base_url.rstrip("/"))
        finally:
            browser.close()
