"""Check live node detail tabs, URL restoration and phone navigation in Chromium."""

import argparse
import os
from urllib.parse import urlsplit

from browser_regression import check_route, sign_in
from playwright.sync_api import expect, sync_playwright


def check(page, base):
    assert urlsplit(base).hostname in {"localhost", "127.0.0.1", "::1"}
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)[:200]))
    page.on("response", lambda res: errors.append(res.status) if res.status >= 500 else None)
    page.set_default_timeout(30000)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    check_route(page, "nodes")
    picker = main.locator('select:has(option:text-is("Select node..."))')
    picker.select_option(index=1)
    group = main.get_by_role("tablist", name="Node details")
    tabs = group.get_by_role("tab")
    expect(tabs).to_have_count(5, timeout=30000)
    for button in tabs.all():
        button.click()
        expect(button).to_have_attribute("aria-selected", "true")
        expect(main).not_to_contain_text("Something went wrong")
    print("Live node overview, pods, conditions, labels and events passed")
    for path, name, section in [
        ("capacity/forecast/scaling/recommendations", "Scaling", "recommendations"),
        ("incidents/executor/history", "Runbook executor", "history"),
        ("dashboard/executive/risk", "Executive dashboard", "risk"),
    ]:
        check_route(page, "nodes")
        check_route(page, path)
        selected = main.get_by_role("tablist", name=name, exact=True).locator(f'[data-section="{section}"]')
        expect(selected).to_have_attribute("aria-selected", "true", timeout=45000)
        print("Direct navigation passed", path)
    page.set_viewport_size({"width": 390, "height": 844})
    group = main.get_by_role("tablist", name="Executive dashboard", exact=True)
    tabs = group.get_by_role("tab")
    tabs.last.click()
    expect(tabs.last).to_have_attribute("aria-selected", "true")
    tabs.last.press("Home")
    expect(tabs.first).to_be_focused()
    tabs.first.press("ArrowLeft")
    expect(tabs.last).to_be_focused()
    expect(tabs.last).to_have_attribute("aria-selected", "true")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors, errors
    print("Mobile tab scrolling, keyboard Home and wraparound passed without page overflow")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            check(browser.new_page(viewport={"width": 1440, "height": 900}), args.base_url.rstrip("/"))
        finally:
            browser.close()
