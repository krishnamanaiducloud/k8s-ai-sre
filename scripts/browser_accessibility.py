#!/usr/bin/env python3
"""Check keyboard navigation in the desktop rail, mobile drawer and nested palette."""

import argparse
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import sign_in


def desktop_rail(page):
    sidebar = page.locator(".sidebar-desktop")
    links = sidebar.get_by_role("menuitem")
    picker = sidebar.get_by_label("Select navigation page")
    expect(picker).to_have_value("dashboard")
    options = picker.locator("option")
    labels = options.all_text_contents()
    assert len(labels) > 1 and all(labels), "Expected named navigation destinations"
    expect(links).to_have_count(len(labels))

    # A group collapsed in the wide sidebar must not remove links from the rail.
    group = sidebar.get_by_role("group").filter(has=page.locator('[aria-current="page"]'))
    header = group.locator(".nav-group-header")
    # The current link vanishes with its group, so use the group's stable name after collapse.
    name = group.get_attribute("aria-label")
    assert name
    header.press("Enter")
    header = sidebar.get_by_role("group", name=name, exact=True).locator(".nav-group-header")
    expect(header).to_have_attribute("aria-expanded", "false")
    expect(sidebar.locator('[aria-current="page"]')).to_have_count(0)
    page.keyboard.press("Control+b")
    expect(sidebar.get_by_label("Expand sidebar")).to_be_visible()
    expect(links).to_have_count(len(labels))
    expect(sidebar.locator('[aria-current="page"]')).to_have_count(1)
    for link, label in zip(links.all(), labels, strict=True):
        expect(link).to_have_accessible_name(label.strip())

    page.keyboard.press("Control+b")
    expect(header).to_have_attribute("aria-expanded", "false")
    header.press("Enter")
    expect(sidebar.locator('[aria-current="page"]')).to_have_count(1)
    print("PASS accessible rail names and preserved group state for", len(labels), "destinations")


def mobile_drawer(page, width):
    page.set_viewport_size({"width": width, "height": 720 if width == 320 else 844})
    trigger = page.locator(".mobile-menu-btn")
    drawer = page.locator(".sidebar-mobile")
    picker = drawer.get_by_label("Select navigation page")
    footer = drawer.get_by_role("button", name="Collapse sidebar", exact=True)
    expect(trigger).to_have_accessible_name("Open navigation menu")
    expect(trigger).to_have_attribute("aria-expanded", "false")

    def open_drawer():
        trigger.press("Enter")
        expect(drawer).to_be_visible()
        expect(trigger).to_have_attribute("aria-expanded", "true")
        target = drawer.get_attribute("id")
        assert target, "The mobile drawer needs an id for aria-controls"
        expect(trigger).to_have_attribute("aria-controls", target)
        expect(picker).to_be_focused()

    def closed():
        expect(drawer).to_be_hidden()
        expect(trigger).to_have_attribute("aria-expanded", "false")
        expect(trigger).to_be_focused()

    open_drawer()
    page.keyboard.press("Shift+Tab")
    expect(footer).to_be_focused()
    page.keyboard.press("Tab")
    expect(picker).to_be_focused()
    page.keyboard.press("Tab")
    expect(drawer.locator(":focus")).to_have_count(1)

    # Escape dismisses only the top overlay and must not send focus behind the drawer.
    picker.focus()
    page.keyboard.press("Control+k")
    palette = page.get_by_role("dialog", name="Command palette")
    search = palette.get_by_role("combobox")
    expect(search).to_be_focused()
    search.fill("unmatched-accessibility-probe")
    expect(palette.get_by_role("option")).to_have_count(0)
    expect(palette).to_contain_text("No results found")
    assert search.get_attribute("aria-activedescendant") is None
    search.press("Escape")
    expect(palette).to_be_hidden()
    expect(picker).to_be_focused()
    page.keyboard.press("Control+k")
    expect(search).to_be_focused()
    expect(search).to_have_value("")
    search.fill("unmatched-accessibility-probe")
    expect(palette).to_contain_text("No results found")
    expect(search).to_have_value("unmatched-accessibility-probe")
    search.press("Escape")
    expect(picker).to_be_focused()
    page.keyboard.press("Escape")
    closed()

    open_drawer()
    footer.press("Enter")
    closed()

    open_drawer()
    destination = "dashboard" if picker.input_value() == "backstage" else "backstage"
    picker.select_option(destination)
    expect(page).to_have_url(re.compile(rf"#{destination}(?:/|$)"))
    expect(page.get_by_role("main")).to_contain_text("Dashboards" if destination == "dashboard" else "Backstage")
    closed()

    # An open drawer must not reappear when a user rotates back to a narrow viewport.
    open_drawer()
    page.set_viewport_size({"width": 1280, "height": 850})
    expect(trigger).to_have_attribute("aria-expanded", "false")
    expect(page.locator(".sidebar-desktop")).to_be_visible()
    page.set_viewport_size({"width": width, "height": 844})
    expect(trigger).to_be_visible()
    expect(drawer).to_be_hidden()
    print("PASS drawer focus, nested Escape, keyboard closure, navigation and resize at", width)


def mobile_overlay_navigation(page):
    """Exercise keyboard navigation when the original focus target can disappear."""
    page.set_viewport_size({"width": 320, "height": 720})
    bell = page.get_by_role("button", name=re.compile("^Notifications"))
    alerts = page.get_by_role("region", name="Notifications panel")
    refresh = alerts.get_by_role("button", name="Refresh notifications")
    trigger = page.get_by_role("button", name="Open navigation menu")
    drawer = page.locator(".sidebar-mobile")
    picker = drawer.get_by_label("Select navigation page")
    palette = page.get_by_role("dialog", name="Command palette")
    search = palette.get_by_role("combobox")

    def open_palette():
        page.keyboard.press("Control+k")
        expect(search).to_be_focused()
        expect(search).to_have_value("")

    def navigated(route, heading, focus):
        expect(page).to_have_url(re.compile(rf"#{route}(?:/|$)"))
        expect(page.get_by_role("main")).to_contain_text(heading)
        expect(alerts).to_be_hidden()
        expect(bell).to_have_attribute("aria-expanded", "false")
        expect(drawer).to_be_hidden()
        expect(trigger).to_have_attribute("aria-expanded", "false")
        expect(palette).to_be_hidden()
        expect(focus).to_be_focused()

    # Escape cancels only the nested search. Committing a destination dismisses both overlays.
    bell.press("Enter")
    expect(refresh).to_be_enabled()
    refresh.focus()
    open_palette()
    search.press("Escape")
    expect(alerts).to_be_visible()
    expect(refresh).to_be_focused()
    open_palette()
    search.fill("Backstage")
    search.press("Enter")
    navigated("backstage", "Backstage", bell)

    bell.press("Enter")
    alerts.get_by_role("button", name="5 pending pods").press("Enter")
    navigated("dashboard", "Dashboards", bell)

    # Back and Forward arrive as browser history changes, outside the app's navigation callback.
    trigger.press("Enter")
    expect(picker).to_be_focused()
    page.go_back()
    navigated("backstage", "Backstage", trigger)
    bell.press("Enter")
    expect(refresh).to_be_enabled()
    refresh.focus()
    page.go_forward()
    navigated("dashboard", "Dashboards", bell)

    # The drawer picker disappears when a phone switches to the desktop layout.
    trigger.press("Enter")
    expect(picker).to_be_focused()
    open_palette()
    page.set_viewport_size({"width": 1100, "height": 780})
    expect(drawer).to_be_hidden()
    expect(search).to_be_focused()
    search.press("Escape")
    expect(palette).to_be_hidden()
    expect(page.get_by_role("button", name="Open command palette")).to_be_focused()
    print("PASS mobile notification actions, nested Escape, history and focus after rotation")


def palette_pointer_and_keys(page):
    """Scrolling results under a stationary pointer must not change keyboard selection."""
    page.set_viewport_size({"width": 768, "height": 844})
    trigger = page.get_by_role("button", name="Open navigation menu")
    picker = page.locator(".sidebar-mobile").get_by_label("Select navigation page")
    trigger.press("Enter")
    expect(picker).to_be_focused()
    page.mouse.move(380, 355)
    page.keyboard.press("Control+k")
    palette = page.get_by_role("dialog", name="Command palette")
    search = palette.get_by_role("combobox")
    options = palette.get_by_role("option")
    expect(search).to_be_focused()

    def selected(option):
        expect(option).to_be_in_viewport(ratio=0.9)
        # WebKit can dispatch mousemove after scrollIntoView, on a later rendering frame.
        page.evaluate("() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
        expect(option).to_have_attribute("aria-selected", "true")
        expect(search).to_have_attribute("aria-activedescendant", option.get_attribute("id"))
        expect(search).to_be_focused()

    selected(options.first)
    search.press("ArrowUp")
    selected(options.last)
    search.press("ArrowDown")
    selected(options.first)
    options.nth(2).hover()
    selected(options.nth(2))
    search.press("Escape")
    expect(picker).to_be_focused()
    page.keyboard.press("Escape")
    expect(trigger).to_be_focused()
    print("PASS palette arrow wrapping under a stationary pointer and deliberate hover")


def exercise(page, base, demo):
    failures = []

    def guard(route):
        req = route.request
        url = urlsplit(req.url)
        same_origin = f"{url.scheme}://{url.netloc}" == base
        login = not demo and req.method == "POST" and url.path == "/api/auth/login"
        if same_origin and req.method == "GET" and url.path == "/api/cluster/health":
            # Make the same keyboard-activated notification available on healthy and demo clusters.
            route.fulfill(json={"status": "degraded", "pods": {"failing": 0, "pending": 5}, "nodes": {"not_ready": 0}})
        elif same_origin and (req.method in {"GET", "HEAD"} or login):
            route.continue_()
        else:
            failures.append("Unexpected request was blocked")
            route.abort()

    page.route("**/*", guard)
    page.on("pageerror", lambda error: failures.append("Browser script exception"))
    page.on("response", lambda r: failures.append(f"HTTP {r.status}") if r.status >= 400 else None)
    if demo:
        page.goto(f"{base}/ui#dashboard")
    else:
        sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    expect(page.get_by_role("main")).to_contain_text("Dashboards", timeout=30000)
    desktop_rail(page)
    mobile_overlay_navigation(page)
    for width in (390, 320, 768):
        mobile_drawer(page, width)
    palette_pointer_and_keys(page)
    assert not failures, failures[:5]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    parser.add_argument("--browser", choices=("chromium", "firefox", "webkit"), default="chromium")
    parser.add_argument("--demo", action="store_true", help="Use a local demo without authentication")
    args = parser.parse_args()
    base_url = args.base_url.rstrip("/")
    if not re.fullmatch(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?", base_url):
        parser.error("Use a disposable loopback server")
    with sync_playwright() as playwright:
        browser = getattr(playwright, args.browser).launch()
        try:
            test_page = browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block")
            test_page.set_default_timeout(20000)
            test_page.set_default_navigation_timeout(90000)
            exercise(test_page, base_url, args.demo)
        finally:
            browser.close()
