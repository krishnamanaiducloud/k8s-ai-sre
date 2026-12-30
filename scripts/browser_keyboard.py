#!/usr/bin/env python3
"""Verify small-screen tab visibility, keyboard selection and history across the local app."""

import argparse
import json
import os
import re
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_feature_matrix import BOUNDARY, GROUPS
from browser_regression import check_route, sign_in


def verify(page, path, name):
    check_route(page, path)
    if name == "Generated files":
        page.get_by_role("main").get_by_role("button", name="Generate Dockerfile", exact=True).click()
    group = page.get_by_role("tablist", name=name, exact=True)
    expect(group).to_be_visible(timeout=30000)
    tabs = group.get_by_role("tab")
    expect(tabs.first).to_be_visible()
    first = tabs.first.get_attribute("data-section")
    last = tabs.last.get_attribute("data-section")
    assert first and last and first != last

    def selected(section, focus=False):
        tab = group.locator(f'[data-section="{section}"]')
        expect(tab).to_have_attribute("aria-selected", "true")
        expect(tab).to_have_attribute("tabindex", "0")
        expect(group.locator('[tabindex="0"]')).to_have_count(1)
        expect(page).to_have_url(re.compile(rf"#{re.escape(path)}/{re.escape(section)}(?:/|$)"))
        expect(page.get_by_role("main")).not_to_contain_text(BOUNDARY)
        if focus:
            expect(tab).to_be_focused(timeout=1500)
        expect(tab).to_be_in_viewport(ratio=0.9, timeout=1800)

    tabs.first.focus()
    page.keyboard.press("End")
    selected(last, True)
    page.keyboard.press("ArrowRight")
    selected(first, True)
    page.go_back()
    selected(last)
    page.go_forward()
    selected(first)
    tabs.first.focus()
    page.keyboard.press("ArrowLeft")
    selected(last, True)
    page.keyboard.press("Home")
    selected(first, True)
    if name == "Dashboard":
        # Model the browser coalescing an intermediate hash notification.
        # The tab changes immediately, but Back returns to the last observed
        # path. The UI must still reconcile selection with that path.
        tabs.last.click()
        selected(last)
        page.evaluate(
            """() => window.addEventListener('hashchange', e => e.stopImmediatePropagation(),
                {once:true, capture:true})"""
        )
        tabs.first.click()
        selected(first)
        page.go_back()
        selected(last)
        page.go_forward()
        selected(first)
        print("PASS Dashboard history after coalesced navigation")
    return tabs.count()


def run(page, base, output):
    errors = []
    results = {}
    page.on("pageerror", lambda error: errors.append(str(error)[:140]))
    page.on("response", lambda res: errors.append([res.status, page.url.split("#")[-1]]) if res.status >= 400 else None)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    for path, name in {**GROUPS, "dockerfile": "Generated files"}.items():
        try:
            results[name] = verify(page, path, name)
            print("PASS", name, results[name])
        except Exception as exc:
            errors.append([name, str(exc)[:280]])
            print("FAIL", name, str(exc).splitlines()[0][:130])
    # Returning to Service Map brings eight filters back into the page.
    # History must keep the tab in view even when those controls stack.
    trace_widths = []
    for width in (320, 390, 768):
        page.set_viewport_size({"width": width, "height": 844})
        try:
            check_route(page, "dashboard")
            verify(page, "traces", "Traces")
            expect(page.get_by_role("main").get_by_placeholder("Min ms", exact=True)).to_be_visible()
            trace_widths.append(width)
            print("PASS Traces history with duration filters at", width)
        except Exception as exc:
            errors.append([f"Traces at {width}", str(exc)[:280]])
    output.write_text(json.dumps({"groups": results, "trace_widths": trace_widths, "errors": errors}, indent=2))
    assert not errors, errors[:3]
    print("PASS keyboard, wraparound, history and visible selection", len(results), "groups")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    parser.add_argument("--output", type=Path, default=Path("keyboard-results.json"))
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    if not re.fullmatch(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?", base):
        parser.error("Use a disposable loopback server")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 390, "height": 844}, service_workers="block")
        page.set_default_timeout(18000)
        run(page, base, args.output)
        browser.close()
