"""Visit every enabled sidebar destination at mobile width and capture layout evidence."""

import argparse
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_feature_matrix import BOUNDARY, PAGE_TITLES
from browser_regression import sign_in


def walk(browser, base, output, width=390):
    page = browser.new_page(viewport={"width": width, "height": 720 if width == 320 else 844}, has_touch=True, service_workers="block")
    page.set_default_timeout(20000)
    errors = []
    pages = {}
    page.on("pageerror", lambda err: errors.append([urlsplit(page.url).fragment, str(err)[:150]]))
    page.on("response", lambda r: errors.append([urlsplit(r.url).path, r.status]) if r.status >= 400 else None)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    menu = page.get_by_role("button", name="Open navigation menu")
    drawer = page.locator(".sidebar-mobile")
    picker = drawer.get_by_label("Select navigation page")
    panel = page.locator("main > div:last-child")
    output.mkdir(parents=True, exist_ok=True)
    header = page.get_by_role("banner")
    for item in ("Open navigation menu", "Open command palette", "Sign out", "Notifications"):
        expect(header.get_by_role("button", name=re.compile("^" + item))).to_be_in_viewport(ratio=0.99)
    bell = header.get_by_role("button", name=re.compile("^Notifications"))
    bell.click()
    notifications = page.get_by_role("region", name="Notifications panel")
    expect(notifications).to_be_in_viewport(ratio=0.98)
    bell.click()
    expect(notifications).to_be_hidden()
    menu.click()
    expect(picker).to_be_visible()
    options = picker.locator("option").evaluate_all("items => items.map(it=>it.value)")
    assert set(options) == set(PAGE_TITLES)
    page.keyboard.press("Escape")
    expect(drawer).to_be_hidden()
    for key in [p for p in options if p != "dashboard"] + ["dashboard"]:
        menu.click()
        expect(picker).to_be_visible()
        started = time.monotonic()
        picker.select_option(key)
        expect(drawer).to_be_hidden()
        expect(page).to_have_url(re.compile(rf"#{re.escape(key)}(?:/|$)"))
        expect(panel).to_contain_text(PAGE_TITLES[key])
        if key in {"maturity", "backstage"}:
            ready = "Category Readiness" if key == "maturity" else "Product workflows"
            # These views load live cluster inventory. Wait for real content,
            # not the title or loading placeholder, and record elapsed time.
            expect(panel).to_contain_text(ready, timeout=20000)
            print("Content ready", key, round(time.monotonic() - started, 2), "seconds", flush=True)
        if key == "topology":
            expect(panel.get_by_test_id("topology-counts")).to_contain_text(re.compile(r"[1-9]\d* nodes?"), timeout=40000)
        page.wait_for_timeout(480)
        expect(panel).not_to_contain_text(BOUNDARY)
        info = panel.evaluate("""p => {
            const r=p.getBoundingClientRect(), doc=document.documentElement;
            const controls=[...p.querySelectorAll('button, input, select, textarea, a[href]')]
                .filter(el=>el.getClientRects().length && getComputedStyle(el).visibility!=='hidden');
            const clipped=controls.filter(el=>{
                const b=el.getBoundingClientRect();
                if(!b.width || !b.height || (b.left>=-1 && b.right<=innerWidth+1)) return false;
                for(let n=el.parentElement; n && n!==document.body; n=n.parentElement){
                    if(['auto','scroll'].includes(getComputedStyle(n).overflowX) && n.scrollWidth>n.clientWidth+1) return false;
                }
                return true;
            });
            return {width:r.width,height:r.height,overflow:doc.scrollWidth-doc.clientWidth,
                controls:controls.length,clipped:clipped.map(el=>(el.getAttribute('aria-label')||el.title||el.innerText||el.tagName).trim().slice(0,40)).slice(0,10)};
        }""")
        pages[key] = info
        print(key, info["controls"], "controls", info["overflow"], "overflow", info["clipped"], flush=True)
        page.screenshot(path=output / (key + ".png"), animations="disabled", timeout=15000)
        if info["overflow"] > 1 or info["width"] < 280 or info["height"] < 210 or info["clipped"]:
            errors.append([key, info])
        (output / "results.json").write_text(json.dumps({"pages": pages, "errors": errors}, indent=2))
    assert not errors, errors[:5]
    print("PASS mobile menu, content and viewport", len(pages), "pages")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--width", type=int, choices=(320, 390, 768), default=390)
    args = parser.parse_args()
    url = urlsplit(args.base_url)
    if url.hostname not in {"127.0.0.1", "localhost", "::1"} or url.scheme not in {"http", "https"}:
        parser.error("Use a local disposable deployment")
    with sync_playwright() as pw:
        chromium = pw.chromium.launch()
        try:
            walk(chromium, args.base_url.rstrip("/"), args.output, args.width)
        finally:
            chromium.close()
