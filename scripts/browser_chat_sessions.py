#!/usr/bin/env python3
"""Exercise local chat with controlled transport, browser storage, real sign-in and downloads."""

import argparse
import json
import os
import re
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, sign_in


def exercise(page, base):
    errors = []
    held = []
    submitted = []
    page.on("pageerror", lambda err: errors.append(str(err)[:120]))

    def handle(route):
        request = route.request
        address = urlsplit(request.url)
        if (address.scheme, address.netloc) != (urlsplit(base).scheme, urlsplit(base).netloc):
            errors.append("non-local request")
            return route.abort()
        if address.path == "/api/chat":
            chunks = [
                {"message": {"content": value}, "done": index == 2}
                for index, value in enumerate(["very ", "very ", "helpful"])
            ]
            return route.fulfill(content_type="application/x-ndjson", body="\n".join(json.dumps(c) for c in chunks))
        if address.path == "/analyze":
            question = request.post_data_json["question"]
            submitted.append(question)
            if question.startswith("Hold"):
                held.append(route)
                return
            if question.startswith("Failure"):
                return route.fulfill(status=503, json={"detail": "Simulated temporary problem"})
            return route.fulfill(json={"response": "Reply for " + question})
        if request.method in {"GET", "OPTIONS", "HEAD"} or address.path in {"/api/auth/login", "/api/auth/logout"}:
            return route.continue_()
        errors.append(address.path)
        return route.abort()

    page.route("**/*", handle)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    check_route(page, "chat")
    prompt = page.locator(".chat-input")
    history = page.locator(".chat-history")
    content = page.locator(".chat-content")
    toggle = page.get_by_title("Toggle history")

    def ask(question):
        prompt.fill(question)
        prompt.press("Enter")

    def select(title):
        history.get_by_role("button", name=re.compile("^" + re.escape(title))).click()

    page.set_viewport_size({"width": 390, "height": 844})
    expect(history).to_be_hidden()
    toggle.click()
    expect(history).to_be_visible()
    page.keyboard.press("Escape")
    expect(history).to_be_hidden()
    expect(toggle).to_be_focused()
    ask("Deep analysis for QA sample")
    expect(content).to_contain_text("very very helpful")
    prompt.fill("Draft in the original conversation")
    toggle.click()
    history.get_by_title("New chat").click()
    expect(history).to_be_hidden()
    expect(prompt).to_have_value("")
    ask("Hold A")
    expect(content.get_by_text("Analyzing...", exact=True)).to_have_count(1)
    prompt.fill("Keep this unsent")
    prompt.press("Enter")
    expect(prompt).to_have_value("Keep this unsent")
    assert submitted == ["Hold A"]
    toggle.click()
    select("Deep analysis")
    expect(history).to_be_hidden()
    expect(prompt).to_have_value("Draft in the original conversation")
    ask("Second question")
    expect(content).to_contain_text("Reply for Second question")
    held.pop().fulfill(json={"response": "Reply for Hold A"})
    expect(content).not_to_contain_text("Reply for Hold A")
    with page.expect_download() as download:
        page.get_by_role("button", name="Export conversation").click()
    md = download.value.path().read_text(encoding="utf-8")
    assert "very very helpful" in md and "Reply for Second question" in md and "Hold A" not in md
    print("PASS history, Escape, saved drafts, repeated tokens, concurrent chats and Markdown export")

    page.set_viewport_size({"width": 1440, "height": 960})
    select("Hold A")
    expect(prompt).to_have_value("Keep this unsent")
    expect(content).to_contain_text("Reply for Hold A")
    ask("Failure test")
    expect(content).to_contain_text("Simulated temporary problem")
    expect(content).not_to_contain_text("Analyzing...")
    ask("Hold B")
    expect(content).to_contain_text("Analyzing...")
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(content).to_contain_text("Response stopped.")
    held.pop().abort()
    ask("Resumed reply")
    expect(content).to_contain_text("Reply for Resumed reply")
    # A cold model can still return a valid answer after two minutes.
    page.clock.install()
    with page.expect_request("**/analyze"):
        ask("Hold slow model")
    expect(content).to_contain_text("Analyzing...")
    page.clock.fast_forward(175_000)
    expect(content).to_contain_text("Analyzing...")
    held.pop().fulfill(json={"response": "Slow model completed"})
    expect(content).to_contain_text("Slow model completed")
    with page.expect_request("**/analyze"):
        ask("Hold stalled model")
    expect(content).to_contain_text("Analyzing...")
    page.clock.fast_forward(196_000)
    expect(content).to_contain_text("The assistant did not finish within 195 seconds")
    held.pop().abort()
    ask("After timeout")
    expect(content).to_contain_text("Reply for After timeout")
    print("PASS slow model, bounded timeout and recovery")
    ask("Hold C")
    expect(content).to_contain_text("Analyzing...")
    check_route(page, "dashboard")
    expect(prompt).to_have_count(0)
    held.pop().abort()
    check_route(page, "chat")
    select("Hold A")
    expect(content).to_contain_text("Response interrupted.")
    expect(content).not_to_contain_text("Analyzing...")
    print("PASS request failure, Stop, retry and navigation during a request")

    def switch_user(name):
        page.get_by_role("button", name="Sign out").click()
        # Sign-out rechecks the access policy before mounting the login form.
        expect(page.get_by_text("Checking access...", exact=True)).to_have_count(0, timeout=20000)
        expect(page.get_by_role("button", name="Sign in", exact=True)).to_be_visible(timeout=20000)
        sign_in(page, base, os.environ[name])
        check_route(page, "chat")
        expect(prompt).to_be_visible()

    switch_user("BROWSER_VIEWER_TOKEN")
    expect(history).not_to_contain_text("Hold A")
    expect(history).not_to_contain_text("Deep analysis")
    expect(content).not_to_contain_text("Resumed reply")
    switch_user("BROWSER_ADMIN_TOKEN")
    select("Hold A")
    expect(content).to_contain_text("Resumed reply")
    history.locator(".chat-history-item.active").get_by_title("Delete chat").click()
    expect(history).not_to_contain_text("Hold A")
    assert not held and not errors, errors
    print("PASS separate admin and viewer history, return sign-in and chat deletion")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    base = parser.parse_args().base_url.rstrip("/")
    if not re.fullmatch(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?", base):
        parser.error("Use an isolated loopback server")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 960}, service_workers="block")
        page.set_default_timeout(18000)
        exercise(page, base)
        browser.close()
