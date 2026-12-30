#!/usr/bin/env python3
"""Check local package generation and file editing. No builds, applies, or CI jobs."""

import argparse
import os
import re
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

from browser_regression import check_route, expect_api, sign_in


def button(main, label):
    return main.get_by_role("button", name=label, exact=True)


def check_archive(page, main, response, name):
    files = response.json()["files"]
    assert files and response.json()["validation"]["checks"]
    path = urlsplit(response.url).path.removesuffix("/generate") + "/zip"
    with page.expect_download() as download, page.expect_request("**" + path) as request:
        button(main, "Download ZIP").first.click()
    assert request.value.post_data_json == response.request.post_data_json
    assert download.value.suggested_filename == name
    with ZipFile(download.value.path()) as archive:
        assert archive.testzip() is None and "validation-report.json" in archive.namelist()
        for item in files:
            assert archive.read(item["path"]).decode() == item["content"], item["path"]
        for item in (files[0], files[-1]):
            control = button(main, item["path"])
            control.click()
            preview = control.locator("../following-sibling::div[1]").locator("pre")
            assert preview.text_content().strip() == item["content"].strip(), item["path"]


def terraform(page, main):
    check_route(page, "terraform_factory")
    generate = button(main, "Generate Terraform")
    main.get_by_role("button", name=re.compile(r"^AWS\b")).click()
    app = main.get_by_label("Application name", exact=True)
    prefix = main.get_by_label("Resource name prefix")
    app.clear()
    generate.click()
    expect(main.get_by_role("alert")).to_contain_text("application name")
    app.press_sequentially("orders-api", delay=20)
    expect(prefix).to_have_value("orders-api")
    prefix.fill("orders-qa")
    app.fill("orders-web")
    expect(prefix).to_have_value("orders-qa")
    components = main.get_by_label("Component blueprint")
    components.fill("orders|service|python|internal|0|")
    generate.click()
    expect(main.get_by_role("alert")).to_contain_text("positive integer")
    components.fill("orders|service|python|internal|2|db\ndb|service|postgres|private|1|")
    path = "/api/terraform_factory/generate"
    response = expect_api(page, path, generate.click, "POST")
    assert response.json()["provider"] == "aws"
    files = {f["path"]: f["content"] for f in response.json()["files"]}
    assert "infra/terraform/providers/aws/main.tf" in files
    assert "infra/terraform/providers/azure/main.tf" not in files
    assert "orders-qa" in files["infra/terraform/env/dev.tfvars.example"]
    check_archive(page, main, response, "terraform-factory-aws-orders-web.zip")
    main.get_by_role("button", name=re.compile(r"^Standard\b")).click()
    expect(button(main, "Download ZIP")).to_have_count(0)
    expect(components).to_have_count(0)
    main.get_by_role("button", name=re.compile(r"^Azure\b")).click()
    response = expect_api(page, path, generate.click, "POST")
    assert not response.request.post_data_json["component_blueprint"]
    assert response.json()["provider"] == "azure"
    assert not any("/providers/aws/" in f["path"] for f in response.json()["files"])
    print("PASS Terraform validation, prefix editing, AWS ZIP, standard Azure switch")


def pipeline(page, main):
    check_route(page, "pipeline_factory")
    button(main, "GitLab CI/CD").first.click()
    button(main, "GitLab").click()
    generate = button(main, "Generate Pipeline")
    repo = main.get_by_placeholder("https://github.com/org/repo")
    repo.fill("    ")
    generate.click()
    expect(main.get_by_role("alert")).to_contain_text("repository URL")
    repo.fill("https://example.invalid/qa/orders")
    main.get_by_label("Branch", exact=True).fill("qa-only")
    button(main, "Python").click()
    button(main, "Advanced").click()
    tool = main.get_by_label("Build tool")
    tool.select_option("pip")
    runtime = main.get_by_placeholder("e.g. 21, 20, 3.12")
    runtime.fill("3.12")
    path = "/api/pipeline_factory/generate"
    page.route(
        "**" + path,
        lambda route: route.fulfill(status=422, json={"detail": [{"msg": "Fixture rejected this configuration"}]}),
        times=1,
    )
    generate.click()
    expect(main.get_by_role("alert")).to_contain_text("Fixture rejected this configuration")
    expect(button(main, "Download ZIP")).to_have_count(0)
    response = expect_api(page, path, generate.click, "POST")
    assert response.json()["provider"] == "gitlab"
    assert response.request.post_data_json["build_tool"] == "pip"
    assert response.request.post_data_json["branch"] == "qa-only"
    main.get_by_role("button", name=re.compile("Validation Report")).click()
    expect(main).to_contain_text(response.json()["validation"]["checks"][0]["name"])
    check_archive(page, main, response, "pipeline-factory-gitlab-python.zip")
    button(main, "Java").click()
    expect(tool).to_have_value("")
    expect(runtime).to_have_value("")
    expect(button(main, "Download ZIP")).to_have_count(0)
    button(main, "Jenkins").click()
    response = expect_api(page, path, generate.click, "POST")
    assert response.json()["provider"] == "jenkins"
    assert any(f["path"] == "Jenkinsfile" for f in response.json()["files"])
    repo.fill("https://example.invalid/qa/next")
    expect(button(main, "Download ZIP")).to_have_count(0)
    print("PASS Pipeline validation, API rejection and retry, GitLab ZIP, Jenkins switch")


def dockerfile(page, main):
    check_route(page, "dockerfile")
    preset = main.get_by_label("Production preset")
    main.get_by_role("button", name=re.compile(r"Angular \+ Rust API")).click()
    preset.select_option("openshift-ubi-runtime")
    platform = main.get_by_label("Target platform")
    expect(platform).to_have_value("openshift")
    preset.select_option("secure-python-fastapi")
    expect(platform).to_have_value("generic")
    port = main.get_by_label("Application port")
    expect(port).to_have_value("8000")
    preset.select_option("")
    expect(preset).to_have_value("")
    generate = button(main, "Generate Dockerfile")
    port.fill("65536")
    generate.click()
    expect(main.get_by_role("alert")).to_contain_text("65535")
    port.fill("8000")
    main.get_by_placeholder("my-service").fill("qa-orders")
    main.locator("summary").filter(has_text="Security and supply chain").click()
    writable = main.get_by_placeholder("/tmp /work")
    writable.clear()
    writable.press_sequentially("/tmp /work", delay=20)
    expect(writable).to_be_focused()
    expect(writable).to_have_value("/tmp /work")
    path = "/api/dockerfile/generate"
    response = expect_api(page, path, generate.click, "POST")
    payload = response.request.post_data_json
    assert payload["architecture"] == "single" and payload["language"] == "python"
    assert not payload["openshift"] and not payload["custom_runtime_image"]
    editor = main.get_by_label("Dockerfile contents")
    generated = response.json()["dockerfile"]
    assert "python" in generated.lower() and "8000" in generated
    expect(editor).to_have_value(generated)
    editor.press("Control+End")
    editor.press("Enter")
    editor.press_sequentially("# edited locally", delay=20)
    expect(editor).to_be_focused()
    edited = editor.input_value()
    assert edited.endswith("# edited locally")
    tabs = main.get_by_role("tablist", name="Generated files")
    tabs.get_by_role("tab", name="Validation", exact=True).click()
    expect(main.get_by_label("validation.md contents")).to_have_value(response.json()["validation_report"])
    tabs.get_by_role("tab", name="Dockerfile", exact=True).click()
    expect(editor).to_have_value(edited)
    with page.expect_download() as download:
        button(main, "Download").click()
    assert download.value.suggested_filename == "Dockerfile", download.value.suggested_filename
    assert download.value.path().read_text(encoding="utf-8") == edited
    editor.clear()
    expect(button(main, "Download")).to_be_disabled()
    preset.select_option("secure-node-api")
    expect(button(main, "Download")).to_have_count(0)
    response = expect_api(page, path, generate.click, "POST")
    assert "node" in response.json()["dockerfile"].lower()
    expect(editor).to_have_value(response.json()["dockerfile"])
    print("PASS Dockerfile presets, port validation, section and editor focus, edited download and regeneration")


def run(page, base):
    if not re.fullmatch(r"https?://(?:127\.0\.0\.1|\[::1\]|localhost)(?::[0-9]{1,5})?", base, re.IGNORECASE):
        raise ValueError("Use a local loopback HTTP(S) origin")
    errors = []
    page.set_default_timeout(15000)
    page.on("pageerror", lambda err: errors.append(str(err)[:220]))
    page.on("response", lambda r: errors.append((urlsplit(r.url).path, r.status)) if r.status >= 500 else None)
    sign_in(page, base, os.environ["BROWSER_ADMIN_TOKEN"])
    main = page.get_by_role("main")
    for check in (terraform, pipeline, dockerfile):
        check(page, main)
        expect(main).not_to_contain_text("Something went wrong")
        assert not errors, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            run(browser.new_page(viewport={"width": 1440, "height": 950}), args.base_url.rstrip("/"))
        finally:
            browser.close()
