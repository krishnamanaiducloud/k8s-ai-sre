#!/usr/bin/env python3
"""Repo/static pilot-readiness validation runner.

This script does not require a running Kubernetes cluster by default. Use the
live smoke scripts separately during the later kind rehearsal.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

if __package__:
    from . import scan_evidence
else:
    import scan_evidence

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "chart" / "k8s-ai-sre"
PRIMARY_DOCS = [
    ROOT / "README.md",
    ROOT / "docs" / "pilot-quickstart.md",
    ROOT / "docs" / "kind-demo.md",
    ROOT / "docs" / "installation.md",
    ROOT / "chart" / "k8s-ai-sre" / "README.md",
]
REQUIRED_DOCS = [
    "docs/pilot-quickstart.md",
    "docs/installation.md",
    "docs/kind-demo.md",
    "docs/production-values.md",
    "docs/openshift.md",
    "docs/security.md",
    "docs/rca-workflow.md",
    "docs/demo-broken-app-lab.md",
    "docs/known-limitations.md",
    "docs/troubleshooting.md",
    "docs/support-bundle.md",
    "docs/customer-pilot-handoff.md",
    "docs/release-checklist.md",
]
REQUIRED_SCRIPTS = [
    "scripts/route_smoke.py",
    "scripts/helm_profile_tests.py",
    "scripts/validate_pilot.py",
    "scripts/demo_lab_validate.py",
    "scripts/demo_rca_smoke.py",
    "scripts/production_gate.py",
    "scripts/release_prepare.py",
    "scripts/support_bundle.py",
]


@dataclass
class Result:
    status: str
    name: str
    detail: str


def _wsl_root() -> str:
    resolved = str(ROOT.resolve()).replace("\\", "/")
    if len(resolved) > 1 and resolved[1] == ":":
        return f"/mnt/{resolved[0].lower()}{resolved[2:]}"
    return resolved


def _load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.relative_to(ROOT)} did not parse as a YAML mapping")
    return data


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _run_command(cmd: list[str]) -> tuple[int, str]:
    if cmd[0] == "ruff" and not shutil.which("ruff"):
        cmd = [sys.executable, "-m", "ruff", *cmd[1:]]
    if cmd[0] == "helm" and not shutil.which("helm"):
        if not shutil.which("wsl"):
            return 127, "helm not found and WSL fallback is unavailable"
        script = "cd " + shlex.quote(_wsl_root()) + " && helm " + " ".join(shlex.quote(part) for part in cmd[1:])
        completed = subprocess.run(["wsl", "sh", "-lc", script], cwd=ROOT, text=True, capture_output=True)
        return completed.returncode, (completed.stdout + completed.stderr).strip()
    if cmd[0] not in {sys.executable, "python"} and shutil.which(cmd[0]) is None:
        return 127, f"{cmd[0]} not found"
    completed = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    return completed.returncode, (completed.stdout + completed.stderr).strip()


def _command_result(name: str, cmd: list[str], *, required_tool: bool = True) -> Result:
    rc, output = _run_command(cmd)
    if rc == 127 and not required_tool:
        return Result("SKIPPED", name, output)
    if rc == 0:
        return Result("PASS", name, " ".join(cmd))
    detail = output.splitlines()[-1] if output else f"exit {rc}"
    return Result("FAIL", name, detail)


def _tool_available(name: str) -> bool:
    if shutil.which(name):
        return True
    if not shutil.which("wsl"):
        return False
    completed = subprocess.run(
        ["wsl", "sh", "-lc", "command -v " + shlex.quote(name)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    return completed.returncode == 0


def _check_supply_chain_tools() -> Result:
    trivy = _tool_available("trivy")
    syft = _tool_available("syft")
    if trivy and syft:
        return Result("PASS", "supply-chain tools", "trivy and syft available")
    if trivy:
        return Result("WARN", "supply-chain tools", "trivy available; syft not found, SBOM falls back to trivy")
    if syft:
        return Result("WARN", "supply-chain tools", "syft available; trivy not found, CVE scan unavailable")
    return Result("WARN", "supply-chain tools", "install trivy and syft on the release host for SBOM/CVE evidence")


def _check_version_consistency() -> Result:
    errors: list[str] = []
    chart = _load_yaml(CHART / "Chart.yaml")
    values = _load_yaml(CHART / "values.yaml")
    chart_version = str(chart.get("version", "")).strip()
    app_version = str(chart.get("appVersion", "")).strip().strip('"')
    if chart_version != app_version:
        errors.append("Chart.yaml version and appVersion must match")
    for field, version in (("version", chart_version), ("appVersion", app_version)):
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            errors.append(f"Chart.yaml {field} must be a stable three-part version")
    expected = scan_evidence.production_tag(app_version) if not errors else app_version
    base_image = values.get("image") or {}
    for profile in sorted(CHART.glob("values*.yaml")):
        overrides = _load_yaml(profile)
        image = {**base_image, **(overrides.get("image") or {})}
        if image.get("tag") != expected:
            errors.append(f"{profile.name} must resolve to image.tag {expected}")

    for helper in (values["tests"]["image"], values["ollama"]["modelPull"]["image"]):
        if helper.get("tag") != f"{app_version}-curl":
            errors.append("Helm test and model pull helpers must match appVersion")

    chart_text = _read(CHART / "Chart.yaml")
    if not re.search(rf"(?m)^\s*image:\s*{re.escape(str(base_image.get('repository', '')))}:{re.escape(expected)}\s*$", chart_text):
        errors.append("Chart Artifact Hub image annotation does not match appVersion")
    if "APP_VERSION: {{ .Chart.AppVersion | quote }}" not in _read(CHART / "templates" / "configmap.yaml"):
        errors.append("ConfigMap does not inject APP_VERSION from Chart.appVersion")
    if 'os.environ.get("APP_VERSION"' not in _read(ROOT / "app" / "routers" / "health.py"):
        errors.append("/api/health does not read APP_VERSION")
    if '_chart_field("appVersion")' not in _read(ROOT / "scripts" / "release_prepare.py"):
        errors.append("release_prepare.py does not read Chart.appVersion")

    if errors:
        return Result("FAIL", "version consistency", "; ".join(errors))
    return Result("PASS", "version consistency", f"Chart.appVersion/image/health source = {app_version}")


def _check_release_name_consistency() -> Result:
    errors: list[str] = []
    makefile = _read(ROOT / "Makefile")
    if not re.search(r"^RELEASE\s*\?=\s*sre\s*$", makefile, re.MULTILINE):
        errors.append("Makefile default RELEASE must be sre")
    for doc in PRIMARY_DOCS:
        if not doc.exists():
            errors.append(f"missing primary doc {doc.relative_to(ROOT)}")
            continue
        text = _read(doc)
        if re.search(r"\bhelm\s+(?:upgrade\s+--install|install)\s+k8s-ai-sre(?=\s|$)", text):
            errors.append(f"{doc.relative_to(ROOT)} uses k8s-ai-sre as an install release name")
    public_doc = ROOT / "docs" / "HELM_PUBLIC_INSTALL.md"
    if public_doc.exists() and "export RELEASE=sre" not in _read(public_doc):
        errors.append("docs/HELM_PUBLIC_INSTALL.md must export RELEASE=sre")
    if errors:
        return Result("FAIL", "Helm release-name consistency", "; ".join(errors))
    return Result("PASS", "Helm release-name consistency", "official default release is sre")


def _check_kind_port_consistency() -> Result:
    errors: list[str] = []
    kind = _read(ROOT / "kind-cluster.yaml")
    values_kind = _load_yaml(CHART / "values-kind.yaml")
    makefile = _read(ROOT / "Makefile")

    if not re.search(r"containerPort:\s*30800\s+hostPort:\s*8800", kind, re.MULTILINE):
        errors.append("kind-cluster.yaml must map containerPort 30800 to hostPort 8800")
    if values_kind.get("service", {}).get("uiNodePort", {}).get("port") != 30800:
        errors.append("values-kind.yaml service.uiNodePort.port must be 30800")
    if not re.search(r"^BASE_URL\s*\?=\s*http://localhost:8800\s*$", makefile, re.MULTILINE):
        errors.append("Makefile BASE_URL must be http://localhost:8800")
    for doc in (ROOT / "README.md", ROOT / "docs" / "pilot-quickstart.md", ROOT / "docs" / "kind-demo.md"):
        if "http://localhost:8800" not in _read(doc):
            errors.append(f"{doc.relative_to(ROOT)} must mention http://localhost:8800")
        if "localhost:30080" in _read(doc):
            errors.append(f"{doc.relative_to(ROOT)} must not use localhost:30080 as the primary quickstart URL")
    if errors:
        return Result("FAIL", "kind port consistency", "; ".join(errors))
    return Result("PASS", "kind port consistency", "host 8800 -> NodePort 30800")


def _check_required_files() -> Result:
    missing = [path for path in [*REQUIRED_DOCS, *REQUIRED_SCRIPTS] if not (ROOT / path).exists()]
    if missing:
        return Result("FAIL", "required docs/scripts", "missing: " + ", ".join(missing))
    return Result("PASS", "required docs/scripts", f"{len(REQUIRED_DOCS)} docs and {len(REQUIRED_SCRIPTS)} scripts present")


def _check_production_security() -> Result:
    errors: list[str] = []
    for filename in ("values-prod.yaml", "values-production.yaml"):
        values = _load_yaml(CHART / filename)
        config = values.get("config", {})
        auth = config.get("auth", {})
        remediation = config.get("remediation", {})
        audit = config.get("audit", {})
        if auth.get("enabled") is not True:
            errors.append(f"{filename}: config.auth.enabled must be true")
        if auth.get("readonlyOpen") is not False:
            errors.append(f"{filename}: config.auth.readonlyOpen must be false")
        if values.get("rbac", {}).get("readSecrets") is not False:
            errors.append(f"{filename}: rbac.readSecrets must be false")
        if values.get("networkPolicy", {}).get("enabled") is not True:
            errors.append(f"{filename}: networkPolicy.enabled must be true")
        if remediation.get("enabled") is not False:
            errors.append(f"{filename}: config.remediation.enabled must be false")
        if remediation.get("dryRun") is not True:
            errors.append(f"{filename}: config.remediation.dryRun must be true")
        if audit.get("enabled") is not True:
            errors.append(f"{filename}: config.audit.enabled must be true")
        if config.get("corsAllowOrigins") == "*":
            errors.append(f"{filename}: production CORS must not be wildcard")

    configmap_text = _read(CHART / "templates" / "configmap.yaml")
    forbidden_configmap_keys = [
        "SLACK_WEBHOOK_URL",
        "TEAMS_WEBHOOK_URL",
        "PAGERDUTY_ROUTING_KEY",
        "SERVICENOW_PASSWORD",
        "GRAFANA_TOKEN",
        "ARGOCD_TOKEN",
        "ELASTIC_API_KEY",
        "SPLUNK_TOKEN",
        "CONFLUENCE_TOKEN",
    ]
    leaked = [key for key in forbidden_configmap_keys if key in configmap_text]
    if leaked:
        errors.append("sensitive keys rendered by ConfigMap: " + ", ".join(leaked))

    if errors:
        return Result("FAIL", "production security values", "; ".join(errors))
    return Result("PASS", "production security values", "auth/CORS/RBAC/remediation/audit defaults are pilot-safe")


def _print_results(results: list[Result]) -> int:
    failed = 0
    for result in results:
        print(f"{result.status:7} {result.name}: {result.detail}")
        if result.status == "FAIL":
            failed += 1
    print("")
    if failed:
        print(f"pilot validation failed: {failed} check(s) failed")
        return 1
    print("pilot validation passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate repo/static pilot readiness.")
    parser.add_argument("--static-only", action="store_true", help="run repo-only checks and skip live cluster/API checks")
    parser.add_argument("--skip-cluster", action="store_true", help="skip live cluster/API checks")
    parser.add_argument("--base-url", default=os.environ.get("K8S_AI_BASE_URL", "http://localhost:8800"))
    parser.add_argument("--admin-token", default=os.environ.get("K8S_AI_ADMIN_TOKEN", ""))
    parser.add_argument("--expect-auth", action="store_true", default=_truthy(os.environ.get("K8S_AI_EXPECT_AUTH")))
    parser.add_argument("--live", action="store_true", help="also run auth-aware live route/demo smoke checks")
    args = parser.parse_args()

    results: list[Result] = [
        _check_version_consistency(),
        _check_release_name_consistency(),
        _check_kind_port_consistency(),
        _check_required_files(),
        _check_production_security(),
        _check_supply_chain_tools(),
        _command_result("ruff app", ["ruff", "check", "app/"]),
        _command_result("api.py py_compile", [sys.executable, "-m", "py_compile", "app/api.py"]),
        _command_result("route smoke static", [sys.executable, "scripts/route_smoke.py", "--static-only"]),
        _command_result("helm lint", ["helm", "lint", "chart/k8s-ai-sre"], required_tool=False),
        _command_result("helm profile templates", [sys.executable, "scripts/helm_profile_tests.py"], required_tool=False),
        _command_result("demo lab static", [sys.executable, "scripts/demo_lab_validate.py"]),
        _command_result("demo RCA static", [sys.executable, "scripts/demo_rca_smoke.py", "--static-only"]),
        _command_result("support bundle static", [sys.executable, "scripts/support_bundle.py", "--check"]),
    ]

    live_requested = args.live and not args.static_only and not args.skip_cluster
    if live_requested:
        live_route = [sys.executable, "scripts/route_smoke.py", "--base-url", args.base_url]
        live_demo = [sys.executable, "scripts/demo_rca_smoke.py", "--base-url", args.base_url, "--live"]
        if args.expect_auth:
            live_route.append("--expect-auth")
            live_demo.append("--expect-auth")
        # Both helpers read the environment. Keep tokens out of process
        # arguments and the recorded command shown in the validation report.
        previous = os.environ.get("K8S_AI_ADMIN_TOKEN")
        try:
            os.environ["K8S_AI_ADMIN_TOKEN"] = args.admin_token
            results.append(_command_result("route smoke live", live_route))
            results.append(_command_result("demo RCA live", live_demo))
        finally:
            if previous is None:
                os.environ.pop("K8S_AI_ADMIN_TOKEN", None)
            else:
                os.environ["K8S_AI_ADMIN_TOKEN"] = previous
    else:
        reason = "live cluster/API validation not requested"
        if args.static_only:
            reason = "static-only mode"
        elif args.skip_cluster:
            reason = "skip-cluster mode"
        results.append(Result("SKIPPED", "route smoke live", reason))
        results.append(Result("SKIPPED", "demo RCA live", reason))

    return _print_results(results)


if __name__ == "__main__":
    raise SystemExit(main())
