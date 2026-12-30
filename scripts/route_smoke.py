#!/usr/bin/env python3
"""Route and API smoke checks for the K8s AI SRE UI shell.

Default live mode is auth-aware. Use --static-only for repo-only validation
that does not require Kubernetes, Ollama, or a running API.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC_UI = ROOT / "app" / "static" / "index.html"

ROUTES = [
    "chat",
    "dashboard",
    "topology/service-map",
    "topology/namespace",
    "topology/workload",
    "topology/network",
    "topology/storage",
    "topology/traces",
    "traces/search",
    "traces/waterfall",
    "traces/service-map",
    "traces/dependencies",
    "traces/errors",
    "visualizations/gallery/node-capacity-treemap",
    "visualizations/builder",
    "visualizations/ai-builder",
    "visualizations/topology",
    "visualizations/correlation",
    "visualizations/forecast",
    "visualizations/dashboards",
    "visualizations/exports",
    "blueprint/designer",
    "blueprint/reverse-engineer",
    "blueprint/validator",
    "blueprint/cost-analyzer",
    "blueprint/security-review",
    "blueprint/architecture-diff",
    "blueprint/export-center",
    "dockerfile",
    "enterprise",
    "backstage",
    "ragknowledge",
    "reactivemode",
]

STATIC_TOKENS = [
    "const THEMES",
    "routeParts",
    "VisualizationStudioPage",
    "PlatformBlueprintStudioPage",
    "Trace Search",
    "Service Map",
    "visualizations/gallery",
    "blueprintTabToRoute",
    "topologyRouteTabs",
    "traceTabToRoute",
    "Dockerfile Gen",
    "group:'Observe'",
    "group:'Analyze'",
    "group:'Act'",
    "group:'Secure'",
    "group:'Optimize'",
    "group:'Configure'",
    "group:'Labs'",
    "Terraform Factory",
    "Pipeline Factory",
    "Blueprint Studio",
    "Istio / Mesh",
    "BackstagePage",
    "Software catalog",
    "AI SRE operations prompt pack",
    "LOCAL_CATALOG_URL",
    "Backstage",
    "Enterprise Agent",
    "RAG Knowledge Base",
    "Initialize Store",
    "Reactive Mode",
    "FEATURE_ROUTE_IDS",
    "filterNavGroupsByFeatures",
    "/api/features",
]

PUBLIC_API_PATHS = [
    "/api/health",
]

PROTECTED_API_PATHS = [
    "/api/features",
    "/api/security/posture",
    "/api/openshift/status",
    "/api/maintenance",
    "/api/remediation/config",
    "/api/finops/billing",
    "/api/anomalies/summary",
    "/api/gitops/status",
    "/api/capacity/summary",
    "/api/incidents",
    "/api/viz/templates",
    "/api/platform-blueprint/catalog",
    "/api/traces/status",
    "/api/reactive/status",
    "/api/rag/status",
    "/api/dockerfile/catalog",
    "/api/commercial/catalog",
    "/api/backstage/catalog",
]


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return _truthy(value)


def fetch(url: str, token: str = "", timeout: float = 75.0) -> tuple[int, str]:
    headers = {"User-Agent": "k8s-ai-sre-route-smoke/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            return res.status, res.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def _require_json(path: str, status: int, body: str, errors: list[str]) -> None:
    if status >= 400:
        errors.append(f"{path} returned HTTP {status}")
        return
    try:
        json.loads(body)
    except json.JSONDecodeError:
        errors.append(f"{path} did not return JSON")


def check_static() -> list[str]:
    errors: list[str] = []
    if not STATIC_UI.exists():
        return [f"missing static UI bundle: {STATIC_UI.relative_to(ROOT)}"]

    text = STATIC_UI.read_text(encoding="utf-8")
    for token in STATIC_TOKENS:
        if token not in text:
            errors.append(f"missing static UI token: {token}")
    for route in ROUTES:
        if not route or " " in route:
            errors.append(f"invalid route token: {route}")
    return errors


def check_live(base_url: str, admin_token: str, expect_auth: bool) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    base = base_url.rstrip("/")

    try:
        status, html = fetch(f"{base}/ui", token=admin_token)
    except Exception as exc:
        return [f"unable to reach {base}/ui: {exc}"], notes

    if status == 401 and expect_auth and not admin_token:
        notes.append("/ui returned HTTP 401 as expected for auth-enabled smoke without a token")
    elif status != 200:
        errors.append(f"/ui returned HTTP {status}")
    else:
        for token in ("K8s AI SRE", "VisualizationStudioPage", "PlatformBlueprintStudioPage", "Trace Search"):
            if token not in html:
                errors.append(f"/ui response missing token: {token}")

    for path in PUBLIC_API_PATHS:
        try:
            status, body = fetch(f"{base}{path}", token=admin_token)
            _require_json(path, status, body, errors)
        except Exception as exc:
            errors.append(f"{path} failed: {exc}")

    for path in PROTECTED_API_PATHS:
        try:
            status, body = fetch(f"{base}{path}", token=admin_token)
        except Exception as exc:
            errors.append(f"{path} failed: {exc}")
            continue

        if status == 401 and expect_auth and not admin_token:
            notes.append(f"{path} returned HTTP 401 as expected for auth-enabled smoke without a token")
            continue
        if status == 401 and admin_token:
            errors.append(f"{path} returned HTTP 401 even though K8S_AI_ADMIN_TOKEN/--admin-token was provided")
            continue
        _require_json(path, status, body, errors)

    return errors, notes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.environ.get("K8S_AI_BASE_URL", "http://localhost:8800"))
    parser.add_argument("--admin-token", default=os.environ.get("K8S_AI_ADMIN_TOKEN", ""))
    parser.add_argument("--auth-enabled", action="store_true", default=_env_bool("K8S_AI_AUTH_ENABLED"))
    parser.add_argument("--expect-auth", action="store_true", default=_env_bool("K8S_AI_EXPECT_AUTH"))
    parser.add_argument("--static-only", action="store_true", help="run repo-only checks and skip live HTTP")
    parser.add_argument("--offline-ok", action="store_true", help="deprecated alias for --static-only")
    args = parser.parse_args()

    static_only = args.static_only or args.offline_ok
    expect_auth = args.expect_auth or args.auth_enabled

    errors = check_static()
    notes: list[str] = []
    if static_only:
        notes.append("live route/API checks skipped: static-only mode")
    else:
        live_errors, live_notes = check_live(args.base_url, args.admin_token, expect_auth)
        errors.extend(live_errors)
        notes.extend(live_notes)

    for note in notes:
        print("INFO " + note)
    if errors:
        print("route smoke failed:")
        for err in errors:
            print(f" - {err}")
        return 1
    mode = "static" if static_only else "live"
    auth_mode = "auth-aware" if expect_auth else "demo/open"
    print(f"route smoke passed ({mode}, {auth_mode}) for {len(ROUTES)} routes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
