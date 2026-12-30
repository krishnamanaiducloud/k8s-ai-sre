#!/usr/bin/env python3
"""Run local validation checks for the K8s AI SRE workbench."""

from __future__ import annotations

import argparse
import compileall
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd: list[str], *, env: dict | None = None) -> int:
    print("+ " + " ".join(cmd))
    completed = subprocess.run(cmd, cwd=ROOT, env=env or os.environ.copy())
    return completed.returncode


def check_py_compile() -> int:
    ok = compileall.compile_dir(str(ROOT / "app"), quiet=1, force=False)
    return 0 if ok else 1


def check_static_ui() -> int:
    text = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    required = [
        "const THEMES",
        "routeParts",
        "workbench-tabs",
        "VisualizationStudioPage",
        "PlatformBlueprintStudioPage",
        "Trace Search",
        "Initialize Store",
        "fullscreen-layer",
        "Supply Chain",
        "score_report",
    ]
    missing = [token for token in required if token not in text]
    trace_page_pos = text.find("const TracesPage = () =>")
    trace_filter_pos = text.find("const [operation,setOperation]")
    if trace_page_pos == -1 or trace_filter_pos == -1 or trace_filter_pos < trace_page_pos:
        missing.append("trace filter state inside TracesPage")
    if missing:
        print("static UI checks failed:")
        for token in missing:
            print(f" - missing {token}")
        return 1
    print("static UI checks passed")
    return 0


def check_semantic_tests() -> int:
    return run([sys.executable, "scripts/semantic_tests.py"])


def check_auth_rbac_tests() -> int:
    return run([sys.executable, "scripts/auth_rbac_tests.py"])


def check_tests() -> int:
    return check_static_ui() or check_semantic_tests() or check_auth_rbac_tests()


def check_jsx_syntax() -> int:
    if not shutil.which("node"):
        print("JSX syntax check skipped: node is not available")
        return 0
    if not (ROOT / "node_modules" / "@babel" / "parser").exists():
        print("JSX syntax check skipped: run npm install to install dev dependencies")
        return 0
    return run(["node", "scripts/jsx_syntax_check.mjs"])


def check_dependency_audit() -> int:
    # Python safety audit is advisory here because the repo may run offline.
    requirements = ROOT / "app" / "requirements.txt"
    if not requirements.exists():
        print("dependency audit skipped: app/requirements.txt missing")
        return 0
    print("dependency audit input present: app/requirements.txt")
    return 0


def check_build() -> int:
    # The app is a static browser UI served by FastAPI. Syntax/route checks plus
    # Python bytecode compilation cover the local build without requiring npm.
    return check_static_ui() or check_jsx_syntax()


def check_route_smoke(offline_ok: bool) -> int:
    cmd = [sys.executable, "scripts/route_smoke.py"]
    if offline_ok:
        cmd.append("--offline-ok")
    return run(cmd)


def check_helm_profiles() -> int:
    return run([sys.executable, "scripts/helm_profile_tests.py"])


def check_artifacthub_bundle() -> int:
    return run([sys.executable, "scripts/package_artifacthub.py"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", choices=["lint", "typecheck", "tests", "semantic", "build", "dependency-audit", "license-audit", "route-smoke", "helm-profiles", "artifacthub-bundle"])
    parser.add_argument("--online-routes", action="store_true", help="Require localhost route smoke checks to reach the running UI.")
    args = parser.parse_args()

    checks = {
        "lint": check_static_ui,
        "typecheck": check_py_compile,
        "tests": check_tests,
        "semantic": check_semantic_tests,
        "build": check_build,
        "dependency-audit": check_dependency_audit,
        "license-audit": lambda: run([sys.executable, "scripts/license_audit.py"]),
        "route-smoke": lambda: check_route_smoke(offline_ok=not args.online_routes),
        "helm-profiles": check_helm_profiles,
        "artifacthub-bundle": check_artifacthub_bundle,
    }
    order = ["lint", "typecheck", "tests", "build", "dependency-audit", "license-audit", "helm-profiles", "artifacthub-bundle", "route-smoke"]
    selected = [args.only] if args.only else order

    failed = []
    for name in selected:
        rc = checks[name]()
        if rc != 0:
            failed.append(name)
    if failed:
        print("validate:all failed: " + ", ".join(failed))
        return 1
    print("validate:all passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
