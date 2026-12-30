#!/usr/bin/env python3
"""Create a redacted support bundle for pilot/customer troubleshooting.

Default mode is repo/static only and does not require Kubernetes, Helm, Ollama,
or a running app. Use --live when intentionally collecting target-cluster
details for a support handoff.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / ".deploy" / "support"
REDACTION_PATTERNS = [
    (re.compile(r"(?i)(token|password|passwd|secret|api[_-]?key|authorization)(\s*[:=]\s*)(?:Bearer\s+)?([^\s,;]+)"), r"\1\2<redacted>"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(--from-literal=[^=\s]*(?:token|password|secret|key)[^=]*=)[^\s]+"), r"\1<redacted>"),
]


def _wsl_root() -> str:
    resolved = str(ROOT.resolve()).replace("\\", "/")
    if len(resolved) > 1 and resolved[1] == ":":
        return f"/mnt/{resolved[0].lower()}{resolved[2:]}"
    return resolved


def _redact(text: str) -> str:
    redacted = text
    for pattern, replacement in REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def _run(cmd: list[str], *, timeout: int = 45, allow_missing: bool = True) -> tuple[int, str]:
    if cmd[0] == "helm" and not shutil.which("helm") and shutil.which("wsl"):
        script = "cd " + shlex.quote(_wsl_root()) + " && helm " + " ".join(shlex.quote(part) for part in cmd[1:])
        cmd = ["wsl", "sh", "-lc", script]
    if cmd[0] == "kubectl" and not shutil.which("kubectl") and shutil.which("wsl"):
        script = "kubectl " + " ".join(shlex.quote(part) for part in cmd[1:])
        cmd = ["wsl", "sh", "-lc", script]
    if cmd[0] not in {sys.executable, "python"} and shutil.which(cmd[0]) is None:
        if allow_missing:
            return 127, f"{cmd[0]} not found"
        raise FileNotFoundError(cmd[0])
    try:
        completed = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, timeout=timeout)
        output = (completed.stdout + completed.stderr).strip()
        return completed.returncode, _redact(output)
    except subprocess.TimeoutExpired as exc:
        output = ((exc.stdout or "") + (exc.stderr or "")).strip()
        return 124, _redact(output + f"\nTIMEOUT after {timeout}s")


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_redact(content), encoding="utf-8")


def _copy_if_exists(src: Path, dest: Path) -> None:
    if src.exists() and src.is_file():
        _write(dest, src.read_text(encoding="utf-8", errors="replace"))


def _command_file(root: Path, relative: str, cmd: list[str], *, timeout: int = 45) -> None:
    rc, output = _run(cmd, timeout=timeout)
    text = "+ " + " ".join(shlex.quote(part) for part in cmd) + f"\nexit_code={rc}\n\n{output}\n"
    _write(root / relative, text)


def _collect_static(bundle_root: Path) -> None:
    metadata = {
        "schema": "k8s-ai-sre-support-bundle.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "static",
        "repo": str(ROOT),
    }
    _write(bundle_root / "metadata.json", json.dumps(metadata, indent=2))
    _command_file(bundle_root, "repo/git-status.txt", ["git", "status", "--short"])
    _command_file(bundle_root, "repo/git-diff-stat.txt", ["git", "diff", "--stat"], timeout=30)
    _command_file(bundle_root, "validation/route-smoke-static.txt", [sys.executable, "scripts/route_smoke.py", "--static-only"])
    _command_file(bundle_root, "validation/demo-rca-static.txt", [sys.executable, "scripts/demo_rca_smoke.py", "--static-only"])
    _command_file(bundle_root, "validation/helm-lint.txt", ["helm", "lint", "chart/k8s-ai-sre"])
    _command_file(bundle_root, "validation/helm-profile-tests.txt", [sys.executable, "scripts/helm_profile_tests.py"], timeout=180)
    _command_file(bundle_root, "validation/pilot-static.txt", [sys.executable, "scripts/validate_pilot.py", "--static-only"], timeout=180)
    _command_file(bundle_root, "validation/production-gate.txt", [sys.executable, "scripts/production_gate.py"], timeout=240)
    _command_file(
        bundle_root,
        "product/feature-maturity.json",
        [
            sys.executable,
            "-c",
            (
                "import json, sys; sys.path.insert(0, 'app'); "
                "from api import app; import feature_maturity; "
                "print(json.dumps(feature_maturity.evaluate(app), indent=2))"
            ),
        ],
        timeout=120,
    )

    for source in [
        "README.md",
        "docs/known-limitations.md",
        "docs/production-readiness.md",
        "docs/troubleshooting.md",
        "docs/customer-pilot-handoff.md",
        "chart/k8s-ai-sre/Chart.yaml",
        "chart/k8s-ai-sre/values.yaml",
        "chart/k8s-ai-sre/values-kind.yaml",
        "chart/k8s-ai-sre/values-prod.yaml",
        "chart/k8s-ai-sre/values-production.yaml",
    ]:
        _copy_if_exists(ROOT / source, bundle_root / "files" / source)


def _collect_live(bundle_root: Path, namespace: str, release: str, base_url: str, admin_token: str, expect_auth: bool) -> None:
    _write(bundle_root / "LIVE_COLLECTION_NOTICE.txt", "Live collection was requested. Outputs are redacted best-effort.\n")
    _command_file(bundle_root, "live/kubectl-version.txt", ["kubectl", "version", "--short"], timeout=30)
    _command_file(bundle_root, "live/nodes.txt", ["kubectl", "get", "nodes", "-o", "wide"], timeout=30)
    _command_file(bundle_root, "live/pods.txt", ["kubectl", "-n", namespace, "get", "pods", "-o", "wide"], timeout=30)
    _command_file(bundle_root, "live/events.txt", ["kubectl", "-n", namespace, "get", "events", "--sort-by=.lastTimestamp"], timeout=45)
    _command_file(bundle_root, "live/app-logs.txt", ["kubectl", "-n", namespace, "logs", f"deploy/{release}-k8s-ai-sre", "--tail=500"], timeout=60)
    _command_file(bundle_root, "live/helm-status.txt", ["helm", "status", release, "-n", namespace], timeout=30)
    _command_file(bundle_root, "live/helm-values.txt", ["helm", "get", "values", release, "-n", namespace, "--all"], timeout=30)

    route_cmd = [sys.executable, "scripts/route_smoke.py", "--base-url", base_url]
    if admin_token:
        route_cmd.extend(["--admin-token", admin_token])
    if expect_auth:
        route_cmd.append("--expect-auth")
    _command_file(bundle_root, "live/route-smoke.txt", route_cmd, timeout=90)


def _zip_dir(source: Path, target: Path) -> None:
    with ZipFile(target, "w", ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(source).as_posix())


def _check() -> int:
    required = [
        ROOT / "docs" / "support-bundle.md",
        ROOT / "docs" / "customer-pilot-handoff.md",
        ROOT / "scripts" / "support_bundle.py",
    ]
    missing = [str(path.relative_to(ROOT)) for path in required if not path.exists()]
    if missing:
        print("FAIL support bundle assets missing: " + ", ".join(missing))
        return 1
    sample = "Authorization: Bearer abc123\npassword: secret\nEXTERNAL_LLM_API_KEY=secret"
    redacted = _redact(sample)
    if "abc123" in redacted or "password: secret" in redacted or "API_KEY=secret" in redacted:
        print("FAIL support bundle redaction smoke failed")
        return 1
    print("PASS support bundle static check")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a redacted K8s AI SRE support bundle.")
    parser.add_argument("--check", action="store_true", help="validate support-bundle assets without writing an archive")
    parser.add_argument("--static-only", action="store_true", help="skip Kubernetes/API live collection")
    parser.add_argument("--live", action="store_true", help="collect live Kubernetes/API details")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--namespace", default=os.environ.get("K8S_AI_NAMESPACE", "ai"))
    parser.add_argument("--release", default=os.environ.get("K8S_AI_RELEASE", "sre"))
    parser.add_argument("--base-url", default=os.environ.get("K8S_AI_BASE_URL", "http://localhost:8800"))
    parser.add_argument("--admin-token", default=os.environ.get("K8S_AI_ADMIN_TOKEN", ""))
    parser.add_argument("--expect-auth", action="store_true", default=os.environ.get("K8S_AI_EXPECT_AUTH", "").lower() == "true")
    args = parser.parse_args()

    if args.check:
        return _check()

    output_dir = args.output if args.output.is_absolute() else ROOT / args.output
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bundle_name = f"k8s-ai-sre-support-{stamp}"
    with tempfile.TemporaryDirectory(prefix=bundle_name + "-") as tmp:
        bundle_root = Path(tmp) / bundle_name
        bundle_root.mkdir(parents=True)
        _collect_static(bundle_root)
        if args.live and not args.static_only:
            _collect_live(bundle_root, args.namespace, args.release, args.base_url, args.admin_token, args.expect_auth)
        else:
            _write(bundle_root / "live/SKIPPED.txt", "Live collection skipped. Re-run with --live when a cluster/API is available.\n")
        target = output_dir / f"{bundle_name}.zip"
        _zip_dir(bundle_root, target)
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
