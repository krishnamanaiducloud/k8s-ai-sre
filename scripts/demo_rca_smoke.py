#!/usr/bin/env python3
"""Smoke check for the deterministic CrashLoopBackOff RCA demo.

Default mode is static and does not call kubectl or the API. Use --live for an
actual pilot rehearsal, or --strict-live to fail when live prerequisites are not
available.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "demo" / "crashloop-app"
NAMESPACE = "ai-demo"
WORKLOAD = "crashloop-app"

CONTRACT_SAMPLE = {
    "summary": "crashloop-app is failing in namespace ai-demo.",
    "root_cause": "The container command exits with status 1.",
    "evidence": ["Pod waiting reason is CrashLoopBackOff.", "Events include BackOff restarts."],
    "recommended_action": "Fix the command or image and roll out the corrected Deployment.",
    "validation_commands": ["kubectl -n ai-demo rollout status deployment/crashloop-app"],
    "rollback_plan": "kubectl -n ai-demo rollout undo deployment/crashloop-app or run ./demo/lab.sh cleanup crashloop-app",
}


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _run(cmd: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, timeout=timeout)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def check_static() -> list[str]:
    errors: list[str] = []
    required = ["namespace.yaml", "deployment.yaml", "service.yaml", "README.md"]
    for name in required:
        if not (SCENARIO / name).exists():
            errors.append(f"missing demo/crashloop-app/{name}")
    if errors:
        return errors

    deployment = _read(SCENARIO / "deployment.yaml")
    for token in (NAMESPACE, WORKLOAD, "exit 1", "busybox"):
        if token not in deployment:
            errors.append(f"deployment manifest missing token: {token}")

    readme = _read(SCENARIO / "README.md").lower()
    required_readme_terms = {
        "deploy command": ("deploy", "./demo/lab.sh deploy crashloop-app"),
        "expected symptom": ("expected kubernetes symptom", "crashloopbackoff"),
        "expected RCA": ("expected ai rca", "root cause", "evidence"),
        "safe fix": ("safe fix",),
        "validation command": ("validate", "kubectl"),
        "cleanup command": ("cleanup", "./demo/lab.sh cleanup crashloop-app"),
    }
    for label, terms in required_readme_terms.items():
        if not all(term in readme for term in terms):
            errors.append(f"demo/crashloop-app/README.md missing {label}")

    contract_errors = validate_response_contract(CONTRACT_SAMPLE, label="static contract sample")
    errors.extend(contract_errors)
    return errors


def validate_response_contract(payload: object, *, label: str = "RCA response") -> list[str]:
    text = json.dumps(payload, sort_keys=True).lower()
    expected = {
        "summary": ("summary",),
        "root cause or likely cause": ("root_cause", "root cause", "likely cause", "cause"),
        "evidence": ("evidence",),
        "recommended action": ("recommended", "fix", "action", "remediation"),
        "validation command": ("validation", "validate", "rollout status", "kubectl"),
        "rollback or cleanup command": ("rollback", "cleanup", "rollout undo"),
    }
    errors: list[str] = []
    for field, options in expected.items():
        if not any(option in text for option in options):
            errors.append(f"{label} missing {field}")
    return errors


def check_kubectl(strict: bool) -> tuple[list[str], list[str], str]:
    errors: list[str] = []
    notes: list[str] = []
    if not shutil.which("kubectl"):
        msg = "kubectl not found; skipped cluster state check"
        (errors if strict else notes).append(msg)
        return errors, notes, ""
    result = _run(["kubectl", "-n", NAMESPACE, "get", "deployment", WORKLOAD, "-o", "json"], timeout=15)
    if result.returncode != 0:
        msg = "demo workload not found; run: ./demo/lab.sh deploy crashloop-app"
        (errors if strict else notes).append(msg)
        return errors, notes, ""
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        errors.append("kubectl deployment output was not JSON")
        return errors, notes, ""
    replicas = payload.get("spec", {}).get("replicas", 0)
    if replicas < 1:
        errors.append("crashloop-app deployment has no replicas")
        return errors, notes, ""

    pod_result = _run(["kubectl", "-n", NAMESPACE, "get", "pods", "-l", f"app={WORKLOAD}", "-o", "json"], timeout=15)
    if pod_result.returncode != 0:
        msg = "unable to list crashloop-app pods"
        (errors if strict else notes).append(msg)
        return errors, notes, ""
    try:
        pod_payload = json.loads(pod_result.stdout)
    except json.JSONDecodeError:
        errors.append("kubectl pod output was not JSON")
        return errors, notes, ""

    items = pod_payload.get("items", [])
    if not items:
        msg = "crashloop-app deployment exists but no pods were found yet"
        (errors if strict else notes).append(msg)
        return errors, notes, ""

    pod = items[0]
    pod_name = pod.get("metadata", {}).get("name", "")
    statuses = pod.get("status", {}).get("containerStatuses", [])
    status_text = json.dumps(statuses).lower()
    if not any(token in status_text for token in ("crashloopbackoff", "backoff", "error", "terminated", "exitcode")):
        notes.append("crashloop-app pod exists but has not reached a visible failure state yet")
    return errors, notes, f"{NAMESPACE}/{pod_name}" if pod_name else ""


def call_analyze(base_url: str, admin_token: str, strict: bool, expect_auth: bool, pod_ref: str = "") -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    target = pod_ref or f"deployment {WORKLOAD} in namespace {NAMESPACE}"
    question = (
        f"Why is pod {target} failing? "
        "Include summary, severity, root cause, confidence, evidence, timeline, "
        "blast radius, recommended fix, validation commands, rollback plan, and prevention."
    )
    body = json.dumps({"question": question, "stream": False}).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "k8s-ai-sre-demo-rca-smoke/1.0"}
    if admin_token:
        headers["Authorization"] = f"Bearer {admin_token}"
    req = urllib.request.Request(base_url.rstrip("/") + "/api/analyze", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=45) as res:
            payload = json.loads(res.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and expect_auth and not admin_token:
            msg = "live /api/analyze returned HTTP 401 as expected for auth-enabled mode without a token"
            (errors if strict else notes).append(msg)
            return errors, notes
        errors.append(f"live /api/analyze returned HTTP {exc.code}")
        return errors, notes
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        msg = f"live /api/analyze check unavailable: {exc}"
        (errors if strict else notes).append(msg)
        return errors, notes

    errors.extend(validate_response_contract(payload, label="live RCA response"))
    text = json.dumps(payload, sort_keys=True).lower()
    semantic_checks = {
        "demo workload name": (WORKLOAD,),
        "demo namespace": (NAMESPACE,),
        "failure evidence": ("crashloopbackoff", "back-off", "backoff", "exit code", "intentional pilot failure", "restarts"),
    }
    for label, terms in semantic_checks.items():
        if not any(term in text for term in terms):
            errors.append(f"live RCA response missing {label}")
    return errors, notes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.environ.get("K8S_AI_BASE_URL", "http://localhost:8800"))
    parser.add_argument("--admin-token", default=os.environ.get("K8S_AI_ADMIN_TOKEN", ""))
    parser.add_argument("--expect-auth", action="store_true", default=_truthy(os.environ.get("K8S_AI_EXPECT_AUTH")))
    parser.add_argument("--static-only", action="store_true", help="validate static demo contract only")
    parser.add_argument("--live", action="store_true", help="run live kubectl/API checks when available")
    parser.add_argument("--strict-live", action="store_true", help="fail if kubectl/API checks are unavailable")
    args = parser.parse_args()

    errors = check_static()
    notes: list[str] = []
    live_requested = args.live or args.strict_live

    if args.static_only or not live_requested:
        notes.append("live demo RCA checks skipped: static-only mode")
    else:
        kubectl_errors, kubectl_notes, pod_ref = check_kubectl(args.strict_live)
        errors.extend(kubectl_errors)
        notes.extend(kubectl_notes)
        if args.strict_live or pod_ref:
            live_errors, live_notes = call_analyze(
                args.base_url,
                args.admin_token,
                args.strict_live,
                args.expect_auth,
                pod_ref,
            )
            errors.extend(live_errors)
            notes.extend(live_notes)
        else:
            notes.append("live /api/analyze check skipped because the demo workload is not confirmed")

    for note in notes:
        print("INFO " + note)
    if errors:
        print("demo RCA smoke failed:")
        for error in errors:
            print(f" - {error}")
        return 1
    mode = "live" if live_requested and not args.static_only else "static"
    print(f"demo RCA smoke passed ({mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
