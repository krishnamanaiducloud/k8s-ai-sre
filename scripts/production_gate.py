#!/usr/bin/env python3
"""Production-readiness gate for K8s AI SRE.

This is intentionally stricter than scripts/validate_pilot.py. It separates
repo-checkable readiness from external proof that cannot be manufactured from a
local checkout: target-cluster validation, auth-enabled smoke with a real token,
security review, SBOM/signing evidence, backup/restore drill, and OpenShift
validation where applicable.

Default mode reports blockers without failing the process for missing external
evidence. Use --strict in CI/release pipelines to fail when any blocker remains.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

if __package__:
    from . import production_evidence, scan_evidence
else:
    import production_evidence
    import scan_evidence


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "chart" / "k8s-ai-sre"
EVIDENCE_DIR = ROOT / ".deploy" / "evidence"


@dataclass
class GateResult:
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


def _run(cmd: list[str]) -> tuple[int, str]:
    if cmd[0] == "ruff" and not shutil.which("ruff"):
        cmd = [sys.executable, "-m", "ruff", *cmd[1:]]
    if cmd[0] == "helm" and not shutil.which("helm"):
        if not shutil.which("wsl"):
            return 127, "helm not found and WSL fallback is unavailable"
        script = "cd " + shlex.quote(_wsl_root()) + " && helm " + " ".join(shlex.quote(part) for part in cmd[1:])
        completed = subprocess.run(["wsl", "sh", "-lc", script], cwd=ROOT, text=True, capture_output=True)
        return completed.returncode, (completed.stdout + completed.stderr).strip()
    if shutil.which(cmd[0]) is None and cmd[0] not in {sys.executable, "python"}:
        return 127, f"{cmd[0]} not found"
    completed = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    return completed.returncode, (completed.stdout + completed.stderr).strip()


def _command_gate(name: str, cmd: list[str]) -> GateResult:
    rc, output = _run(cmd)
    if rc == 0:
        return GateResult("PASS", name, " ".join(cmd))
    detail = output.splitlines()[-1] if output else f"exit {rc}"
    return GateResult("FAIL", name, detail)


def _check_prod_values() -> GateResult:
    errors: list[str] = []
    for filename in ("values-prod.yaml", "values-production.yaml"):
        values = _load_yaml(CHART / filename)
        config = values.get("config", {})
        auth = config.get("auth", {})
        remediation = config.get("remediation", {})
        audit = config.get("audit", {})
        external_llm = config.get("externalLlm", {})
        checks = {
            "config.auth.enabled": auth.get("enabled") is True,
            "config.auth.readonlyOpen": auth.get("readonlyOpen") is False,
            "rbac.readSecrets": values.get("rbac", {}).get("readSecrets") is False,
            "networkPolicy.enabled": values.get("networkPolicy", {}).get("enabled") is True,
            "config.remediation.enabled": remediation.get("enabled") is False,
            "config.remediation.dryRun": remediation.get("dryRun") is True,
            "config.audit.enabled": audit.get("enabled") is True,
            "config.security.insecureDemoMode": config.get("security", {}).get("insecureDemoMode") is False,
            "config.externalLlm.enabled": external_llm.get("enabled") is False,
            "config.externalLlm.requireApiKey": external_llm.get("requireApiKey", True) is True,
        }
        for key, ok in checks.items():
            if not ok:
                errors.append(f"{filename}: unsafe {key}")
        if config.get("corsAllowOrigins") == "*":
            errors.append(f"{filename}: CORS must not be wildcard")
        if str(values.get("image", {}).get("tag", "")).lower() == "latest":
            errors.append(f"{filename}: image.tag must be pinned")
        if values.get("integrations", {}).get("secret", {}).get("externalLlmApiKey"):
            errors.append(f"{filename}: external LLM API key must not be committed in values")
    if errors:
        return GateResult("FAIL", "production Helm values", "; ".join(errors))
    return GateResult("PASS", "production Helm values", "auth, CORS, RBAC, NetworkPolicy, audit, external LLM, and remediation defaults are safe")


def _check_product_support_assets() -> GateResult:
    required = [
        ROOT / "docs" / "support-bundle.md",
        ROOT / "docs" / "customer-pilot-handoff.md",
        ROOT / "scripts" / "support_bundle.py",
    ]
    missing = [path.relative_to(ROOT).as_posix() for path in required if not path.exists()]
    if missing:
        return GateResult("FAIL", "product support assets", "missing: " + ", ".join(missing))
    rc, output = _run([sys.executable, "scripts/support_bundle.py", "--check"])
    if rc != 0:
        return GateResult("FAIL", "product support assets", output.splitlines()[-1] if output else f"exit {rc}")
    return GateResult("PASS", "product support assets", "support bundle and customer handoff assets are present")


def _check_ha_truthfulness() -> GateResult:
    limitations = (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8").lower()
    roadmap = (ROOT / "docs" / "persistence-ha-roadmap.md").read_text(encoding="utf-8").lower()
    overview = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    required = ("postgresql", "redis", "not implemented", "roadmap", "single")
    combined = re.sub(r"\s+", " ", "\n".join([limitations, roadmap, overview]))
    missing = [token for token in required if token not in combined]
    if missing:
        return GateResult("FAIL", "HA/persistence truthfulness", "missing limitation tokens: " + ", ".join(missing))
    return GateResult("PASS", "HA/persistence truthfulness", "docs do not overclaim PostgreSQL/Redis/HA readiness")


def _check_openwebui_manifest() -> GateResult:
    path = ROOT / "openwebui.yaml"
    if not path.exists():
        return GateResult("SKIPPED", "Open WebUI legacy manifest", "openwebui.yaml not present")
    text = path.read_text(encoding="utf-8")
    if "k8s-ai-agent.ai.svc.cluster.local" in text:
        return GateResult("FAIL", "Open WebUI legacy manifest", "still points at old k8s-ai-agent service")
    if "sre-k8s-ai-sre-ollama.ai.svc.cluster.local:11434" not in text:
        return GateResult("WARN", "Open WebUI legacy manifest", "manifest does not point at the default sre Ollama service")
    return GateResult("PASS", "Open WebUI legacy manifest", "optional manifest points at sre-k8s-ai-sre-ollama")


_RECORDS = {
    "auth-smoke": "auth-enabled production smoke",
    "target-cluster": "target cluster install evidence",
    "security-review": "security review evidence",
    "backup-restore": "backup/restore drill evidence",
    "signing": "image/chart signing evidence",
    "openshift": "OpenShift target-cluster validation",
}
_IDENTITY_ERRORS = (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError,
                    tarfile.TarError, subprocess.SubprocessError, yaml.YAMLError)


def _release_images() -> dict[str, str | None]:
    """Read the release inventory from the chart and the remote deployment."""
    values = _load_yaml(CHART / "values.yaml")
    metadata = _load_yaml(CHART / "Chart.yaml")
    app_version = metadata["appVersion"]
    if metadata["version"] != app_version:
        raise ValueError("chart and application versions must match")
    main = values["image"]
    repo = main["repository"].removeprefix("docker.io/")
    curl = values["tests"]["image"]
    if main["tag"] != scan_evidence.production_tag(app_version):
        raise ValueError("release image tag does not match the app version")
    fields = ("repository", "tag", "digest")
    warmup = values["ollama"]["modelPull"]["image"]
    if (curl["repository"] != main["repository"] or curl["tag"] != f"{app_version}-curl"
            or any(curl[k] != warmup[k] for k in fields) or not scan_evidence.DIGEST.fullmatch(curl["digest"])):
        raise ValueError("Helm helper references must use the same pinned curl image")
    for filename in ("values-prod.yaml", "values-production.yaml"):
        override = _load_yaml(CHART / filename).get("image", {})
        if any(key in override and override[key] != main.get(key) for key in fields):
            raise ValueError(f"{filename} overrides the scanned release image")
    docs = yaml.safe_load_all((ROOT / "app" / "k8s-remote-agent.yaml").read_text(encoding="utf-8"))
    remote, = [c["image"] for doc in docs if doc and doc.get("kind") == "Deployment"
               for c in doc["spec"]["template"]["spec"]["containers"] if c["name"] == "remote-agent"]
    if not remote.endswith(f":{app_version}-hardened"):
        raise ValueError("remote-agent deployment must use a hardened release image")
    return {
        f"{repo}:{main['tag']}": main.get("digest") or None,
        f"{repo}:{app_version}-debug": None,
        f"{repo}:{curl['tag']}": curl["digest"],
        remote.removeprefix("docker.io/"): None,
    }


def _scan_gates(directory: Path, capture: bool = False, reviewed: dict[str, str] | None = None) -> list[GateResult]:
    try:
        images = _release_images()
        if len(images) != 4:
            raise ValueError("expected four distinct release images")
        if reviewed and images.keys() != reviewed.keys():
            raise ValueError("release images changed after evidence review")
    except (OSError, KeyError, ValueError, TypeError, AttributeError, yaml.YAMLError) as exc:
        return [GateResult("BLOCKED", "release image inventory", str(exc))]
    gates = []
    for image, expected_digest in images.items():
        name = f"SBOM and raw scans for {image}"
        try:
            if capture:
                scan_evidence.capture(image, directory)
            digest = scan_evidence.verify(image, directory, expected_digest)
            if reviewed and reviewed[image] != digest:
                raise ValueError("image changed after evidence review")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            gates.append(GateResult("BLOCKED", name, str(exc)))
        else:
            gates.append(GateResult("PASS", name, f"{digest} verified, no unresolved findings across four reports"))
    return gates


def _release_identity(package: Path | None) -> dict:
    if package is None:
        version = _load_yaml(CHART / "Chart.yaml")["version"]
        package = ROOT / ".deploy" / "release" / f"k8s-ai-sre-{version}.tgz"
    return production_evidence.identity(CHART, package, _release_images())


def _external_evidence_gates(include_openshift: bool, directory: Path, package: Path | None,
                             reviewed: dict[str, str] | None = None) -> list[GateResult]:
    gates = []
    targets = {}
    release = None
    error = None
    for category, name in _RECORDS.items():
        if category == "openshift" and not include_openshift:
            continue
        prefixes = ("signing", "cosign") if category == "signing" else (category,)
        matches = sorted(path for prefix in prefixes for suffix in ("md", "txt")
                         for path in directory.glob(f"{prefix}*.{suffix}"))
        if not matches:
            gates.append(GateResult("BLOCKED", name, f"missing evidence under {directory}"))
            continue
        if len(matches) != 1:
            gates.append(GateResult("BLOCKED", name, "ambiguous evidence, select one release directory"))
            continue
        if release is None and error is None:
            try:
                release = _release_identity(package)
                if reviewed is not None:
                    reviewed.update(release["images"])
            except _IDENTITY_ERRORS as exc:
                error = f"cannot identify release: {exc}"
        if error:
            gates.append(GateResult("BLOCKED", name, error))
            continue
        try:
            targets[name] = production_evidence.read_report(matches[0], category, release)
        except (OSError, ValueError, OverflowError) as exc:
            gates.append(GateResult("BLOCKED", name, str(exc)))
        else:
            gates.append(GateResult("PASS", name, matches[0].name))
    if len(set(targets.values())) > 1:
        for gate in gates:
            if gate.name in targets:
                gate.status, gate.detail = "BLOCKED", "reports refer to different deployment targets"
    return gates


def _write_evidence_readme(directory: Path) -> GateResult:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "README.md"
    target.write_text(
        """# Production Evidence Folder

See `docs/PRODUCTION_EVIDENCE.md` for the required fields and the release identity command.
Keep one report per category in a directory for one production target and release.
Use `--evidence-dir` to select this directory and `--chart-package` for the reviewed archive.

Required evidence examples:

- `auth-smoke-YYYYMMDD.txt`: auth-enabled smoke output with protected endpoints accepting a token.
- `target-cluster-YYYYMMDD.md`: install, health, routes and RCA results from the production target.
- `security-review-YYYYMMDD.md`: customer/internal security review sign-off and residual risks.
- `backup-restore-YYYYMMDD.md`: backup and restore drill result for the selected persistence mode.
- Run `python scripts/production_gate.py --capture-scans --scans-only` on the trusted builder
  with all four local Docker images and pre-updated Trivy and Grype databases.
  Keep the complete `scans/` folder, including the capture records and raw reports.
  The gate checks the local Docker IDs, a Syft CycloneDX inventory, Trivy and Grype
  image scans, Grype on the SBOM and Grype on all layers. Scans expire in 24 hours
  and vulnerability databases in 72 hours. Recheck with `--strict` before release.
- `cosign-verify-YYYYMMDD.txt`: image/chart signing or verification output.
- `openshift-YYYYMMDD.md`: OpenShift validation output when OpenShift is in scope.
""",
        encoding="utf-8",
    )
    return GateResult("PASS", "production evidence template", str(target))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run production-readiness checks.")
    parser.add_argument("--strict", action="store_true", help="fail when external evidence blockers remain")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of human-readable output")
    parser.add_argument("--include-openshift", action="store_true", help="require OpenShift validation evidence")
    parser.add_argument("--write-evidence-template", action="store_true", help="write .deploy/evidence/README.md")
    parser.add_argument("--evidence-dir", type=Path, default=EVIDENCE_DIR, help="production records for one target and build")
    parser.add_argument("--chart-package", type=Path, help="reviewed Helm archive, defaults to the local release package")
    parser.add_argument("--release-identity", action="store_true", help="print release identity JSON only, without approval")
    parser.add_argument("--scan-dir", type=Path, default=EVIDENCE_DIR / "scans", help="directory for raw scan evidence")
    parser.add_argument("--capture-scans", action="store_true", help="scan local Docker images with cached databases")
    parser.add_argument("--scans-only", action="store_true", help="check only release scans and fail on any blocker")
    args = parser.parse_args()
    if args.release_identity:
        if args.strict or args.capture_scans or args.scans_only or args.write_evidence_template:
            parser.error("--release-identity cannot substitute for release checks or evidence capture")
        try:
            print(json.dumps(_release_identity(args.chart_package), indent=2, sort_keys=True))
        except _IDENTITY_ERRORS as exc:
            parser.error(f"cannot identify release: {exc}")
        return 0

    results: list[GateResult] = []
    reviewed: dict[str, str] = {}
    if args.write_evidence_template:
        results.append(_write_evidence_readme(args.evidence_dir))

    if not args.scans_only:
        results.extend([
            _command_gate("pilot static validation", [sys.executable, "scripts/validate_pilot.py", "--static-only"]),
            _command_gate("ruff app", ["ruff", "check", "app/"]),
            _command_gate("api.py py_compile", [sys.executable, "-m", "py_compile", "app/api.py"]),
            _command_gate("helm lint", ["helm", "lint", "chart/k8s-ai-sre"]),
            _command_gate("helm profile templates", [sys.executable, "scripts/helm_profile_tests.py"]),
            _command_gate("demo lab static", [sys.executable, "scripts/demo_lab_validate.py"]),
            _command_gate("demo RCA static", [sys.executable, "scripts/demo_rca_smoke.py", "--static-only"]),
            _check_prod_values(),
            _check_product_support_assets(),
            _check_ha_truthfulness(),
            _check_openwebui_manifest(),
        ])
        results.extend(_external_evidence_gates(args.include_openshift, args.evidence_dir, args.chart_package, reviewed))
    results.extend(_scan_gates(args.scan_dir, args.capture_scans, reviewed))

    fail_count = sum(1 for result in results if result.status == "FAIL")
    blocked_count = sum(1 for result in results if result.status == "BLOCKED")

    if args.json:
        print(json.dumps([asdict(result) for result in results], indent=2))
    else:
        for result in results:
            print(f"{result.status:7} {result.name}: {result.detail}")
        print("")
        if fail_count:
            print(f"production gate failed: {fail_count} repo check(s) failed")
        elif blocked_count:
            print(f"production gate blocked: {blocked_count} external evidence gate(s) remain")
        else:
            print("scan gate passed" if args.scans_only else "production gate passed")

    if fail_count:
        return 1
    if blocked_count and (args.strict or args.scans_only or args.capture_scans):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
