#!/usr/bin/env python3
"""Prepare a local pilot release candidate without publishing by default."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

if __package__:
    from . import scan_evidence
else:
    import scan_evidence


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "chart" / "k8s-ai-sre"
DEFAULT_OUTPUT = ROOT / ".deploy" / "release"


def _wsl_root() -> str:
    resolved = str(ROOT.resolve()).replace("\\", "/")
    if len(resolved) > 1 and resolved[1] == ":":
        return f"/mnt/{resolved[0].lower()}{resolved[2:]}"
    return resolved


def _wsl_path(path: Path) -> str:
    resolved = str(path.resolve()).replace("\\", "/")
    if len(resolved) > 1 and resolved[1] == ":":
        return f"/mnt/{resolved[0].lower()}{resolved[2:]}"
    return resolved


def _run(cmd: list[str], *, required: bool = True) -> int:
    print("+ " + " ".join(str(part) for part in cmd))
    completed = subprocess.run(cmd, cwd=ROOT)
    if completed.returncode and required:
        raise SystemExit(completed.returncode)
    return completed.returncode


def _run_helm(args: list[str], *, required: bool = True) -> int:
    if shutil.which("helm"):
        return _run(["helm", *args], required=required)
    if shutil.which("wsl"):
        script = "cd " + shlex.quote(_wsl_root()) + " && helm " + " ".join(shlex.quote(arg) for arg in args)
        return _run(["wsl", "sh", "-lc", script], required=required)
    if required:
        raise SystemExit("helm is required. Install Helm locally or use WSL with Helm available.")
    print("SKIP helm " + " ".join(args) + ": helm not found")
    return 0


def _wsl_tool_available(name: str) -> bool:
    if not shutil.which("wsl"):
        return False
    completed = subprocess.run(
        ["wsl", "sh", "-lc", "command -v " + shlex.quote(name)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    return completed.returncode == 0


def _chart_field(name: str) -> str:
    text = (CHART / "Chart.yaml").read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(name)}:\s*\"?([^\"\n]+)\"?\s*$", text, re.MULTILINE)
    if not match:
        raise SystemExit(f"Chart.yaml missing {name}")
    return match.group(1).strip()


def _write_release_notes(output: Path, version: str, image: str) -> None:
    text = f"""# K8s AI SRE {version} Release Notes

Generated: {datetime.now(timezone.utc).isoformat()}

## Pilot Value

K8s AI SRE reduces Kubernetes incident investigation time with evidence-based
RCA, local/on-prem AI, and safe remediation recommendations.

## Image

`{image}`

## Validation

- `python scripts/validate_pilot.py --static-only`
- `helm lint chart/k8s-ai-sre`
- `python scripts/helm_profile_tests.py`
- `python scripts/demo_lab_validate.py`
- `python scripts/demo_rca_smoke.py --static-only`
- `python scripts/production_gate.py`
- `python scripts/support_bundle.py --check`

## Known Limitations

- SQLite/local persistence remains the default.
- PostgreSQL/Redis HA is roadmap unless explicitly configured.
- Production-grade status requires `python scripts/production_gate.py --strict`
  with real external evidence under `.deploy/evidence/`.
- Customer handoff should include a reviewed support bundle from
  `python scripts/support_bundle.py --live`.
- Ollama requires sufficient local CPU/RAM/GPU resources.
- OpenShift support is documented as pilot/preview unless validated in the
  target customer cluster.

## Upgrade Notes

Use Helm and keep remediation dry-run unless explicitly approved.
"""
    (output / "RELEASE_NOTES.md").write_text(text, encoding="utf-8")


def _release_tags(chart_version: str, app_version: str) -> tuple[str, str]:
    if not all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in (chart_version, app_version)):
        raise SystemExit("Stable, three-part chart and application versions are required")
    if chart_version != app_version:
        raise SystemExit("Chart and application versions must match")
    tag = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))["image"]["tag"]
    if tag != scan_evidence.production_tag(app_version):
        raise SystemExit("Default chart image must reference the versioned hardened tag")
    return tag, f"{app_version}-debug"


def _write_publish_commands(output: Path, args: argparse.Namespace) -> None:
    # Both entry points go through the same release checks. No raw push
    # commands in the generated helper, even for a packaging-only run.
    cli = ["python3", "scripts/release_prepare.py", "--publish", "--skip-image",
           "--output", _wsl_path(output), "--registry", args.registry, "--namespace", args.namespace,
           "--image-name", args.image_name, "--scan-dir", _wsl_path(args.scan_dir),
           "--evidence-dir", _wsl_path(args.evidence_dir)]
    if args.include_openshift:
        cli.append("--include-openshift")
    text = ("#!/usr/bin/env bash\nset -euo pipefail\n"
            "# Requires explicit RELEASE_PUBLISH=true and a successful strict gate.\n"
            f"cd {shlex.quote(_wsl_root())}\nexec {shlex.join(cli)}\n")
    (output / "publish-commands.sh").write_text(text, encoding="utf-8")


def _generate_sbom(output: Path, image: str) -> None:
    if shutil.which("syft"):
        _run(["syft", image, "-o", f"spdx-json={output / 'sbom.spdx.json'}"], required=False)
        return
    if _wsl_tool_available("syft"):
        target = "spdx-json=" + _wsl_path(output / "sbom.spdx.json")
        script = "cd " + shlex.quote(_wsl_root()) + " && syft " + shlex.quote(image) + " -o " + shlex.quote(target)
        _run(["wsl", "sh", "-lc", script], required=False)
        return
    if shutil.which("trivy"):
        _run(["trivy", "image", "--format", "cyclonedx", "--output", str(output / "sbom.cdx.json"), image], required=False)
        return
    if _wsl_tool_available("trivy"):
        target = _wsl_path(output / "sbom.cdx.json")
        script = (
            "cd " + shlex.quote(_wsl_root())
            + " && trivy image --format cyclonedx --output "
            + shlex.quote(target) + " " + shlex.quote(image)
        )
        _run(["wsl", "sh", "-lc", script], required=False)
        return
    (output / "SBOM_NOT_GENERATED.md").write_text(
        "Install syft or trivy to generate an image SBOM during release preparation.\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare a local pilot release candidate.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--registry", default=os.environ.get("REGISTRY", "registry-1.docker.io"))
    parser.add_argument("--namespace", default=os.environ.get("DOCKERHUB_NAMESPACE", "mohankrishna999"))
    parser.add_argument("--image-name", default=os.environ.get("IMAGE_NAME", "k8s-ai-agent"))
    parser.add_argument("--skip-validate", action="store_true")
    parser.add_argument("--skip-image", action="store_true")
    parser.add_argument("--scan-dir", type=Path, default=ROOT / ".deploy" / "evidence" / "scans")
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / ".deploy" / "evidence")
    parser.add_argument("--include-openshift", action="store_true", help="also require OpenShift production evidence")
    parser.add_argument("--publish", action="store_true", help="Publish only when RELEASE_PUBLISH=true is also set.")
    args = parser.parse_args()

    chart_version = _chart_field("version")
    app_version = _chart_field("appVersion")
    tags = _release_tags(chart_version, app_version)
    registry = "docker.io" if args.registry in {"docker.io", "registry-1.docker.io"} else args.registry
    repository = f"{registry}/{args.namespace}/{args.image_name}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", repository):
        raise SystemExit("Invalid Docker registry, namespace or image name")
    images = [f"{repository}:{tag}" for tag in tags]
    if args.publish:
        if os.environ.get("RELEASE_PUBLISH", "").lower() != "true" or args.skip_validate:
            raise SystemExit("Publication requires RELEASE_PUBLISH=true and validation")
        configured = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))["image"]["repository"]
        if repository != configured:
            raise SystemExit("Publication target differs from the chart and its scan evidence")
    args.scan_dir = args.scan_dir.resolve()
    args.evidence_dir = args.evidence_dir.resolve()
    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.mkdir(parents=True, exist_ok=True)
    chart_package = output / f"k8s-ai-sre-{chart_version}.tgz"
    if args.publish:
        if chart_package.is_symlink() or not chart_package.is_file():
            raise SystemExit("Publication requires the previously prepared chart package")
        reviewed = hashlib.sha256(chart_package.read_bytes()).digest()

    if not args.skip_validate:
        _run([sys.executable, "scripts/validate_pilot.py"])

    if args.skip_image:
        print("SKIP docker build: --skip-image")
    elif shutil.which("docker"):
        for image, target in zip(images, ("runtime", "debug"), strict=True):
            _run(["docker", "build", "--target", target, "--build-arg", "INSTALL_TRIVY=1", "-t", image, "./app"])
        _generate_sbom(output, images[0])
    else:
        print("SKIP docker build: docker not found")
        (output / "IMAGE_NOT_BUILT.md").write_text(
            "Docker was not available. Re-run without --skip-image on a host with Docker.\n",
            encoding="utf-8",
        )

    _run_helm(["lint", "chart/k8s-ai-sre"])
    if not args.publish:
        helm_output = _wsl_path(output) if not shutil.which("helm") and shutil.which("wsl") else str(output)
        _run_helm(["package", "chart/k8s-ai-sre", "--destination", helm_output])
        _run([sys.executable, "scripts/package_artifacthub.py", "--output", str(output / "artifacthub")])
    _write_release_notes(output, app_version, images[0])
    _write_publish_commands(output, args)

    if args.publish:
        gate = [sys.executable, "scripts/production_gate.py", "--strict", "--scan-dir", str(args.scan_dir),
                "--evidence-dir", str(args.evidence_dir), "--chart-package", str(chart_package)]
        if args.include_openshift:
            gate.append("--include-openshift")
        _run(gate)
        if hashlib.sha256(chart_package.read_bytes()).digest() != reviewed:
            raise SystemExit("Chart package changed during release validation")
        signing = [sys.executable, "scripts/sign_release.py", app_version,
                   os.environ.get("IMAGE_DIGEST", ""), os.environ.get("CHART_DIGEST", "")]
        _run([*signing, "--preflight"])
        for path, versions in [(repository, tags), ("registry-1.docker.io/mohankrishna999/k8s-ai-sre", [chart_version])]:
            existing = subprocess.check_output(["oras", "repo", "tags", path], text=True).splitlines()
            if any(v in existing for v in versions):
                raise SystemExit("Refusing to overwrite an existing release")
        for image in images:
            _run(["docker", "push", image])
        if hashlib.sha256(chart_package.read_bytes()).digest() != reviewed:
            raise SystemExit("Chart package changed after release validation")
        archive = _wsl_path(chart_package) if not shutil.which("helm") and shutil.which("wsl") else str(chart_package)
        _run_helm(["push", archive, f"oci://{args.registry}/{args.namespace}"])
        _run(signing)

    print("release candidate prepared: " + str(output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
