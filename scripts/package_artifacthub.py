#!/usr/bin/env python3
"""Build a local Artifact Hub-ready Helm bundle.

The release workflow publishes the chart and Artifact Hub repository metadata
to Docker Hub OCI. This script gives developers the same validated bundle
locally without requiring registry credentials.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHART_DIR = ROOT / "chart" / "k8s-ai-sre"
ARTIFACTHUB_REPO = ROOT / "artifacthub-repo.yml"
DEFAULT_OUTPUT = ROOT / ".deploy" / "artifacthub"
DEFAULT_REPO_URL = "https://github.com/krishnamanaiducloud/k8s-ai-sre/releases/download/helm"
DEFAULT_REGISTRY = "registry-1.docker.io"
DEFAULT_NAMESPACE = "mohankrishna999"


def _wsl_path(path: Path) -> str:
    resolved = str(path.resolve()).replace("\\", "/")
    if len(resolved) > 1 and resolved[1] == ":":
        return f"/mnt/{resolved[0].lower()}{resolved[2:]}"
    return resolved


def _helm_path(path: Path) -> str:
    if shutil.which("helm"):
        return str(path)
    return _wsl_path(path)


def _run(cmd: list[str]) -> None:
    print("+ " + " ".join(cmd))
    completed = subprocess.run(cmd, cwd=ROOT)
    if completed.returncode:
        raise SystemExit(completed.returncode)


def _run_helm(args: list[str]) -> None:
    if shutil.which("helm"):
        _run(["helm", *args])
        return
    if not shutil.which("wsl"):
        raise SystemExit("helm is required. Install Helm locally or run from WSL with Helm available.")
    script = "cd " + _shell_quote(_wsl_path(ROOT)) + " && helm " + " ".join(_shell_quote(arg) for arg in args)
    _run(["wsl", "bash", "-lc", script])


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _chart_field(name: str) -> str:
    text = (CHART_DIR / "Chart.yaml").read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(name)}:\s*\"?([^\"\n]+)\"?\s*$", text, re.MULTILINE)
    if not match:
        raise SystemExit(f"Chart.yaml is missing {name}")
    return match.group(1).strip()


def _copy_metadata(output: Path) -> None:
    if not ARTIFACTHUB_REPO.exists():
        raise SystemExit(f"Missing Artifact Hub metadata: {ARTIFACTHUB_REPO}")
    shutil.copy2(ARTIFACTHUB_REPO, output / "artifacthub-repo.yml")


def _write_publish_notes(
    output: Path,
    chart_name: str,
    chart_version: str,
    registry: str,
    namespace: str,
) -> None:
    package_name = f"{chart_name}-{chart_version}.tgz"
    text = f"""# Artifact Hub Bundle

Generated: {datetime.now(timezone.utc).isoformat()}

## Files

- `{package_name}`: Helm chart package
- `index.yaml`: Helm repository index for non-OCI hosting
- `artifacthub-repo.yml`: Artifact Hub repository ownership metadata
- `bundle-manifest.json`: Local bundle manifest

## OCI Publish Commands

```bash
export REGISTRY={registry}
export DOCKERHUB_NAMESPACE={namespace}
export CHART_NAME={chart_name}
export CHART_VERSION={chart_version}

helm registry login "$REGISTRY"
helm push "{package_name}" "oci://$REGISTRY/$DOCKERHUB_NAMESPACE"

oras login "$REGISTRY"
oras push "$REGISTRY/$DOCKERHUB_NAMESPACE/$CHART_NAME:artifacthub.io" \\
  --config /dev/null:application/vnd.cncf.artifacthub.config.v1+yaml \\
  artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml
```
"""
    (output / "PUBLISH.md").write_text(text, encoding="utf-8")


def _write_manifest(
    output: Path,
    chart_name: str,
    chart_version: str,
    package_path: Path,
    registry: str,
    namespace: str,
    repo_url: str,
) -> None:
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "chart": {
            "name": chart_name,
            "version": chart_version,
            "package": package_path.name,
        },
        "artifact_hub": {
            "metadata": "artifacthub-repo.yml",
            "oci_repository": f"{registry}/{namespace}/{chart_name}",
            "metadata_reference": f"{registry}/{namespace}/{chart_name}:artifacthub.io",
            "helm_repo_url": repo_url,
        },
    }
    (output / "bundle-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Package the Helm chart for Artifact Hub publishing.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Bundle output directory.")
    parser.add_argument("--repo-url", default=os.environ.get("ARTIFACTHUB_HELM_REPO_URL", DEFAULT_REPO_URL))
    parser.add_argument("--registry", default=os.environ.get("REGISTRY", DEFAULT_REGISTRY))
    parser.add_argument("--namespace", default=os.environ.get("DOCKERHUB_NAMESPACE", DEFAULT_NAMESPACE))
    args = parser.parse_args()

    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.mkdir(parents=True, exist_ok=True)

    chart_name = _chart_field("name")
    chart_version = _chart_field("version")
    if chart_version != _chart_field("appVersion"):
        raise SystemExit("Chart and application versions must match")
    package_path = output / f"{chart_name}-{chart_version}.tgz"

    _run_helm(["lint", "chart/k8s-ai-sre"])
    _run_helm(["package", "chart/k8s-ai-sre", "--destination", _helm_path(output)])
    _run_helm(["repo", "index", _helm_path(output), "--url", args.repo_url])
    if not package_path.exists():
        raise SystemExit(f"Expected chart package was not created: {package_path}")

    _copy_metadata(output)
    _write_manifest(output, chart_name, chart_version, package_path, args.registry, args.namespace, args.repo_url)
    _write_publish_notes(output, chart_name, chart_version, args.registry, args.namespace)

    print("Artifact Hub bundle ready: " + str(output))
    print("Chart package: " + str(package_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
