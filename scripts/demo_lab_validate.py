#!/usr/bin/env python3
"""Static validation for the broken-app demo lab.

This intentionally avoids kubectl so it can run in CI or on a laptop before a
kind cluster exists.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo"

SCENARIOS = [
    "crashloop-app",
    "oomkill-app",
    "imagepullbackoff-app",
    "bad-readiness-probe",
    "bad-liveness-probe",
    "pending-insufficient-cpu",
    "pvc-pending",
    "service-selector-mismatch",
    "configmap-missing",
    "secret-missing",
    "hpa-not-scaling",
    "argocd-bad-rollout",
    "fluent-bit-buffering",
]

README_REQUIRED = [
    "Expected Kubernetes symptom",
    "Expected AI RCA",
    "Safe fix",
    "Cleanup",
]


def _manifest_files(path: Path) -> list[Path]:
    return sorted(
        file
        for file in path.iterdir()
        if file.is_file() and file.suffix in {".yaml", ".yml"} and file.name != "namespace.yaml"
    )


def main() -> int:
    errors: list[str] = []

    namespace = DEMO / "namespace.yaml"
    if not namespace.exists():
        errors.append("missing demo/namespace.yaml")

    for script_name in ("lab.sh", "deploy-demo.sh", "cleanup-demo.sh"):
        if not (DEMO / script_name).exists():
            errors.append(f"missing demo/{script_name}")

    for scenario in SCENARIOS:
        scenario_dir = DEMO / scenario
        if not scenario_dir.is_dir():
            errors.append(f"missing demo/{scenario}/")
            continue

        readme = scenario_dir / "README.md"
        if not readme.exists():
            errors.append(f"missing demo/{scenario}/README.md")
        else:
            text = readme.read_text(encoding="utf-8")
            for token in README_REQUIRED:
                if token not in text:
                    errors.append(f"demo/{scenario}/README.md missing section text: {token}")

        manifests = _manifest_files(scenario_dir)
        if not manifests:
            errors.append(f"missing manifests for {scenario}")
            continue

        for manifest in manifests:
            try:
                docs = [doc for doc in yaml.safe_load_all(manifest.read_text(encoding="utf-8")) if doc]
            except yaml.YAMLError as exc:
                errors.append(f"{manifest.relative_to(ROOT)} YAML parse failed: {exc}")
                continue
            if not docs:
                errors.append(f"{manifest.relative_to(ROOT)} has no YAML documents")
            for doc in docs:
                metadata = doc.get("metadata") or {}
                kind = doc.get("kind")
                if not kind:
                    errors.append(f"{manifest.relative_to(ROOT)} document missing kind")
                if kind != "Application" and metadata.get("namespace") != "ai-demo":
                    errors.append(f"{manifest.relative_to(ROOT)} {kind} must use namespace ai-demo")

    if errors:
        print("demo lab validation failed:")
        for err in errors:
            print(f" - {err}")
        return 1

    print(f"demo lab validation passed for {len(SCENARIOS)} scenarios")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
