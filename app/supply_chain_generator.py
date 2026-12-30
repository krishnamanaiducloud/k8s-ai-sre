"""Supply-chain companion commands and explanations."""

from __future__ import annotations

from typing import Any, Dict, List


def image_ref(spec: Dict[str, Any]) -> str:
    return f"{spec.get('app_name') or 'app'}:${{IMAGE_VERSION:-latest}}"


def generate_supply_chain(spec: Dict[str, Any], base_images: Dict[str, str]) -> Dict[str, Any]:
    img = image_ref(spec)
    commands: List[Dict[str, str]] = [
        {
            "label": "Build with provenance",
            "cmd": f"DOCKER_BUILDKIT=1 docker buildx build --provenance=true --sbom=true -t {img} .",
            "note": "BuildKit emits provenance and SBOM attestations when the builder supports them.",
        },
        {
            "label": "Generate SBOM with Syft",
            "cmd": f"syft {img} -o spdx-json > sbom.spdx.json",
            "note": "Use SPDX JSON for audit, admission policy, and artifact retention.",
        },
        {
            "label": "Scan with Trivy",
            "cmd": f"trivy image --severity HIGH,CRITICAL --exit-code 1 {img}",
            "note": "Fail CI on high and critical vulnerabilities.",
        },
        {
            "label": "Scan with Grype",
            "cmd": f"grype {img} --fail-on high",
            "note": "Cross-check scanner output when policy requires more than one engine.",
        },
        {
            "label": "Sign image with Cosign",
            "cmd": f"cosign sign --yes {img}",
            "note": "Use keyless signing with workload identity or OIDC in CI.",
        },
        {
            "label": "Attach SBOM attestation",
            "cmd": f"cosign attest --yes --predicate sbom.spdx.json --type spdxjson {img}",
            "note": "Attach SBOM evidence to the immutable image reference.",
        },
        {
            "label": "Inspect base digest",
            "cmd": "docker buildx imagetools inspect <base-image>:<tag> --format '{{.Manifest.Digest}}'",
            "note": "Replace mutable tags with @sha256 digests in production branches.",
        },
    ]
    if spec.get("buildkit_secret_ids"):
        commands.append(
            {
                "label": "Build with BuildKit secrets",
                "cmd": "DOCKER_BUILDKIT=1 docker build --secret id=npmrc,src=$HOME/.npmrc -t " + img + " .",
                "note": "Secrets are mounted at build time and do not persist in image layers.",
            }
        )

    notes = [
        "Deterministic templates are used for Dockerfile generation; AI advice is explanatory only.",
        "Do not bake secrets into layers. Use runtime secret mounts or BuildKit --secret.",
        "Pin base images by digest for release builds and schedule base image update reviews.",
        "Use SLSA-style provenance by recording builder identity, source revision, dependency lock files, and SBOM artifacts.",
        "Prefer checksum verification for downloaded artifacts and pinned package versions for regulated builds.",
    ]
    if base_images:
        notes.append("Base images referenced: " + ", ".join(f"{k}={v}" for k, v in base_images.items()))
    text_lines = ["# Supply Chain Commands"]
    for command in commands:
        text_lines.extend(["", f"# {command['label']}", command["cmd"], f"# {command['note']}"])
    text_lines.extend(["", "# Notes"])
    text_lines.extend(f"- {note}" for note in notes)
    return {
        "commands": commands,
        "notes": notes,
        "text": "\n".join(text_lines) + "\n",
    }
