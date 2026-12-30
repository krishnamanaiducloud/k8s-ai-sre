"""Static Dockerfile quality validator used by the generator UI."""

from __future__ import annotations

import re
from typing import Any, Dict, List


def _issue(
    rule: str,
    severity: str,
    title: str,
    detail: str,
    remediation: str,
) -> Dict[str, str]:
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "detail": detail,
        "remediation": remediation,
    }


def _from_lines(dockerfile: str) -> List[str]:
    return re.findall(r"(?im)^\s*FROM\s+([^\s]+)(?:\s+AS\s+\S+)?", dockerfile)


def _runtime_user(dockerfile: str) -> str:
    users = re.findall(r"(?im)^\s*USER\s+(.+?)\s*$", dockerfile)
    return users[-1].strip() if users else ""


def _has_dependency_layering(dockerfile: str) -> bool:
    manifest = re.search(
        r"(?im)^\s*COPY\s+.*(package\.json|requirements|pyproject\.toml|pom\.xml|build\.gradle|go\.mod|Cargo\.toml|\.csproj|composer\.json|Gemfile)",
        dockerfile,
    )
    install = re.search(
        r"(?im)^\s*RUN\s+.*(npm ci|yarn install|pnpm install|pip install|uv sync|poetry install|mvn |gradle |go mod download|cargo fetch|dotnet restore|composer install|bundle install)",
        dockerfile,
    )
    copy_all = re.search(r"(?im)^\s*COPY\s+\.\s+\.", dockerfile)
    return bool(manifest and install and (not copy_all or manifest.start() < install.start() < copy_all.start()))


def validate_dockerfile(
    dockerfile: str,
    dockerignore: str,
    spec: Dict[str, Any],
    security_context_yaml: str = "",
) -> List[Dict[str, str]]:
    """Return ordered findings. Empty means no material findings."""
    issues: List[Dict[str, str]] = []
    text = dockerfile or ""
    ignore = dockerignore or ""
    lower = text.lower()
    froms = _from_lines(text)
    stage_mode = str(spec.get("stage_mode") or "").lower()
    language = str(spec.get("language") or "").lower()
    platform = str(spec.get("target_platform") or "").lower()
    random_uid = bool(spec.get("random_uid_compatible"))
    read_only = bool(spec.get("read_only_rootfs", True))

    if not froms:
        issues.append(
            _issue(
                "missing-from",
                "critical",
                "Missing FROM",
                "The Dockerfile has no base image.",
                "Add an explicit FROM line for each stage.",
            )
        )
    if "workdir " not in lower:
        issues.append(
            _issue(
                "missing-workdir",
                "high",
                "Missing WORKDIR",
                "No working directory is declared.",
                "Set WORKDIR before COPY/RUN/CMD instructions.",
            )
        )
    if not re.search(r"(?im)^\s*(CMD|ENTRYPOINT)\s+", text):
        issues.append(
            _issue(
                "missing-process",
                "critical",
                "Missing CMD/ENTRYPOINT",
                "The image does not define a startup process.",
                "Add exec-form CMD or ENTRYPOINT.",
            )
        )
    if "expose " not in lower and spec.get("port"):
        issues.append(
            _issue(
                "missing-expose",
                "medium",
                "Missing EXPOSE",
                "The configured port is not documented in the image.",
                f"Add EXPOSE {spec.get('port')}.",
            )
        )
    if stage_mode not in ("single-stage", "") and len(froms) < 2:
        issues.append(
            _issue(
                "missing-multistage",
                "high",
                "Selected multi-stage mode is not reflected",
                "Only one FROM stage was generated.",
                "Use separate deps/build/runtime stages.",
            )
        )

    user = _runtime_user(text)
    if not user:
        if not (platform == "openshift" and random_uid):
            issues.append(
                _issue(
                    "missing-user",
                    "high",
                    "Runtime user is not declared",
                    "No USER instruction was found.",
                    "Run as a numeric non-root UID or an image-provided non-root user.",
                )
            )
    elif user in ("0", "root"):
        issues.append(
            _issue(
                "root-user",
                "critical",
                "Runtime runs as root",
                f"The final USER is {user}.",
                "Use USER 10001, USER nonroot, or OpenShift random UID mode.",
            )
        )

    for image in froms:
        image_lower = image.lower()
        if image_lower.endswith(":latest") or ":latest@" in image_lower or ":" not in image.rsplit("/", 1)[-1]:
            issues.append(
                _issue(
                    "latest-tag",
                    "high",
                    "Mutable or implicit latest base image",
                    f"Base image `{image}` is not pinned to a stable tag.",
                    "Use explicit version tags and pin digests in CI.",
                )
            )
        if "@sha256:" not in image:
            issues.append(
                _issue(
                    "unpinned-digest",
                    "medium",
                    "Base image digest is not pinned",
                    f"`{image}` is tag-pinned but not digest-pinned.",
                    "Resolve and pin FROM images with @sha256 in production CI.",
                )
            )

    if re.search(r"(?im)^\s*RUN\s+apt-get\s+update\s*$", text):
        issues.append(
            _issue(
                "apt-update-split",
                "high",
                "apt-get update split from install",
                "Apt package index refresh is in a separate layer.",
                "Combine apt-get update and install in the same RUN, then remove /var/lib/apt/lists.",
            )
        )
    if "apt-get install" in lower and "/var/lib/apt/lists" not in lower:
        issues.append(
            _issue(
                "apt-cache",
                "medium",
                "Apt cache is not cleaned",
                "The Dockerfile installs packages without removing apt lists.",
                "Append rm -rf /var/lib/apt/lists/* in the same RUN.",
            )
        )
    if "apk add" in lower and "--no-cache" not in lower and "/var/cache/apk" not in lower:
        issues.append(
            _issue(
                "apk-cache",
                "medium",
                "apk cache may remain",
                "apk add is used without --no-cache or cache cleanup.",
                "Use apk add --no-cache or clean /var/cache/apk.",
            )
        )
    if re.search(r"(?i)(curl|wget)\s+[^|\n]*\|\s*(sh|bash)", text):
        issues.append(
            _issue(
                "curl-pipe-bash",
                "critical",
                "curl pipe bash detected",
                "A remote script is executed directly during build.",
                "Download artifacts with checksum verification and execute pinned scripts only.",
            )
        )

    if re.search(r"(?im)^\s*(COPY|ADD)\s+.*(\.env|id_rsa|\.pem|secret|credentials)", text):
        issues.append(
            _issue(
                "secret-copy",
                "critical",
                "Potential secret copied into image",
                "COPY/ADD appears to include secret material.",
                "Exclude secrets in .dockerignore and pass them at runtime or with BuildKit secrets.",
            )
        )
    if re.search(r"(?im)^\s*(COPY|ADD)\s+.*node_modules", text):
        issues.append(
            _issue(
                "node-modules-copy",
                "high",
                "node_modules copied from local context",
                "Local dependency output can leak dev files and break reproducibility.",
                "Install dependencies inside the image from lock files.",
            )
        )
    if (
        language == "java"
        and re.search(r"(?im)^\s*(COPY|ADD)\s+.*\btarget\b", text)
        and not spec.get("allow_local_build_output")
    ):
        issues.append(
            _issue(
                "java-target-copy",
                "medium",
                "Java target directory copied",
                "Local Maven target output is copied unless explicitly intended.",
                "Build the jar inside a builder stage and copy from that stage.",
            )
        )

    if not ignore.strip():
        issues.append(
            _issue(
                "missing-dockerignore",
                "high",
                "Missing .dockerignore",
                "Build context filtering is not generated.",
                "Create a .dockerignore that excludes VCS, secrets, local dependencies, and build output.",
            )
        )
    else:
        for pattern in (".env", "node_modules", ".git"):
            if pattern not in ignore:
                issues.append(
                    _issue(
                        "dockerignore-gap",
                        "medium",
                        f".dockerignore missing {pattern}",
                        f"{pattern} is not excluded.",
                        f"Add {pattern} to .dockerignore.",
                    )
                )

    run_layers = len(re.findall(r"(?im)^\s*RUN\s+", text))
    if run_layers > int(spec.get("max_run_layers") or 14):
        issues.append(
            _issue(
                "too-many-run",
                "low",
                "Many RUN layers",
                f"{run_layers} RUN instructions were generated.",
                "Combine closely related package and cleanup commands where readability allows.",
            )
        )
    if not _has_dependency_layering(text) and language not in ("custom", "static"):
        issues.append(
            _issue(
                "dependency-layering",
                "medium",
                "Dependency cache layer is weak",
                "Manifest files are not clearly copied before full source and install.",
                "COPY lock/manifest files first, install dependencies, then COPY source.",
            )
        )
    if spec.get("buildkit_enabled") and spec.get("buildkit_cache_mounts", True) and "--mount=type=cache" not in text:
        issues.append(
            _issue(
                "buildkit-cache",
                "medium",
                "BuildKit cache mounts not used",
                "BuildKit is enabled but no cache mount appears in RUN instructions.",
                "Add language-specific --mount=type=cache to dependency installs.",
            )
        )
    if spec.get("include_healthcheck") and "healthcheck " not in lower:
        issues.append(
            _issue(
                "missing-healthcheck",
                "medium",
                "Healthcheck requested but missing",
                "include_healthcheck is enabled but no HEALTHCHECK was generated.",
                "Add a runtime-safe HEALTHCHECK or disable the option intentionally.",
            )
        )
    if "chmod 777" in lower:
        issues.append(
            _issue(
                "chmod-777",
                "critical",
                "Unsafe chmod 777",
                "World-writable permissions are present.",
                "Use owner writes or OpenShift root-group g+rwX permissions instead.",
            )
        )
    if spec.get("include_tini") and "tini" not in lower:
        issues.append(
            _issue(
                "missing-tini",
                "medium",
                "Tini requested but missing",
                "include_tini is enabled but tini is not installed or used.",
                'Install tini and set ENTRYPOINT ["/sbin/tini", "--"] where the runtime supports it.',
            )
        )
    if platform == "openshift" and random_uid and re.search(r"(?im)^\s*USER\s+\d+\s*$", text):
        issues.append(
            _issue(
                "openshift-fixed-uid",
                "high",
                "Fixed UID conflicts with OpenShift random UID",
                "Restricted SCC often injects an arbitrary UID.",
                "Omit fixed USER for OpenShift random UID mode and make app directories group-writable by root group.",
            )
        )
    if read_only and security_context_yaml and "readOnlyRootFilesystem: true" in security_context_yaml:
        write_paths = re.findall(r"(?im)^\s*RUN\s+.*(?:mkdir|touch|chmod|chown)\s+([^&|\n]+)", text)
        writable = "emptyDir" in security_context_yaml or "/tmp" in security_context_yaml
        if write_paths and not writable and any("/tmp" not in p and "/work" not in p for p in write_paths):
            issues.append(
                _issue(
                    "readonly-writes",
                    "medium",
                    "readOnlyRootFilesystem may need writable mounts",
                    "The image prepares writable paths but manifests do not show tmp/work emptyDir mounts.",
                    "Mount tmp/work/log paths as emptyDir and set TMPDIR accordingly.",
                )
            )

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(issues, key=lambda item: severity_order.get(item["severity"], 9))
