"""Template helpers for advanced Dockerfile generation."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

from dockerfile_types import RUNTIME_FAMILIES, STAGE_MODES, get_preset_values


def apply_preset(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Merge a preset into a request without hiding user-provided values."""
    preset_id = str(spec.get("preset_id") or "").strip()
    values = get_preset_values(preset_id)
    if not values:
        return dict(spec)
    merged = dict(values)
    merged.update({k: v for k, v in spec.items() if v not in (None, "")})
    merged["preset_id"] = preset_id
    return merged


def normalize_stage_mode(value: Any) -> str:
    mode = str(value or "three-stage").strip().lower()
    return mode if mode in STAGE_MODES else "three-stage"


def normalize_runtime_family(value: Any) -> str:
    family = str(value or "auto").strip().lower()
    return family if family in RUNTIME_FAMILIES else "auto"


def split_list(value: Any) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        out: List[str] = []
        for item in value:
            out.extend(split_list(item))
        return out
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    if "\n" not in text:
        text = text.replace(",", " ")
        return [p.strip() for p in text.split() if p.strip()]
    return [p.strip() for p in text.split("\n") if p.strip()]


def split_paths(value: Any) -> List[str]:
    return split_list(value)


def dependency_manifest_defaults(language: str, package_manager: str) -> List[str]:
    language = str(language or "").lower()
    package_manager = str(package_manager or "").lower()
    if language == "node":
        if package_manager == "yarn":
            return ["package.json", "yarn.lock*"]
        if package_manager == "pnpm":
            return ["package.json", "pnpm-lock.yaml*"]
        return ["package.json", "package-lock.json*", "npm-shrinkwrap.json*"]
    if language == "python":
        if package_manager == "poetry":
            return ["pyproject.toml", "poetry.lock*"]
        if package_manager == "pipenv":
            return ["Pipfile", "Pipfile.lock"]
        if package_manager == "uv":
            return ["pyproject.toml", "uv.lock*", "requirements*.txt"]
        return ["requirements*.txt", "pyproject.toml"]
    if language == "java":
        return (
            ["pom.xml"]
            if package_manager == "maven"
            else ["build.gradle*", "settings.gradle*", "gradle.properties*", "gradle/"]
        )
    if language == "go":
        return ["go.mod", "go.sum"]
    if language == "rust":
        return ["Cargo.toml", "Cargo.lock"]
    if language == "dotnet":
        return ["*.sln", "*.csproj", "Directory.Build.props", "Directory.Packages.props"]
    if language == "ruby":
        return ["Gemfile", "Gemfile.lock"]
    if language == "php":
        return ["composer.json", "composer.lock"]
    return []


def dependency_install_default(language: str, package_manager: str) -> str:
    language = str(language or "").lower()
    package_manager = str(package_manager or "").lower()
    if language == "node":
        if package_manager == "yarn":
            return "corepack enable && yarn install --frozen-lockfile"
        if package_manager == "pnpm":
            return "corepack enable && pnpm install --frozen-lockfile"
        return "npm ci"
    if language == "python":
        if package_manager == "poetry":
            return "pip install --no-cache-dir poetry && poetry install --no-root --only main"
        if package_manager == "uv":
            return "pip install --no-cache-dir uv && uv sync --frozen --no-dev"
        if package_manager == "pipenv":
            return "pip install --no-cache-dir pipenv && pipenv sync --system --deploy"
        return "pip install --no-cache-dir -r requirements.txt"
    if language == "java":
        return "mvn -B -ntp dependency:go-offline" if package_manager == "maven" else "gradle dependencies --no-daemon"
    if language == "go":
        return "go mod download && go mod verify"
    if language == "rust":
        return "cargo fetch --locked"
    if language == "dotnet":
        return "dotnet restore"
    if language == "ruby":
        return "bundle config set --local without 'development test' && bundle install --jobs 4"
    if language == "php":
        return "composer install --no-dev --prefer-dist --no-interaction --no-scripts"
    return ""


def cache_mounts_for(language: str, package_manager: str) -> List[str]:
    language = str(language or "").lower()
    package_manager = str(package_manager or "").lower()
    if language == "node":
        if package_manager == "yarn":
            return ["type=cache,target=/usr/local/share/.cache/yarn"]
        if package_manager == "pnpm":
            return ["type=cache,target=/root/.local/share/pnpm/store"]
        return ["type=cache,target=/root/.npm"]
    if language == "python":
        if package_manager == "uv":
            return ["type=cache,target=/root/.cache/uv", "type=cache,target=/root/.cache/pip"]
        return ["type=cache,target=/root/.cache/pip"]
    if language == "java":
        return (
            ["type=cache,target=/root/.m2"]
            if package_manager == "maven"
            else ["type=cache,target=/home/gradle/.gradle"]
        )
    if language == "go":
        return ["type=cache,target=/go/pkg/mod", "type=cache,target=/root/.cache/go-build"]
    if language == "rust":
        return [
            "type=cache,target=/usr/local/cargo/registry",
            "type=cache,target=/usr/local/cargo/git",
            "type=cache,target=/src/target",
        ]
    if language == "dotnet":
        return ["type=cache,target=/root/.nuget/packages"]
    if language == "php":
        return ["type=cache,target=/tmp/cache/composer"]
    if language == "ruby":
        return ["type=cache,target=/usr/local/bundle/cache"]
    return []


def secret_mounts_for(spec: Dict[str, Any], language: str, package_manager: str) -> List[str]:
    mounts: List[str] = []
    ids = split_list(spec.get("buildkit_secret_ids"))
    if not ids and str(language).lower() == "node" and spec.get("buildkit_npmrc_secret"):
        ids = ["npmrc"]
    for item in ids:
        secret_id = item.split(":", 1)[0].strip()
        target = item.split(":", 1)[1].strip() if ":" in item else ""
        if not secret_id:
            continue
        if not target and secret_id == "npmrc":
            target = "/root/.npmrc"
        if target:
            mounts.append(f"type=secret,id={secret_id},target={target}")
        else:
            mounts.append(f"type=secret,id={secret_id}")
    return mounts


def ssh_mounts_for(spec: Dict[str, Any]) -> List[str]:
    return ["type=ssh"] if spec.get("buildkit_ssh_mount") else []


def bind_mounts_for(spec: Dict[str, Any]) -> List[str]:
    mounts: List[str] = []
    if not spec.get("buildkit_bind_mounts"):
        return mounts
    for item in split_list(spec.get("buildkit_bind_mounts")):
        if ":" not in item:
            continue
        source, target = [p.strip() for p in item.split(":", 1)]
        if source and target and not any(part in source for part in ("..", "~")):
            mounts.append(f"type=bind,source={source},target={target},readonly")
    return mounts


def buildkit_prefix(spec: Dict[str, Any], language: str, package_manager: str) -> str:
    if not spec.get("buildkit_enabled"):
        return ""
    mounts: List[str] = []
    if spec.get("buildkit_cache_mounts", True):
        mounts.extend(cache_mounts_for(language, package_manager))
    mounts.extend(secret_mounts_for(spec, language, package_manager))
    mounts.extend(ssh_mounts_for(spec))
    mounts.extend(bind_mounts_for(spec))
    if not mounts:
        return ""
    return " ".join(f"--mount={m}" for m in mounts) + " "


def mount_run(command: str, spec: Dict[str, Any], language: str, package_manager: str) -> str:
    prefix = buildkit_prefix(spec, language, package_manager)
    clean = command.strip()
    if clean.upper().startswith("RUN "):
        clean = clean[4:].strip()
    return f"RUN {prefix}{clean}" if prefix else f"RUN {clean}"


def apply_buildkit_cache_mounts(dockerfile: str, spec: Dict[str, Any]) -> str:
    """Add BuildKit cache mounts to known dependency install RUN lines."""
    if not spec.get("buildkit_enabled"):
        return dockerfile

    language = str(spec.get("language") or "").lower()
    package_manager = str(spec.get("package_manager") or "").lower()
    markers = (
        "npm ci",
        "yarn install",
        "pnpm install",
        "pip install",
        "uv pip",
        "uv sync",
        "poetry install",
        "pipenv sync",
        "mvn ",
        "gradle ",
        "go mod download",
        "cargo ",
        "dotnet restore",
        "composer install",
        "bundle install",
    )

    def replace(match: re.Match[str]) -> str:
        line = match.group(0)
        if "--mount=type=" in line:
            return line
        if not any(marker in line for marker in markers):
            return line
        return "RUN " + buildkit_prefix(spec, language, package_manager) + line[4:].lstrip()

    return re.sub(r"(?m)^RUN\s+.*$", replace, dockerfile)


def copy_manifest_lines(manifests: Iterable[str], dest: str = "./") -> List[str]:
    items = [m.strip() for m in manifests if str(m).strip()]
    if not items:
        return []
    return [f"COPY {' '.join(items)} {dest}"]


def copy_source_lines(paths: Iterable[str], dest: str = ".") -> List[str]:
    items = [p.strip() for p in paths if str(p).strip()]
    if not items:
        return ["COPY . ."]
    lines: List[str] = []
    for item in items:
        if ":" in item:
            source, target = [p.strip() for p in item.split(":", 1)]
            lines.append(f"COPY {source} {target}")
        else:
            lines.append(f"COPY {item} {dest}")
    return lines


def runtime_copy_lines(paths: Iterable[str], default_app_dir: str) -> List[str]:
    items = [p.strip() for p in paths if str(p).strip()]
    if not items:
        return [f"COPY --from=build /workspace {default_app_dir}"]
    lines: List[str] = []
    for item in items:
        if ":" in item:
            source, target = [p.strip() for p in item.split(":", 1)]
        else:
            source = item
            target = default_app_dir.rstrip("/") + "/" + item.rsplit("/", 1)[-1]
        lines.append(f"COPY --from=build {source} {target}")
    return lines
