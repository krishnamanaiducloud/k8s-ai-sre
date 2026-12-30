"""
Multi-stage Dockerfile generator.

Produces production-grade, multi-stage (multi-layer) Dockerfiles that follow
industry best practices and security/compliance hardening:

  * Multi-stage builds — build toolchain never ships in the runtime image
  * Minimal / distroless / slim runtime bases (smallest attack surface)
  * Pinned base image tags (+ optional @sha256 digest field)
  * Non-root numeric USER, COPY --chown, writable-only-where-needed
  * read-only root filesystem friendly + documented k8s securityContext
  * HEALTHCHECK, exec-form CMD/ENTRYPOINT (clean PID 1 signal handling)
  * OCI image labels for provenance / supply-chain compliance
  * Package-manager cleanup + --no-install-recommends / --no-cache
  * .dockerignore (smaller context, no secret/.git leakage)
  * SBOM (syft) + CVE scan (trivy/grype) + BuildKit provenance commands

The module is pure-python and has no external dependencies so it can run in
the "core" image. Everything is data-driven from CATALOG so the UI can render
the selection form dynamically via /api/dockerfile/catalog.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any, Dict, List, Optional

import dockerfile_templates
import dockerignore_generator
import dockerfile_validator
import dockerfile_scorer
import k8s_manifest_generator
import ollama_dockerfile_advisor
import security_context_generator
import supply_chain_generator
from dockerfile_types import PLATFORMS, PRESETS, RUNTIME_FAMILIES, STAGE_MODES

# Hardening profiles -> human description. "distroless" gives the smallest,
# CVE-minimal runtime; "slim" keeps a shell for debugging; "alpine" is tiny
# but musl-based (watch for glibc-only wheels / cgo).
HARDENING_PROFILES = {
    "hardened": "Distroless / minimal runtime — no shell, smallest attack surface (recommended for prod)",
    "standard": "Slim runtime — keeps a shell + package manager for debugging",
    "alpine": "Alpine musl runtime — smallest size, verify musl compatibility",
}

# Default non-root identity. 10001 is a common high, unprivileged UID/GID.
DEFAULT_UID = 10001
DEFAULT_GID = 10001
DEFAULT_USER = "appuser"

DEFAULT_HEALTH_PATH = "/healthz"
DEFAULT_ALPINE_VERSION = "3.23.4"
DEFAULT_NODE_ALPINE = "24.16-alpine3.23"
DEFAULT_ANGULAR_NODE = "26.3.0-alpine3.23"
DEFAULT_RUST_ALPINE = "1.96.0-alpine3.23"

ARCHITECTURES = {
    "single": {
        "label": "Single service",
        "description": "One application runtime such as Node.js, Python, Go, Java, Rust, .NET, Ruby, PHP, or static Nginx.",
    },
    "angular-node": {
        "label": "Angular + Node backend",
        "description": "Build Angular UI and Node backend in separate stages, then serve the SPA from the backend runtime.",
    },
    "angular-rust": {
        "label": "Angular + Rust API",
        "description": "Build Angular UI and a Rust API, then ship an Alpine runtime with the compiled API and SPA assets.",
    },
}

DEPLOYMENT_PROFILES = {
    "production": {
        "label": "Production",
        "description": "Small runtime, healthcheck enabled, package managers removed where practical, no debug shell tools.",
    },
    "nonprod": {
        "label": "Non-prod",
        "description": "Production-shaped image with a shell and a small troubleshooting toolkit for test and staging clusters.",
    },
    "debug": {
        "label": "Debug",
        "description": "Expanded runtime with bash and diagnostics for break-glass troubleshooting.",
    },
}

BASE_VARIANTS = {
    "auto": "Choose the safest base for the selected architecture and deployment profile.",
    "distroless": "Distroless runtime for hardened production images.",
    "node-alpine": "Node Alpine runtime that keeps node in the runtime base.",
    "alpine-os": "Plain Alpine runtime with nodejs or compiled binaries installed via apk.",
    "debian-slim": "Debian slim runtime with a shell and package manager.",
    "ubi-runtime": "Red Hat UBI runtime for OpenShift and enterprise clusters.",
    "scratch": "Scratch runtime for static binaries only.",
    "custom": "Use custom builder/runtime images supplied by the user.",
}

DEFAULT_DEBUG_PACKAGES = ["bash", "curl", "wget", "procps", "net-tools", "bind-tools", "strace", "lsof", "htop"]


# ---------------------------------------------------------------------------
# Stack catalog
# ---------------------------------------------------------------------------
# Each entry describes a language stack and the knobs the UI should render.
# build_bases / runtime_bases map a hardening profile to a *pinned* image tag.
CATALOG: Dict[str, Dict[str, Any]] = {
    "python": {
        "label": "Python",
        "icon": "code",
        "default_version": "3.12",
        "versions": ["3.13", "3.12", "3.11", "3.10"],
        "frameworks": ["generic", "fastapi", "flask", "django"],
        "package_managers": ["pip", "poetry", "uv", "pipenv"],
        "default_port": 8000,
    },
    "node": {
        "label": "Node.js",
        "icon": "code",
        "default_version": DEFAULT_NODE_ALPINE,
        "versions": [DEFAULT_NODE_ALPINE, DEFAULT_ANGULAR_NODE, "24", "22", "20", "18"],
        "frameworks": ["generic", "express", "nestjs", "next", "angular", "react-static", "vue-static"],
        "package_managers": ["npm", "yarn", "pnpm"],
        "default_port": 8080,
    },
    "go": {
        "label": "Go",
        "icon": "code",
        "default_version": "1.23",
        "versions": ["1.23", "1.22", "1.21"],
        "frameworks": ["generic"],
        "package_managers": ["gomod"],
        "default_port": 8080,
    },
    "java": {
        "label": "Java (JVM)",
        "icon": "coffee",
        "default_version": "21",
        "versions": ["21", "17", "11"],
        "frameworks": ["spring-boot", "quarkus", "generic"],
        "package_managers": ["maven", "gradle"],
        "default_port": 8080,
    },
    "rust": {
        "label": "Rust",
        "icon": "code",
        "default_version": DEFAULT_RUST_ALPINE,
        "versions": [DEFAULT_RUST_ALPINE, "1.96", "1.82", "1.81", "1.80"],
        "frameworks": ["generic"],
        "package_managers": ["cargo"],
        "default_port": 8080,
    },
    "dotnet": {
        "label": ".NET",
        "icon": "code",
        "default_version": "8.0",
        "versions": ["8.0", "7.0", "6.0"],
        "frameworks": ["aspnet", "generic"],
        "package_managers": ["nuget"],
        "default_port": 8080,
    },
    "ruby": {
        "label": "Ruby",
        "icon": "gem",
        "default_version": "3.3",
        "versions": ["3.3", "3.2", "3.1"],
        "frameworks": ["rails", "sinatra", "generic"],
        "package_managers": ["bundler"],
        "default_port": 3000,
    },
    "php": {
        "label": "PHP",
        "icon": "code",
        "default_version": "8.3",
        "versions": ["8.3", "8.2", "8.1"],
        "frameworks": ["laravel", "generic"],
        "package_managers": ["composer"],
        "default_port": 8080,
    },
    "static": {
        "label": "Static site (Nginx)",
        "icon": "globe",
        "default_version": "1.27",
        "versions": ["1.27", "1.26"],
        "frameworks": ["generic"],
        "package_managers": ["none"],
        "default_port": 8080,
    },
    "custom": {
        "label": "Custom / unknown",
        "icon": "settings",
        "default_version": "custom",
        "versions": ["custom", "1.0"],
        "frameworks": ["generic", "custom"],
        "package_managers": ["none", "custom"],
        "default_port": 8080,
    },
}


def list_catalog() -> Dict[str, Any]:
    """Return the full selection catalog for the UI."""
    return {
        "languages": CATALOG,
        "hardening_profiles": HARDENING_PROFILES,
        "architectures": ARCHITECTURES,
        "deployment_profiles": DEPLOYMENT_PROFILES,
        "base_variants": BASE_VARIANTS,
        "platforms": PLATFORMS,
        "stage_modes": STAGE_MODES,
        "runtime_families": RUNTIME_FAMILIES,
        "presets": PRESETS,
        "defaults": {
            "uid": DEFAULT_UID,
            "gid": DEFAULT_GID,
            "user": DEFAULT_USER,
            "hardening": "hardened",
            "architecture": "single",
            "deployment_profile": "production",
            "base_variant": "auto",
            "target_platform": "generic",
            "stage_mode": "three-stage",
            "runtime_family": "auto",
            "buildkit_enabled": True,
            "buildkit_cache_mounts": True,
            "health_path": DEFAULT_HEALTH_PATH,
            "alpine_version": DEFAULT_ALPINE_VERSION,
            "node_alpine_version": DEFAULT_NODE_ALPINE,
            "angular_node_version": DEFAULT_ANGULAR_NODE,
            "rust_alpine_version": DEFAULT_RUST_ALPINE,
        },
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _oci_labels(app_name: str, language: str, extra: Optional[Dict[str, str]]) -> str:
    """OCI image annotations — used by registries, SBOM tools and policy
    engines for provenance and supply-chain compliance (e.g. Sigstore, Kyverno)."""
    base = {
        "org.opencontainers.image.title": app_name,
        "org.opencontainers.image.description": f"{app_name} ({language}) production image",
        "org.opencontainers.image.vendor": "your-org",
        "org.opencontainers.image.licenses": "Apache-2.0",
        # Filled by CI at build time via --build-arg / --label
        "org.opencontainers.image.source": "${VCS_URL}",
        "org.opencontainers.image.revision": "${VCS_REF}",
        "org.opencontainers.image.version": "${IMAGE_VERSION}",
        "org.opencontainers.image.created": "${BUILD_DATE}",
    }
    if extra:
        base.update({str(k): str(v) for k, v in extra.items()})
    lines = ["LABEL \\"]
    items = list(base.items())
    for i, (k, v) in enumerate(items):
        sep = " \\" if i < len(items) - 1 else ""
        lines.append(f'      {k}="{v}"{sep}')
    return "\n".join(lines)


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in ("0", "false", "no", "off", "")
    return bool(value)


def _split_words(value: Any) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [p for p in str(value).replace(",", " ").split() if p]


def _split_lines(value: Any) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        items: List[str] = []
        for v in value:
            items.extend(_split_lines(v))
        return items
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    if "\n" not in text and "," in text:
        return [p.strip() for p in text.split(",") if p.strip()]
    return [p.strip() for p in text.split("\n") if p.strip()]


def _parse_kv_map(value: Any, allow_key_only: bool = False) -> Dict[str, str]:
    if not value:
        return {}
    if isinstance(value, dict):
        return {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip()}
    out: Dict[str, str] = {}
    for line in _split_lines(value):
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            if key:
                out[key] = val.strip()
        elif allow_key_only:
            out[line.strip()] = ""
    return out


def _parse_ports(value: Any) -> List[int]:
    ports: List[int] = []
    for item in _split_words(value):
        try:
            port = int(item)
        except (TypeError, ValueError):
            continue
        if 0 < port < 65536 and port not in ports:
            ports.append(port)
    return ports


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _cmd_json(command: str) -> str:
    try:
        parts = shlex.split(command or "")
    except ValueError:
        parts = (command or "").split()
    if not parts:
        parts = ["node", "src/server.js"]
    return json.dumps(parts)


def _dq(value: Any) -> str:
    text = str(value)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _render_arg_defaults(args: Dict[str, str]) -> List[str]:
    lines: List[str] = []
    for key, val in args.items():
        if val == "":
            lines.append(f"ARG {key}")
        else:
            lines.append(f"ARG {key}={_dq(val)}")
    return lines


def _render_arg_names(args: Dict[str, str]) -> List[str]:
    return [f"ARG {key}" for key in args]


def _render_env_block(env: Dict[str, str]) -> List[str]:
    if not env:
        return []
    items = list(env.items())
    if len(items) == 1:
        key, val = items[0]
        return [f"ENV {key}={_dq(val)}"]
    lines = ["ENV \\"]
    for i, (key, val) in enumerate(items):
        sep = " \\" if i < len(items) - 1 else ""
        lines.append(f"    {key}={_dq(val)}{sep}")
    return lines


def _render_run_commands(commands: List[str]) -> List[str]:
    lines: List[str] = []
    for command in commands:
        text = command.strip()
        if not text:
            continue
        lines.append(text if text.upper().startswith("RUN ") else f"RUN {text}")
    return lines


def _expose_line(spec: Dict[str, Any]) -> str:
    ports = [int(spec["port"])]
    for port in spec.get("additional_expose_ports", []):
        if port not in ports:
            ports.append(port)
    return "EXPOSE " + " ".join(str(p) for p in ports)


def _instruction_line(instruction: str, value: Any) -> Optional[str]:
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith("["):
        return f"{instruction} {text}"
    return f"{instruction} {_cmd_json(text)}"


def _append_process_lines(
    lines: List[str], spec: Dict[str, Any], default_entrypoint: Optional[str], default_cmd: Optional[str]
) -> None:
    entrypoint = _instruction_line("ENTRYPOINT", spec.get("entrypoint_override"))
    cmd = _instruction_line("CMD", spec.get("cmd_override"))
    if entrypoint:
        lines.append(entrypoint)
        if cmd:
            lines.append(cmd)
        elif default_cmd:
            lines.append(default_cmd)
        return
    if default_entrypoint:
        lines.append(default_entrypoint)
    lines.append(cmd or default_cmd or 'CMD ["sh"]')


def _finalize_dockerfile(text: str, spec: Dict[str, Any]) -> str:
    args = spec.get("build_args") or {}
    if not args:
        return text.rstrip() + "\n"
    lines = text.rstrip().splitlines()
    global_args = _render_arg_defaults(args)
    stage_args = _render_arg_names(args)
    out: List[str] = []
    inserted_global = False
    for i, line in enumerate(lines):
        if not inserted_global and i > 0 and line.startswith("FROM "):
            out.extend(global_args)
            out.append("")
            inserted_global = True
        out.append(line)
        if line.startswith("FROM "):
            out.extend(stage_args)
            out.append("")
    if not inserted_global:
        return "\n".join(global_args + [""] + lines).rstrip() + "\n"
    return "\n".join(out).rstrip() + "\n"


def _clean_path(value: Any, default: str) -> str:
    text = str(value or default).strip()
    return text.strip("/") or default.strip("/")


def _abs_dir(value: Any, default: str) -> str:
    text = str(value or default).strip() or default
    return text if text.startswith("/") else "/" + text


def _health_path(spec: Dict[str, Any]) -> str:
    path = str(spec.get("health_path") or DEFAULT_HEALTH_PATH).strip()
    if not path:
        path = DEFAULT_HEALTH_PATH
    return path if path.startswith("/") else "/" + path


def _node_image(version: Any, alpine: bool = False, slim: bool = False) -> str:
    tag = str(version or DEFAULT_NODE_ALPINE).strip()
    if not tag:
        tag = DEFAULT_NODE_ALPINE
    if "-" in tag:
        return f"node:{tag}"
    if alpine:
        return f"node:{tag}-alpine"
    if slim:
        return f"node:{tag}-bookworm-slim"
    return f"node:{tag}"


def _custom_image(spec: Dict[str, Any], *keys: str) -> Optional[str]:
    if not spec.get("use_custom_images") and not any(str(spec.get(k) or "").strip() for k in keys):
        return None
    for key in keys:
        image = str(spec.get(key) or "").strip()
        if image:
            return image
    return None


def _is_node_runtime_image(image: str) -> bool:
    last = image.rsplit("/", 1)[-1].lower()
    return last.startswith("node:") or "/node" in image.lower() or "nodejs" in last


def _replace_from_alias(text: str, alias: str, image: str) -> str:
    pattern = re.compile(rf"^FROM\s+\S+(\s+AS\s+{re.escape(alias)}\b)", re.IGNORECASE | re.MULTILINE)
    return pattern.sub(lambda m: f"FROM {image}{m.group(1)}", text)


def _replace_first_from(text: str, image: str) -> str:
    pattern = re.compile(r"^FROM\s+\S+(\s+AS\s+\S+)?", re.IGNORECASE | re.MULTILINE)
    return pattern.sub(lambda m: f"FROM {image}{m.group(1) or ''}", text, count=1)


def _alpine_pkg_run(packages: List[str], upgrade_packages: Optional[List[str]] = None, remove_npm: bool = False) -> str:
    packages = [p for p in packages if p]
    upgrade_packages = [p for p in (upgrade_packages or []) if p]
    lines = [
        "RUN apk update \\",
        "    && apk upgrade --no-cache \\",
        "    && apk add --no-cache \\",
    ]
    for i, pkg in enumerate(packages):
        lines.append(f"        {pkg} \\")
    if upgrade_packages:
        lines.append("    && apk add --no-cache --upgrade \\")
        for i, pkg in enumerate(upgrade_packages):
            lines.append(f"        {pkg} \\")
    if remove_npm:
        lines.extend(
            [
                "    && rm -rf /usr/local/lib/node_modules/npm \\",
                "             /usr/local/bin/npm \\",
                "             /usr/local/bin/npx \\",
                "             /usr/local/bin/corepack \\",
                "             /root/.npm \\",
                "    && rm -rf /var/cache/apk/* \\",
                "    && update-ca-certificates",
            ]
        )
    else:
        lines.append("    && rm -rf /var/cache/apk/* \\")
        lines.append("    && update-ca-certificates")
    return "\n".join(lines)


def _openshift_perms(paths: List[str]) -> str:
    joined = " ".join(paths)
    return f"RUN chgrp -R 0 {joined} \\\n    && chmod -R g+rwX {joined}"


def _alpine_user(uid: int, gid: int, user: str = DEFAULT_USER, add_to_root: bool = True) -> str:
    root_line = f" \\\n    && adduser {user} root" if add_to_root else ""
    return f"RUN addgroup -g {gid} {user} \\\n    && adduser -D -u {uid} -G {user} {user}{root_line}"


def _healthcheck(
    language: str, port: int, path: str = DEFAULT_HEALTH_PATH, spec: Optional[Dict[str, Any]] = None
) -> str:
    """A conservative TCP/HTTP healthcheck. Distroless has no shell/curl, so we
    use a language runtime one-liner where possible, else a busybox-style probe."""
    spec = spec or {}
    interval = str(spec.get("healthcheck_interval") or "30s").strip()
    timeout = str(spec.get("healthcheck_timeout") or "5s").strip()
    start_period = str(spec.get("healthcheck_start_period") or "10s").strip()
    retries = int(spec.get("healthcheck_retries") or 3)
    custom_command = str(spec.get("healthcheck_command") or "").strip()
    prefix = (
        f"HEALTHCHECK --interval={interval} --timeout={timeout} --start-period={start_period} --retries={retries} \\\n"
    )
    if custom_command:
        command = custom_command[4:].strip() if custom_command.upper().startswith("CMD ") else custom_command
        return prefix + f"  CMD {command}"
    endpoint = f"http://127.0.0.1:{port}{path if path.startswith('/') else '/' + path}"
    if language == "python":
        return (
            prefix
            + f"  CMD python -c \"import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('{endpoint}').status==200 else 1)\""
        )
    if language == "node":
        return (
            prefix
            + f"  CMD node -e \"require('http').get('{endpoint}',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))\""
        )
    # Go/Rust/static/distroless: prefer a baked-in static probe binary or wget.
    return prefix + f"  CMD wget -qO- {endpoint} >/dev/null || exit 1"


def _security_context_yaml(uid: int, gid: int) -> str:
    """Companion k8s securityContext that pairs with the hardened image."""
    return security_context_generator.generate_security_context({"uid": uid, "gid": gid})


# ---------------------------------------------------------------------------
# Per-language stage builders
# Each returns a dict with: builder (build stage text), runtime_base,
# runtime_setup (lines run as root before USER), runtime_copy (COPY --from),
# cmd (exec-form), needs_shell (bool), notes (list[str]).
# ---------------------------------------------------------------------------
def _python_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    pm = spec.get("package_manager", "pip")
    fw = spec.get("framework", "generic")
    port = spec["port"]
    hardening = spec["hardening"]

    install = {
        "pip": "pip install --no-cache-dir --prefix=/install -r requirements.txt",
        "poetry": "pip install --no-cache-dir poetry && poetry export -f requirements.txt --without-hashes -o req.txt && pip install --no-cache-dir --prefix=/install -r req.txt",
        "uv": "pip install --no-cache-dir uv && uv pip install --system --prefix=/install -r requirements.txt",
        "pipenv": "pip install --no-cache-dir pipenv && pipenv requirements > req.txt && pip install --no-cache-dir --prefix=/install -r req.txt",
    }.get(pm, "pip install --no-cache-dir --prefix=/install -r requirements.txt")

    copy_manifests = {
        "pip": "COPY requirements.txt .",
        "poetry": "COPY pyproject.toml poetry.lock* .",
        "uv": "COPY requirements.txt .",
        "pipenv": "COPY Pipfile Pipfile.lock .",
    }.get(pm, "COPY requirements.txt .")

    builder = (
        f"FROM python:{v}-slim AS builder\n"
        "WORKDIR /build\n"
        "ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1\n"
        "# Build deps for wheels that need a compiler (pinned, cleaned up after).\n"
        "RUN apt-get update && apt-get install -y --no-install-recommends build-essential \\\n"
        " && rm -rf /var/lib/apt/lists/*\n"
        f"{copy_manifests}\n"
        f"RUN {install}\n"
        "COPY . .\n"
    )

    app_module = {
        "fastapi": f"uvicorn main:app --host 0.0.0.0 --port {port}",
        "flask": f"gunicorn -b 0.0.0.0:{port} app:app",
        "django": f"gunicorn -b 0.0.0.0:{port} {spec.get('app_name', 'app')}.wsgi:application",
        "generic": "python -m app",
    }.get(fw, "python -m app")
    cmd = "[" + ", ".join(f'"{p}"' for p in app_module.split()) + "]"

    if hardening == "hardened":
        runtime_base = "gcr.io/distroless/python3-debian12:nonroot"
        runtime_setup = [
            "# distroless/python ships CPython; copy site-packages + app from builder.",
            "COPY --from=builder /install /usr/local",
            "COPY --from=builder --chown=nonroot:nonroot /build /app",
        ]
        runtime_copy = []
        needs_shell = False
        notes = ["Distroless python image runs as the built-in `nonroot` (UID 65532) user."]
        user_line = "USER nonroot"
    else:
        base_tag = f"python:{v}-alpine" if hardening == "alpine" else f"python:{v}-slim"
        runtime_base = base_tag
        runtime_setup = [
            "COPY --from=builder /install /usr/local",
            "COPY --from=builder --chown=appuser:appuser /build /app",
        ]
        runtime_copy = []
        needs_shell = True
        notes = []
        user_line = "USER appuser"

    return {
        "builder": builder,
        "runtime_base": runtime_base,
        "runtime_setup": runtime_setup,
        "env": ["ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/usr/local/bin:$PATH"],
        "cmd": cmd,
        "needs_shell": needs_shell,
        "user_line": user_line,
        "notes": notes,
    }


def _node_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    pm = spec.get("package_manager", "npm")
    fw = spec.get("framework", "generic")
    port = spec["port"]
    hardening = spec["hardening"]

    ci_install = {
        "npm": "npm ci --omit=dev",
        "yarn": "corepack enable && yarn install --frozen-lockfile --production",
        "pnpm": "corepack enable && pnpm install --frozen-lockfile --prod",
    }.get(pm, "npm ci --omit=dev")
    full_install = {
        "npm": "npm ci",
        "yarn": "corepack enable && yarn install --frozen-lockfile",
        "pnpm": "corepack enable && pnpm install --frozen-lockfile",
    }.get(pm, "npm ci")
    manifests = {
        "npm": "COPY package.json package-lock.json* ./",
        "yarn": "COPY package.json yarn.lock* ./",
        "pnpm": "COPY package.json pnpm-lock.yaml* ./",
    }.get(pm, "COPY package.json package-lock.json* ./")

    is_static = fw in ("react-static", "vue-static")
    build_cmd = "npm run build" if pm == "npm" else ("yarn build" if pm == "yarn" else "pnpm build")

    builder = (
        f"FROM node:{v}-bookworm-slim AS deps\n"
        "WORKDIR /app\n"
        f"{manifests}\n"
        f"RUN {full_install if (is_static or fw in ('next', 'nestjs')) else ci_install}\n"
        "\n"
        f"FROM node:{v}-bookworm-slim AS builder\n"
        "WORKDIR /app\n"
        "COPY --from=deps /app/node_modules ./node_modules\n"
        "COPY . .\n" + (f"RUN {build_cmd}\n" if (is_static or fw in ("next", "nestjs")) else "")
    )

    if is_static:
        # Static SPA -> served by nginx-unprivileged (non-root by default)
        out_dir = "dist" if fw == "vue-static" else "build"
        return {
            "builder": builder,
            "runtime_base": "nginxinc/nginx-unprivileged:1.27-alpine",
            "runtime_setup": [
                f"COPY --from=builder /app/{out_dir} /usr/share/nginx/html",
                "# Custom hardened nginx.conf is recommended (listen 8080; non-root).",
            ],
            "env": [],
            "cmd": '["nginx", "-g", "daemon off;"]',
            "needs_shell": True,
            "user_line": "USER 101",
            "notes": ["nginx-unprivileged listens on 8080 and runs as UID 101 by default."],
            "static": True,
        }

    if hardening == "hardened":
        runtime_base = "gcr.io/distroless/nodejs%s-debian12:nonroot" % v
        runtime_setup = [
            "COPY --from=builder --chown=nonroot:nonroot /app /app",
        ]
        cmd = '["server.js"]' if fw != "next" else '["node_modules/.bin/next", "start"]'
        if fw == "next":
            runtime_setup = [
                "COPY --from=builder --chown=nonroot:nonroot /app/.next/standalone /app",
                "COPY --from=builder --chown=nonroot:nonroot /app/.next/static /app/.next/static",
                "COPY --from=builder --chown=nonroot:nonroot /app/public /app/public",
            ]
            cmd = '["server.js"]'
        return {
            "builder": builder,
            "runtime_base": runtime_base,
            "runtime_setup": runtime_setup,
            "env": ["ENV NODE_ENV=production"],
            "cmd": cmd,
            "needs_shell": False,
            "user_line": "USER nonroot",
            "notes": ["Distroless nodejs image — `node` is the implicit ENTRYPOINT, CMD is the entry script."],
        }

    base_tag = f"node:{v}-alpine" if hardening == "alpine" else f"node:{v}-bookworm-slim"
    return {
        "builder": builder,
        "runtime_base": base_tag,
        "runtime_setup": [
            "COPY --from=builder --chown=appuser:appuser /app /app",
        ],
        "env": ["ENV NODE_ENV=production"],
        "cmd": '["node", "server.js"]',
        "needs_shell": True,
        "user_line": "USER appuser",
        "notes": [],
    }


def _go_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    hardening = spec["hardening"]
    app = spec.get("app_name", "app")
    builder = (
        f"FROM golang:{v}-bookworm AS builder\n"
        "WORKDIR /src\n"
        "ENV CGO_ENABLED=0 GOOS=linux\n"
        "# Cache modules separately from source for faster rebuilds.\n"
        "COPY go.mod go.sum ./\n"
        "RUN go mod download && go mod verify\n"
        "COPY . .\n"
        "# Static, stripped binary. -trimpath improves build reproducibility.\n"
        f'RUN go build -trimpath -ldflags="-s -w" -o /out/{app} ./...\n'
    )
    if hardening in ("hardened", "alpine"):
        runtime_base = "gcr.io/distroless/static-debian12:nonroot"
        notes = ["Static Go binary on distroless/static — no libc, no shell, ~2MB base."]
        user_line = "USER nonroot"
        chown = "nonroot:nonroot"
    else:
        runtime_base = "debian:12-slim"
        notes = []
        user_line = "USER appuser"
        chown = "appuser:appuser"
    return {
        "builder": builder,
        "runtime_base": runtime_base,
        "runtime_setup": [f"COPY --from=builder --chown={chown} /out/{app} /app/{app}"],
        "env": [],
        "cmd": f'["/app/{app}"]',
        "needs_shell": hardening not in ("hardened", "alpine"),
        "user_line": user_line,
        "notes": notes,
    }


def _java_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    pm = spec.get("package_manager", "maven")
    hardening = spec["hardening"]
    if pm == "gradle":
        builder = (
            f"FROM gradle:jdk{v} AS builder\n"
            "WORKDIR /home/gradle/src\n"
            "COPY --chown=gradle:gradle . .\n"
            "RUN gradle clean bootJar --no-daemon\n"
            "RUN cp build/libs/*.jar /tmp/app.jar\n"
        )
    else:
        builder = (
            f"FROM maven:3.9-eclipse-temurin-{v} AS builder\n"
            "WORKDIR /build\n"
            "# Resolve deps in a cached layer before copying source.\n"
            "COPY pom.xml .\n"
            "RUN mvn -B -e -ntp dependency:go-offline\n"
            "COPY src ./src\n"
            "RUN mvn -B -e -ntp clean package -DskipTests \\\n"
            " && cp target/*.jar /tmp/app.jar\n"
        )
    if hardening == "hardened":
        runtime_base = f"gcr.io/distroless/java{v}-debian12:nonroot"
        user_line = "USER nonroot"
        chown = "nonroot:nonroot"
        notes = ["Distroless java — JRE only, no shell. CMD is the classpath/jar."]
        cmd = '["/app/app.jar"]'
    else:
        runtime_base = f"eclipse-temurin:{v}-jre-jammy"
        user_line = "USER appuser"
        chown = "appuser:appuser"
        notes = []
        cmd = '["java", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/app.jar"]'
    return {
        "builder": builder,
        "runtime_base": runtime_base,
        "runtime_setup": [f"COPY --from=builder --chown={chown} /tmp/app.jar /app/app.jar"],
        "env": ['ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75.0 -XX:+UseContainerSupport"'],
        "cmd": cmd,
        "needs_shell": hardening != "hardened",
        "user_line": user_line,
        "notes": notes,
    }


def _rust_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    hardening = spec["hardening"]
    app = spec.get("app_name", "app")
    builder = (
        f"FROM rust:{v}-slim-bookworm AS builder\n"
        "WORKDIR /src\n"
        "# Pre-build dependencies for layer caching.\n"
        "COPY Cargo.toml Cargo.lock ./\n"
        "RUN mkdir src && echo 'fn main(){}' > src/main.rs && cargo build --release && rm -rf src\n"
        "COPY . .\n"
        "RUN cargo build --release && cp target/release/" + app + " /out\n"
    )
    if hardening in ("hardened", "alpine"):
        runtime_base = "gcr.io/distroless/cc-debian12:nonroot"
        user_line = "USER nonroot"
        chown = "nonroot:nonroot"
        notes = ["distroless/cc carries glibc for dynamically-linked Rust binaries."]
    else:
        runtime_base = "debian:12-slim"
        user_line = "USER appuser"
        chown = "appuser:appuser"
        notes = []
    return {
        "builder": builder,
        "runtime_base": runtime_base,
        "runtime_setup": [f"COPY --from=builder --chown={chown} /out /app/{app}"],
        "env": [],
        "cmd": f'["/app/{app}"]',
        "needs_shell": hardening not in ("hardened", "alpine"),
        "user_line": user_line,
        "notes": notes,
    }


def _dotnet_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    hardening = spec["hardening"]
    app = spec.get("app_name", "app")
    builder = (
        f"FROM mcr.microsoft.com/dotnet/sdk:{v} AS builder\n"
        "WORKDIR /src\n"
        "COPY *.csproj ./\n"
        "RUN dotnet restore\n"
        "COPY . .\n"
        "RUN dotnet publish -c Release -o /app /p:UseAppHost=false\n"
    )
    if hardening == "hardened":
        runtime_base = f"mcr.microsoft.com/dotnet/aspnet:{v}-jammy-chiseled"
        notes = ["Chiseled (Ubuntu distroless) .NET image — no shell, runs as `app` (UID 64198)."]
        user_line = "USER $APP_UID"
        chown = "$APP_UID:$APP_UID"
    else:
        runtime_base = f"mcr.microsoft.com/dotnet/aspnet:{v}-jammy"
        notes = []
        user_line = "USER appuser"
        chown = "appuser:appuser"
    return {
        "builder": builder,
        "runtime_base": runtime_base,
        "runtime_setup": [f"COPY --from=builder --chown={chown} /app /app"],
        "env": ["ENV ASPNETCORE_URLS=http://+:%d DOTNET_RUNNING_IN_CONTAINER=true" % spec["port"]],
        "cmd": f'["dotnet", "/app/{app}.dll"]',
        "needs_shell": hardening != "hardened",
        "user_line": user_line,
        "notes": notes,
    }


def _ruby_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    port = spec["port"]
    builder = (
        f"FROM ruby:{v}-slim AS builder\n"
        "WORKDIR /app\n"
        "RUN apt-get update && apt-get install -y --no-install-recommends build-essential \\\n"
        " && rm -rf /var/lib/apt/lists/*\n"
        "COPY Gemfile Gemfile.lock ./\n"
        "RUN bundle config set --local without 'development test' \\\n"
        " && bundle config set --local deployment 'true' \\\n"
        " && bundle install --jobs 4\n"
        "COPY . .\n"
    )
    return {
        "builder": builder,
        "runtime_base": f"ruby:{v}-slim",
        "runtime_setup": [
            "COPY --from=builder --chown=appuser:appuser /usr/local/bundle /usr/local/bundle",
            "COPY --from=builder --chown=appuser:appuser /app /app",
        ],
        "env": ["ENV RAILS_ENV=production RACK_ENV=production BUNDLE_DEPLOYMENT=true"],
        "cmd": f'["bundle", "exec", "rackup", "-o", "0.0.0.0", "-p", "{port}"]',
        "needs_shell": True,
        "user_line": "USER appuser",
        "notes": [],
    }


def _php_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    builder = (
        "FROM composer:2 AS vendor\n"
        "WORKDIR /app\n"
        "COPY composer.json composer.lock ./\n"
        "RUN composer install --no-dev --no-scripts --prefer-dist --optimize-autoloader --no-interaction\n"
    )
    return {
        "builder": builder,
        "runtime_base": f"php:{v}-fpm-alpine",
        "runtime_setup": [
            "COPY --from=vendor --chown=appuser:appuser /app/vendor /app/vendor",
            "COPY --chown=appuser:appuser . /app",
        ],
        "env": [],
        "cmd": '["php-fpm"]',
        "needs_shell": True,
        "user_line": "USER appuser",
        "notes": ["For Laravel, add `php artisan optimize` and serve via nginx/php-fpm."],
    }


def _static_stage(spec: Dict[str, Any]) -> Dict[str, Any]:
    v = spec["version"]
    builder = (
        "FROM node:22-bookworm-slim AS builder\n"
        "WORKDIR /app\n"
        "COPY package.json package-lock.json* ./\n"
        "RUN npm ci\n"
        "COPY . .\n"
        "RUN npm run build\n"
    )
    return {
        "builder": builder,
        "runtime_base": f"nginxinc/nginx-unprivileged:{v}-alpine",
        "runtime_setup": [
            "COPY --from=builder /app/dist /usr/share/nginx/html",
        ],
        "env": [],
        "cmd": '["nginx", "-g", "daemon off;"]',
        "needs_shell": True,
        "user_line": "USER 101",
        "notes": ["nginx-unprivileged runs as UID 101 and listens on 8080."],
        "static": True,
    }


_BUILDERS = {
    "python": _python_stage,
    "node": _node_stage,
    "go": _go_stage,
    "java": _java_stage,
    "rust": _rust_stage,
    "dotnet": _dotnet_stage,
    "ruby": _ruby_stage,
    "php": _php_stage,
    "static": _static_stage,
}


# ---------------------------------------------------------------------------
# Assembler
# ---------------------------------------------------------------------------
def _normalize(spec: Dict[str, Any]) -> Dict[str, Any]:
    spec = dockerfile_templates.apply_preset(spec or {})
    ai_advice = ollama_dockerfile_advisor.advise(spec)
    if spec.get("app_description") and _as_bool(spec.get("auto_apply_ai"), True):
        inferred = ai_advice.get("inferred") or {}
        for key, value in inferred.items():
            if value not in (None, ""):
                spec[key] = value

    architecture = (spec.get("architecture") or "single").lower()
    if architecture not in ARCHITECTURES:
        architecture = "single"

    if architecture == "angular-node":
        language = "node"
    elif architecture == "angular-rust":
        language = "rust"
    else:
        language = (spec.get("language") or "python").lower()
    if language not in CATALOG:
        language = "custom"
    cat = CATALOG[language]
    default_version = cat["default_version"]
    if architecture == "angular-node":
        default_version = DEFAULT_ANGULAR_NODE
    elif architecture == "angular-rust":
        default_version = DEFAULT_RUST_ALPINE

    out = dict(spec)
    out["ai_advice"] = ai_advice
    out["architecture"] = architecture
    out["language"] = language
    out["version"] = str(spec.get("version") or default_version)
    out["framework"] = spec.get("framework") or cat["frameworks"][0]
    out["package_manager"] = spec.get("package_manager") or cat["package_managers"][0]
    out["port"] = int(spec.get("port") or cat["default_port"])
    out["app_name"] = (spec.get("app_name") or "app").strip() or "app"
    out["hardening"] = spec.get("hardening") or "hardened"
    if out["hardening"] not in HARDENING_PROFILES:
        out["hardening"] = "hardened"
    out["uid"] = int(spec.get("uid") or DEFAULT_UID)
    out["gid"] = int(spec.get("gid") or DEFAULT_GID)
    out["include_healthcheck"] = _as_bool(spec.get("include_healthcheck"), True)
    out["include_sbom"] = _as_bool(spec.get("include_sbom"), True)
    out["build_args"] = _parse_kv_map(spec.get("build_args"), allow_key_only=True)
    out["env_vars"] = _parse_kv_map(spec.get("env_vars"))
    out["extra_labels"] = spec.get("extra_labels") or {}
    out["extra_labels"].update(_parse_kv_map(spec.get("labels")))
    out["additional_expose_ports"] = _parse_ports(spec.get("additional_expose_ports"))
    out["runtime_run_commands"] = _split_lines(spec.get("runtime_run_commands"))
    out["entrypoint_override"] = str(spec.get("entrypoint_override") or "").strip()
    out["cmd_override"] = str(spec.get("cmd_override") or "").strip()
    out["stop_signal"] = str(spec.get("stop_signal") or "SIGTERM").strip()
    out["healthcheck_interval"] = str(spec.get("healthcheck_interval") or "30s").strip()
    out["healthcheck_timeout"] = str(spec.get("healthcheck_timeout") or "5s").strip()
    out["healthcheck_start_period"] = str(spec.get("healthcheck_start_period") or "10s").strip()
    out["healthcheck_retries"] = int(spec.get("healthcheck_retries") or 3)
    out["healthcheck_command"] = str(spec.get("healthcheck_command") or "").strip()
    out["deployment_profile"] = (spec.get("deployment_profile") or "production").lower()
    if out["deployment_profile"] not in DEPLOYMENT_PROFILES:
        out["deployment_profile"] = "production"
    out["base_variant"] = (spec.get("base_variant") or "auto").lower()
    if out["base_variant"] not in BASE_VARIANTS:
        out["base_variant"] = "auto"
    out["target_platform"] = (
        spec.get("target_platform") or ("openshift" if _as_bool(spec.get("openshift"), False) else "generic")
    ).lower()
    if out["target_platform"] not in PLATFORMS:
        out["target_platform"] = "custom"
    out["stage_mode"] = dockerfile_templates.normalize_stage_mode(spec.get("stage_mode"))
    out["runtime_family"] = dockerfile_templates.normalize_runtime_family(spec.get("runtime_family"))
    if out["base_variant"] == "ubi-runtime":
        out["runtime_family"] = "ubi"
    elif out["base_variant"] == "scratch":
        out["runtime_family"] = "scratch"
    elif out["base_variant"] == "debian-slim":
        out["runtime_family"] = "debian-slim"
    elif out["base_variant"] == "alpine-os":
        out["runtime_family"] = "alpine"
    out["buildkit_enabled"] = _as_bool(spec.get("buildkit_enabled"), True)
    out["buildkit_cache_mounts"] = _as_bool(spec.get("buildkit_cache_mounts"), True)
    out["buildkit_ssh_mount"] = _as_bool(spec.get("buildkit_ssh_mount"), False)
    out["buildkit_secret_ids"] = _split_words(spec.get("buildkit_secret_ids"))
    out["buildkit_bind_mounts"] = _split_lines(spec.get("buildkit_bind_mounts"))
    out["buildkit_npmrc_secret"] = _as_bool(spec.get("buildkit_npmrc_secret"), False)
    out["health_path"] = _health_path(out)
    out["alpine_version"] = str(spec.get("alpine_version") or DEFAULT_ALPINE_VERSION)
    out["app_dir"] = _abs_dir(spec.get("app_dir"), "/opt/app")
    out["start_command"] = str(spec.get("start_command") or "node src/server.js").strip()
    out["backend_path"] = _clean_path(spec.get("backend_path"), "backend")
    out["frontend_path"] = _clean_path(spec.get("frontend_path"), "frontend")
    out["frontend_dist"] = _clean_path(spec.get("frontend_dist"), "dist/frontend/browser")
    out["frontend_build_command"] = str(
        spec.get("frontend_build_command") or "npm run build -- --configuration production"
    ).strip()
    out["backend_entry"] = str(spec.get("backend_entry") or "index.js").strip()
    out["binary_name"] = str(spec.get("binary_name") or out["app_name"]).strip()
    out["frontend_node_version"] = str(
        spec.get("frontend_node_version") or (DEFAULT_NODE_ALPINE if architecture == "angular-rust" else out["version"])
    )
    out["rust_version"] = str(
        spec.get("rust_version") or (out["version"] if language == "rust" else DEFAULT_RUST_ALPINE)
    )
    out["include_tini"] = _as_bool(spec.get("include_tini"), True)
    out["openshift"] = out["target_platform"] == "openshift" or _as_bool(spec.get("openshift"), False)
    out["random_uid_compatible"] = _as_bool(spec.get("random_uid_compatible"), out["openshift"])
    out["non_root_user"] = _as_bool(spec.get("non_root_user"), True)
    out["read_only_rootfs"] = _as_bool(spec.get("read_only_rootfs"), True)
    out["tmp_writable_dirs"] = " ".join(_split_words(spec.get("tmp_writable_dirs") or "/tmp"))
    out["drop_capabilities"] = _as_bool(spec.get("drop_capabilities"), True)
    out["no_new_privileges"] = _as_bool(spec.get("no_new_privileges"), True)
    out["remove_shell"] = _as_bool(spec.get("remove_shell"), out["hardening"] == "hardened")
    out["minimal_ca_certificates"] = _as_bool(spec.get("minimal_ca_certificates"), True)
    out["pinned_package_versions"] = _as_bool(spec.get("pinned_package_versions"), False)
    out["checksum_verification"] = _as_bool(spec.get("checksum_verification"), False)
    out["include_supply_chain"] = _as_bool(spec.get("include_supply_chain"), out["include_sbom"])
    out["include_cosign"] = _as_bool(spec.get("include_cosign"), True)
    out["include_route"] = _as_bool(spec.get("include_route"), out["target_platform"] == "openshift")
    out["include_debug_tools"] = _as_bool(spec.get("include_debug_tools"), out["deployment_profile"] != "production")
    out["remove_package_managers"] = _as_bool(spec.get("remove_package_managers"), True)
    out["install_runtime_packages"] = _as_bool(spec.get("install_runtime_packages"), True)
    out["use_custom_images"] = _as_bool(spec.get("use_custom_images"), False)
    for key in (
        "custom_deps_image",
        "custom_build_image",
        "custom_backend_image",
        "custom_frontend_image",
        "custom_runtime_image",
        "builder_image",
        "runtime_image",
    ):
        out[key] = str(spec.get(key) or "").strip()
    if out["builder_image"] and not out["custom_build_image"]:
        out["custom_build_image"] = out["builder_image"]
    if out["runtime_image"] and not out["custom_runtime_image"]:
        out["custom_runtime_image"] = out["runtime_image"]
    if any(
        out[k]
        for k in (
            "custom_deps_image",
            "custom_build_image",
            "custom_backend_image",
            "custom_frontend_image",
            "custom_runtime_image",
            "builder_image",
            "runtime_image",
        )
    ):
        out["use_custom_images"] = True
    out["runtime_packages"] = _split_words(spec.get("runtime_packages"))
    out["dependency_manifest_files"] = dockerfile_templates.split_paths(
        spec.get("dependency_manifest_files")
        or dockerfile_templates.dependency_manifest_defaults(out["language"], out["package_manager"])
    )
    out["dependency_install_command"] = str(
        spec.get("dependency_install_command")
        or dockerfile_templates.dependency_install_default(out["language"], out["package_manager"])
    ).strip()
    out["source_copy_paths"] = dockerfile_templates.split_paths(spec.get("source_copy_paths") or ".")
    out["build_command"] = str(spec.get("build_command") or "").strip()
    out["test_command"] = str(spec.get("test_command") or "").strip()
    out["lint_command"] = str(spec.get("lint_command") or "").strip()
    out["security_scan_command"] = str(spec.get("security_scan_command") or "").strip()
    out["artifact_paths"] = dockerfile_templates.split_paths(spec.get("artifact_paths"))
    out["runtime_copy_paths"] = dockerfile_templates.split_paths(spec.get("runtime_copy_paths"))
    out["volumes"] = dockerfile_templates.split_paths(spec.get("volumes"))
    out["working_directory"] = _abs_dir(spec.get("working_directory") or spec.get("app_dir"), out["app_dir"])
    out["non_root_strategy"] = str(
        spec.get("non_root_strategy") or ("openshift-random" if out["openshift"] else "numeric")
    ).strip()
    out["app_description"] = str(spec.get("app_description") or "").strip()
    return out


def _dockerignore(language: str) -> str:
    common = [
        "# --- VCS / CI ---",
        ".git",
        ".gitignore",
        ".github",
        ".gitlab-ci.yml",
        "# --- Secrets (never bake into an image) ---",
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*.crt",
        "secrets/",
        "credentials*",
        "# --- Docs / local ---",
        "README.md",
        "*.md",
        "docs/",
        "LICENSE",
        "# --- Editor / OS junk ---",
        ".vscode",
        ".idea",
        ".DS_Store",
        "Thumbs.db",
        "# --- Build / test artefacts ---",
        "Dockerfile",
        "Dockerfile.*",
        ".dockerignore",
        "docker-compose*.yml",
        "tests/",
        "test/",
        "*.log",
        "tmp/",
        "coverage/",
    ]
    per_lang = {
        "python": [
            "__pycache__/",
            "*.pyc",
            ".venv/",
            "venv/",
            ".pytest_cache/",
            ".mypy_cache/",
            "*.egg-info/",
            "dist/",
            "build/",
        ],
        "node": ["node_modules/", "npm-debug.log", "dist/", "build/", ".next/", ".cache/", "coverage/"],
        "go": ["bin/", "vendor/"],
        "java": ["target/", "build/", ".gradle/", "*.class"],
        "rust": ["target/"],
        "dotnet": ["bin/", "obj/"],
        "ruby": ["log/", "tmp/", "vendor/bundle/"],
        "php": ["vendor/", "var/cache/", "var/log/"],
        "static": ["node_modules/", "dist/", "build/"],
    }
    lines = common + ["# --- Language-specific ---"] + per_lang.get(language, [])
    return "\n".join(lines) + "\n"


def _security_checklist(spec: Dict[str, Any], stage: Dict[str, Any]) -> List[Dict[str, str]]:
    h = spec["hardening"]
    checks = [
        {
            "id": "multi-stage",
            "title": "Multi-stage build",
            "status": "pass",
            "detail": "Build toolchain & source are isolated in builder stages; only artefacts ship.",
        },
        {
            "id": "minimal-base",
            "title": "Minimal runtime base",
            "status": "pass" if h in ("hardened", "alpine") else "info",
            "detail": f"Runtime base: {stage['runtime_base']}."
            + (" Distroless/minimal — no shell or package manager." if h == "hardened" else ""),
        },
        {
            "id": "non-root",
            "title": "Runs as non-root (CIS 4.1)",
            "status": "pass",
            "detail": f"{stage['user_line']} — never runs as UID 0.",
        },
        {
            "id": "pinned-base",
            "title": "Pinned base image tag",
            "status": "pass",
            "detail": "Base images use explicit version tags. Pin to @sha256 digests in CI for full immutability.",
        },
        {
            "id": "no-secrets",
            "title": "No secrets in image (CIS 4.10)",
            "status": "pass",
            "detail": ".dockerignore excludes .env/keys; pass secrets at runtime or via BuildKit --secret.",
        },
        {
            "id": "copy-not-add",
            "title": "COPY over ADD (CIS 4.9)",
            "status": "pass",
            "detail": "Only COPY is used; no remote/auto-extract ADD.",
        },
        {
            "id": "healthcheck",
            "title": "HEALTHCHECK defined (CIS 4.6)",
            "status": "pass" if spec["include_healthcheck"] else "warn",
            "detail": "Container reports liveness to the orchestrator."
            if spec["include_healthcheck"]
            else "No HEALTHCHECK — enable for self-healing.",
        },
        {
            "id": "exec-form",
            "title": "Exec-form ENTRYPOINT/CMD",
            "status": "pass",
            "detail": "JSON exec form ensures signals (SIGTERM) reach PID 1 for graceful shutdown.",
        },
        {
            "id": "layer-clean",
            "title": "Package cache cleanup",
            "status": "pass",
            "detail": "apt/apk caches removed in the same layer; --no-install-recommends / --no-cache used.",
        },
        {
            "id": "readonly-fs",
            "title": "Read-only root filesystem ready",
            "status": "pass",
            "detail": "Pair with readOnlyRootFilesystem: true + emptyDir for writable tmp paths.",
        },
        {
            "id": "drop-caps",
            "title": "Drop ALL capabilities",
            "status": "info",
            "detail": "Set capabilities.drop:[ALL] in the pod securityContext (provided below).",
        },
        {
            "id": "sbom-scan",
            "title": "SBOM + CVE scan",
            "status": "pass" if spec["include_sbom"] else "info",
            "detail": "Generate SBOM (syft) and scan (trivy/grype) in CI; commands provided below.",
        },
    ]
    return checks


def _build_scan_commands(spec: Dict[str, Any]) -> List[Dict[str, str]]:
    img = f"{spec['app_name']}:${{IMAGE_VERSION:-latest}}"
    commands = [
        {
            "label": "Build (BuildKit + provenance + SBOM)",
            "cmd": f"DOCKER_BUILDKIT=1 docker build --sbom=true --provenance=true -t {img} .",
            "note": "BuildKit attaches SBOM and provenance attestations when supported by the builder.",
        },
        {
            "label": "Pin base image digests",
            "cmd": "docker buildx imagetools inspect <base-image>:<tag> --format '{{.Manifest.Digest}}'",
            "note": "Replace FROM tags with @sha256 digests in CI for immutable production builds.",
        },
    ]
    if spec["include_sbom"]:
        commands += [
            {
                "label": "Generate SBOM (Syft)",
                "cmd": f"syft {img} -o spdx-json > sbom.spdx.json",
                "note": "SPDX SBOM for supply-chain and audit evidence.",
            },
            {
                "label": "Scan for CVEs (Trivy)",
                "cmd": f"trivy image --severity HIGH,CRITICAL --exit-code 1 {img}",
                "note": "Fail CI on HIGH/CRITICAL vulnerabilities.",
            },
            {
                "label": "Scan for CVEs (Grype, alt)",
                "cmd": f"grype {img} --fail-on high",
                "note": "Alternative scanner for cross-checking Trivy findings.",
            },
            {
                "label": "Lint the Dockerfile (Hadolint)",
                "cmd": "hadolint Dockerfile",
                "note": "Static analysis for Dockerfile best practices.",
            },
        ]
    return commands


def _commands_text(commands: List[Dict[str, str]]) -> str:
    lines: List[str] = []
    for command in commands:
        lines.append(f"# {command.get('label', 'Command')}")
        lines.append(command.get("cmd", ""))
        if command.get("note"):
            lines.append(f"# {command['note']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _validation_text(findings: List[Dict[str, str]]) -> str:
    if not findings:
        return "No material Dockerfile validation findings.\n"
    lines = ["# Dockerfile Validation Findings", ""]
    for issue in findings:
        lines.extend(
            [
                f"## {issue['severity'].upper()} - {issue['title']}",
                issue["detail"],
                f"Remediation: {issue['remediation']}",
                "",
            ]
        )
    return "\n".join(lines)


def _score_text(score: Dict[str, Any]) -> str:
    lines = [
        f"Overall score: {score.get('overall', 0)}/100",
        f"Grade: {score.get('grade', 'N/A')}",
        "",
        "# Categories",
    ]
    for name, value in (score.get("categories") or {}).items():
        lines.append(f"- {name}: {value}/100")
    remediations = score.get("remediations") or []
    if remediations:
        lines.extend(["", "# Remediation suggestions"])
        lines.extend(f"- {item}" for item in remediations)
    return "\n".join(lines) + "\n"


def _explanation_text(spec: Dict[str, Any], result: Dict[str, Any], findings: List[Dict[str, str]]) -> str:
    platform = PLATFORMS.get(spec.get("target_platform"), PLATFORMS["generic"])
    lines = [
        f"Generated a {spec.get('stage_mode')} Dockerfile for {spec.get('language')} on {platform['label']}.",
        f"Runtime family: {spec.get('runtime_family')} | hardening: {spec.get('hardening')} | BuildKit: {'enabled' if spec.get('buildkit_enabled') else 'disabled'}.",
        "",
        "Key choices:",
        "- Dependency manifests are copied before full source where the selected template can do so.",
        "- Runtime stages copy build artifacts rather than local build output.",
        "- Kubernetes manifests remain portable unless OpenShift-specific behavior is required.",
    ]
    if spec.get("target_platform") == "openshift":
        lines.extend(
            [
                "- OpenShift mode uses random UID compatible security context when enabled.",
                "- Application directories should be root-group writable with g+rwX instead of chmod 777.",
                "- Route YAML is generated when requested.",
            ]
        )
    if spec.get("buildkit_enabled"):
        lines.append("- BuildKit cache/secret/ssh mounts are used for supported dependency commands.")
    if spec.get("include_supply_chain"):
        lines.append("- Supply-chain commands include SBOM, vulnerability scan, signing, and attestation steps.")
    ai = spec.get("ai_advice") or {}
    if ai.get("suggestions"):
        lines.extend(["", "AI/deterministic advisor suggestions:"])
        lines.extend(f"- {s}" for s in ai.get("suggestions", [])[:8])
    if findings:
        lines.extend(
            ["", f"Validator found {len(findings)} item(s). Fix high/critical findings before production release."]
        )
    notes = result.get("compliance", {}).get("notes") or []
    if notes:
        lines.extend(["", "Template notes:"])
        lines.extend(f"- {n}" for n in notes)
    return "\n".join(lines) + "\n"


def _safe_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    blocked = {"ai_advice"}
    out: Dict[str, Any] = {}
    for key, value in spec.items():
        if key in blocked:
            continue
        if isinstance(value, (str, int, float, bool, list, dict)) or value is None:
            out[key] = value
    return out


def _enrich_result(result: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
    dockerfile = dockerfile_templates.apply_buildkit_cache_mounts(result.get("dockerfile", ""), spec)
    result["dockerfile"] = dockerfile
    result["dockerignore"] = dockerignore_generator.generate_dockerignore(spec["language"], spec)
    security_context = security_context_generator.generate_security_context(spec)
    result["security_context_yaml"] = security_context
    manifests = k8s_manifest_generator.generate_manifests(spec, security_context)
    result.update(manifests)
    supply_chain = supply_chain_generator.generate_supply_chain(spec, result.get("base_images") or {})
    result["supply_chain"] = supply_chain
    result["supply_chain_text"] = supply_chain["text"]
    result["build_commands_text"] = _commands_text(result.get("build_commands") or [])
    findings = dockerfile_validator.validate_dockerfile(dockerfile, result["dockerignore"], spec, security_context)
    score = dockerfile_scorer.score_dockerfile(findings, spec, dockerfile)
    result["validation"] = {
        "findings": findings,
        "warnings": findings,
        "summary": f"{len(findings)} finding(s)",
    }
    result["validation_report"] = _validation_text(findings)
    result["quality_score"] = score
    result["score"] = score
    result["score_report"] = _score_text(score)
    result["ai_advice"] = spec.get("ai_advice") or {}
    result["security_context_notes"] = security_context_generator.explain_security_context(spec)
    result["explanation"] = _explanation_text(spec, result, findings)
    result["spec"] = _safe_spec(spec)
    return result


def _advanced_dockerignore(kind: str) -> str:
    extra = [
        "# --- Workspace build output ---",
        "backend/node_modules/",
        "frontend/node_modules/",
        "frontend/dist/",
        "frontend/.angular/",
        "api/target/",
        "target/",
        ".turbo/",
        ".nx/",
    ]
    base = _dockerignore("node" if kind != "angular-rust" else "rust").rstrip()
    return base + "\n" + "\n".join(extra) + "\n"


def _advanced_result(
    spec: Dict[str, Any],
    dockerfile: str,
    stage: Dict[str, Any],
    stages: List[str],
    base_images: Dict[str, str],
    dockerignore_kind: str,
    notes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    all_notes = list(notes or []) + list(stage.get("notes", []))
    all_notes.append("Pin every FROM to a @sha256 digest in CI for immutable, reproducible builds.")
    if spec["deployment_profile"] != "production":
        all_notes.append(
            "Use the non-prod/debug profile only outside production unless you explicitly accept the larger runtime surface."
        )
    if spec["openshift"]:
        all_notes.append("OpenShift-friendly group permissions are enabled with root-group writable application paths.")
    result = {
        "ok": True,
        "spec": {
            k: spec[k]
            for k in (
                "architecture",
                "deployment_profile",
                "base_variant",
                "language",
                "version",
                "framework",
                "package_manager",
                "port",
                "hardening",
                "app_name",
                "uid",
                "gid",
                "health_path",
                "include_tini",
                "openshift",
                "include_debug_tools",
                "install_runtime_packages",
                "use_custom_images",
                "custom_deps_image",
                "custom_build_image",
                "custom_backend_image",
                "custom_frontend_image",
                "custom_runtime_image",
                "additional_expose_ports",
                "build_args",
                "env_vars",
                "healthcheck_interval",
                "healthcheck_timeout",
                "healthcheck_start_period",
                "healthcheck_retries",
                "healthcheck_command",
                "entrypoint_override",
                "cmd_override",
                "stop_signal",
            )
        },
        "dockerfile": _finalize_dockerfile(dockerfile, spec),
        "dockerignore": _advanced_dockerignore(dockerignore_kind),
        "security_context_yaml": _security_context_yaml(spec["uid"], spec["gid"]),
        "build_commands": _build_scan_commands(spec),
        "security_checklist": _security_checklist(spec, stage),
        "compliance": {
            "frameworks": [
                "CIS Docker Benchmark",
                "NSA/CISA Kubernetes Hardening",
                "OCI Image Spec",
                "SLSA provenance",
            ],
            "notes": all_notes,
        },
        "stages": stages,
        "base_images": base_images,
    }
    return _enrich_result(result, spec)


def _node_install_cmd(pm: str, prod_only: bool = True) -> str:
    if pm == "yarn":
        return "corepack enable && yarn install --frozen-lockfile" + (" --production" if prod_only else "")
    if pm == "pnpm":
        return "corepack enable && pnpm install --frozen-lockfile" + (" --prod" if prod_only else "")
    return "npm ci --omit=dev --ignore-scripts" if prod_only else "npm ci --ignore-scripts"


def _node_manifest_copy(pm: str) -> str:
    if pm == "yarn":
        return "COPY package.json yarn.lock* ./"
    if pm == "pnpm":
        return "COPY package.json pnpm-lock.yaml* ./"
    return "COPY package.json package-lock.json* ./"


def _generate_node_alpine_service(spec: Dict[str, Any]) -> Dict[str, Any]:
    pm = spec.get("package_manager", "npm")
    app_dir = spec["app_dir"]
    runtime_alias = "debug" if spec["deployment_profile"] == "debug" else "runtime"
    deps_image = _custom_image(spec, "custom_deps_image", "custom_build_image") or _node_image(
        spec["version"], alpine=True
    )
    runtime_base = f"alpine:{spec['alpine_version']}"
    if spec["base_variant"] == "node-alpine":
        runtime_base = _node_image(spec["version"], alpine=True)
    runtime_base = _custom_image(spec, "custom_runtime_image") or runtime_base
    uses_plain_alpine = spec["base_variant"] == "alpine-os" and not _is_node_runtime_image(runtime_base)

    runtime_packages = ["git", "ca-certificates"]
    if uses_plain_alpine:
        runtime_packages.insert(0, "nodejs")
    if spec["include_tini"]:
        runtime_packages.append("tini")
    if spec["include_debug_tools"]:
        runtime_packages.extend(DEFAULT_DEBUG_PACKAGES)
    runtime_packages.extend(spec["runtime_packages"])
    runtime_packages = _dedupe(runtime_packages)
    upgrade_packages = ["libcurl", "busybox", "busybox-binsh", "ssl_client"]

    lines = [
        "# syntax=docker/dockerfile:1",
        "",
        f"FROM {deps_image} AS deps",
        "",
        f"WORKDIR {app_dir}",
        "",
        _node_manifest_copy(pm),
        f"RUN {_node_install_cmd(pm, prod_only=True)}",
        "",
        f"FROM {runtime_base} AS {runtime_alias}",
        "",
        _oci_labels(spec["app_name"], "node", spec["extra_labels"]),
        "",
        "ENV APP_DIR=%s \\" % app_dir,
        "    NODE_ENV=production \\",
        f"    PORT={spec['port']} \\",
        "    BASE_PATH=/",
        "",
        "WORKDIR ${APP_DIR}",
        "",
        "COPY --from=deps %s/node_modules ./node_modules" % app_dir,
        "COPY package.json ./",
        "COPY src ./src",
        "COPY public ./public",
        "",
    ]
    env_lines = _render_env_block(spec["env_vars"])
    if env_lines:
        lines[18:18] = env_lines + [""]
    if spec["install_runtime_packages"]:
        lines[11:11] = [_alpine_pkg_run(runtime_packages, upgrade_packages), ""]
    else:
        lines[11:11] = [
            "# Runtime package installation disabled; custom runtime image must include required OS packages, node, certs, and tini if enabled.",
            "",
        ]
    if spec["runtime_run_commands"]:
        lines.extend(_render_run_commands(spec["runtime_run_commands"]))
        lines.append("")
    if spec["openshift"]:
        lines.extend(
            [
                "RUN mkdir -p /work \\",
                f"    && chgrp -R 0 {app_dir} /work \\",
                f"    && chmod -R g+rwX {app_dir} /work",
            ]
        )
    else:
        lines.append(f"RUN mkdir -p /work && chown -R {spec['uid']}:{spec['gid']} {app_dir} /work")
    lines.extend(
        [
            "",
            _alpine_user(spec["uid"], spec["gid"], add_to_root=spec["openshift"]),
            "",
            "# OpenShift restricted SCC injects a random non-root UID; fixed USER intentionally omitted."
            if spec["openshift"] and spec["random_uid_compatible"]
            else f"USER {spec['uid']}",
            "",
            _expose_line(spec),
        ]
    )
    if spec["include_healthcheck"]:
        lines.extend(["", _healthcheck("node", spec["port"], spec["health_path"], spec)])
    if spec["stop_signal"]:
        lines.extend(["", f"STOPSIGNAL {spec['stop_signal']}"])
    lines.append("")
    _append_process_lines(
        lines,
        spec,
        'ENTRYPOINT ["/sbin/tini", "--"]' if spec["include_tini"] else None,
        f"CMD {_cmd_json(spec['start_command'])}",
    )

    dockerfile = "\n".join(lines)
    stage = {
        "runtime_base": runtime_base,
        "user_line": "USER omitted for OpenShift random UID"
        if spec["openshift"] and spec["random_uid_compatible"]
        else f"USER {spec['uid']}",
        "notes": [
            "Single-service Node template with Alpine runtime, non-root user, Tini support, OpenShift-compatible permissions, and optional debug packages."
        ],
    }
    return _advanced_result(
        spec,
        dockerfile,
        stage,
        ["deps", runtime_alias],
        {"deps": deps_image, "runtime": runtime_base},
        "node",
    )


def _generate_angular_node(spec: Dict[str, Any]) -> Dict[str, Any]:
    backend_path = spec["backend_path"]
    frontend_path = spec["frontend_path"]
    frontend_dist = spec["frontend_dist"]
    backend_entry = spec["backend_entry"]
    node_build = _custom_image(spec, "custom_backend_image", "custom_build_image") or _node_image(
        spec["version"], alpine=True
    )
    frontend_node = _custom_image(spec, "custom_frontend_image", "custom_build_image") or _node_image(
        spec["frontend_node_version"], alpine=True
    )
    runtime_alias = "debug" if spec["deployment_profile"] == "debug" else "runtime"
    use_plain_alpine = spec["deployment_profile"] == "debug" or spec["base_variant"] == "alpine-os"
    runtime_base = f"alpine:{spec['alpine_version']}" if use_plain_alpine else _node_image(spec["version"], alpine=True)
    runtime_base = _custom_image(spec, "custom_runtime_image") or runtime_base
    needs_node_package = use_plain_alpine and not _is_node_runtime_image(runtime_base)

    packages = ["git", "ca-certificates"]
    if needs_node_package:
        packages.insert(0, "nodejs")
    if spec["include_tini"]:
        packages.append("tini")
    if spec["include_debug_tools"]:
        packages.extend(DEFAULT_DEBUG_PACKAGES)
    packages.extend(spec["runtime_packages"])
    packages = _dedupe(packages)

    lines = [
        "# syntax=docker/dockerfile:1",
        "",
        "# ===========================================",
        "# Stage 1: Backend deps + build (if any)",
        "# ===========================================",
        f"FROM {node_build} AS backend-build",
        "",
        "RUN apk update && apk upgrade --no-cache \\",
        "    && npm install -g npm@latest",
        "WORKDIR /app/backend",
        "",
        f"COPY {backend_path}/package*.json ./",
        "RUN npm ci --omit=dev --ignore-scripts",
        "",
        f"COPY {backend_path}/ ./",
        "",
        "# ===========================================",
        "# Stage 2: Frontend (Angular) build only",
        "# ===========================================",
        f"FROM {frontend_node} AS frontend-build",
        "RUN apk update && apk upgrade --no-cache \\",
        "    && npm install -g npm@latest",
        "",
        "WORKDIR /app/frontend",
        "",
        f"COPY {frontend_path}/package*.json ./",
        "RUN npm ci --ignore-scripts",
        "",
        f"COPY {frontend_path}/ ./",
        "",
        f"RUN {spec['frontend_build_command']}",
        "",
        "# ===========================================",
        "# Stage 3: %s image (Alpine%s)"
        % (
            "Debug runtime" if spec["deployment_profile"] == "debug" else "Runtime",
            " with shell/debug tools" if spec["include_debug_tools"] else "",
        ),
        "# ===========================================",
        f"FROM {runtime_base} AS {runtime_alias}",
        "",
        "ENV NODE_ENV=production \\",
        f"    PORT={spec['port']}",
        "",
        "WORKDIR /app/backend",
        "",
        "COPY --from=backend-build /app/backend /app/backend",
        "",
        "RUN mkdir -p /app/backend/public/browser",
        f"COPY --from=frontend-build /app/frontend/{frontend_dist} /app/backend/public/browser",
        "",
        "RUN rm -rf /app/frontend /root/.npm /usr/local/lib/node_modules",
        "",
        _openshift_perms(["/app"]) if spec["openshift"] else f"RUN chown -R {spec['uid']}:{spec['gid']} /app",
        "",
        _alpine_user(spec["uid"], spec["gid"], add_to_root=spec["openshift"]),
        "",
        "# OpenShift restricted SCC injects a random non-root UID; fixed USER intentionally omitted."
        if spec["openshift"] and spec["random_uid_compatible"]
        else f"USER {spec['uid']}",
        "",
        _expose_line(spec),
        "",
        f"STOPSIGNAL {spec['stop_signal']}",
    ]
    runtime_from_idx = lines.index(f"FROM {runtime_base} AS {runtime_alias}") + 2
    lines[runtime_from_idx:runtime_from_idx] = [_oci_labels(spec["app_name"], "node", spec["extra_labels"]), ""]
    if spec["install_runtime_packages"]:
        lines[runtime_from_idx + 2 : runtime_from_idx + 2] = [
            _alpine_pkg_run(
                packages,
                [
                    "libssl3",
                    "libcrypto3",
                    "musl",
                    "musl-utils",
                    "nghttp2-libs",
                    "libcurl",
                    "busybox",
                    "busybox-binsh",
                    "ssl_client",
                ],
                remove_npm=spec["remove_package_managers"],
            ),
            "",
        ]
    else:
        lines[runtime_from_idx + 2 : runtime_from_idx + 2] = [
            "# Runtime package installation disabled; custom runtime image must include required OS packages, node, certs, and tini if enabled.",
            "",
        ]
    env_lines = _render_env_block(spec["env_vars"])
    if env_lines:
        port_idx = lines.index(f"    PORT={spec['port']}") + 1
        lines[port_idx:port_idx] = [""] + env_lines
    if spec["runtime_run_commands"]:
        perms = _openshift_perms(["/app"]) if spec["openshift"] else f"RUN chown -R {spec['uid']}:{spec['gid']} /app"
        perms_idx = lines.index(perms)
        lines[perms_idx:perms_idx] = _render_run_commands(spec["runtime_run_commands"]) + [""]
    if spec["include_healthcheck"]:
        lines.extend(["", _healthcheck("node", spec["port"], spec["health_path"], spec)])
    lines.append("")
    _append_process_lines(
        lines,
        spec,
        'ENTRYPOINT ["/sbin/tini", "--"]' if spec["include_tini"] else None,
        f'CMD ["node", "{backend_entry}"]',
    )

    dockerfile = "\n".join(lines)
    stage = {
        "runtime_base": runtime_base,
        "user_line": "USER omitted for OpenShift random UID"
        if spec["openshift"] and spec["random_uid_compatible"]
        else f"USER {spec['uid']}",
        "notes": [
            "Angular frontend and Node backend are built in isolated stages; only backend runtime files and compiled SPA assets are copied into the final image."
        ],
    }
    return _advanced_result(
        spec,
        dockerfile,
        stage,
        ["backend-build", "frontend-build", runtime_alias],
        {"backend-build": node_build, "frontend-build": frontend_node, "runtime": runtime_base},
        "angular-node",
    )


def _generate_angular_rust(spec: Dict[str, Any]) -> Dict[str, Any]:
    frontend_path = spec["frontend_path"]
    frontend_dist = spec["frontend_dist"]
    api_path = spec["backend_path"] if spec.get("backend_path") != "backend" else "api"
    binary_name = spec["binary_name"]
    frontend_node = _custom_image(spec, "custom_frontend_image", "custom_build_image") or _node_image(
        spec["frontend_node_version"], alpine=True
    )
    rust_build_image = (
        _custom_image(spec, "custom_backend_image", "custom_build_image") or f"rust:{spec['rust_version']}"
    )
    runtime_base = _custom_image(spec, "custom_runtime_image") or f"alpine:{spec['alpine_version']}"

    packages = ["ca-certificates", "tzdata"]
    if spec["include_healthcheck"]:
        packages.append("wget")
    if spec["include_debug_tools"]:
        packages.extend(DEFAULT_DEBUG_PACKAGES)
    packages.extend(spec["runtime_packages"])
    packages = _dedupe(packages)

    lines = [
        "# syntax=docker/dockerfile:1",
        "",
        "############################################",
        "# 1) Frontend build (Angular)",
        "############################################",
        f"FROM {frontend_node} AS frontend-build",
        "",
        "WORKDIR /builder",
        "",
        f"COPY {frontend_path}/package*.json ./",
        "RUN npm ci --legacy-peer-deps --ignore-scripts",
        "",
        f"COPY {frontend_path}/ ./",
        "ARG BASE_PATH=/",
        "RUN npx ng build --base-href=${BASE_PATH}",
        "",
        "",
        "############################################",
        "# 2) Backend build (Rust API)",
        "############################################",
        f"FROM {rust_build_image} AS backend-build",
        "",
        "WORKDIR /builder",
        "",
        "RUN apk add --no-cache \\",
        "    build-base \\",
        "    pkgconfig \\",
        "    openssl-dev \\",
        "    openssl-libs-static",
        "",
        f"COPY {api_path} ./{api_path}",
        "",
        f"WORKDIR /builder/{api_path}",
        "",
        "RUN cargo build --release",
        "",
        "",
        "############################################",
        "# 3) Runtime image (Alpine, non-root, OpenShift-friendly)",
        "############################################",
        f"FROM {runtime_base} AS runtime",
        "",
        "WORKDIR /app",
        "",
        "ARG VERSION_ARG=0.0.4",
        "ENV VERSION=${VERSION_ARG} \\",
        f"    RUST_LOG={'debug' if spec['deployment_profile'] == 'debug' else 'info'}",
        "",
        f"COPY --from=frontend-build /builder/{frontend_dist} ./spa",
        f"COPY --from=backend-build /builder/{api_path}/target/release/{binary_name} ./{binary_name}",
        "",
        _openshift_perms(["/app"]) if spec["openshift"] else f"RUN chown -R {spec['uid']}:{spec['gid']} /app",
        "",
        _alpine_user(spec["uid"], spec["gid"], add_to_root=spec["openshift"]),
        "",
        "# OpenShift restricted SCC injects a random non-root UID; fixed USER intentionally omitted."
        if spec["openshift"] and spec["random_uid_compatible"]
        else f"USER {spec['uid']}",
        "",
        _expose_line(spec),
    ]
    runtime_from_idx = lines.index(f"FROM {runtime_base} AS runtime") + 2
    lines[runtime_from_idx:runtime_from_idx] = [_oci_labels(spec["app_name"], "rust", spec["extra_labels"]), ""]
    if spec["install_runtime_packages"]:
        lines[runtime_from_idx + 2 : runtime_from_idx + 2] = [
            _alpine_pkg_run(packages, ["libcurl", "busybox", "busybox-binsh", "ssl_client"]),
            "",
        ]
    else:
        lines[runtime_from_idx + 2 : runtime_from_idx + 2] = [
            "# Runtime package installation disabled; custom runtime image must include required OS packages and certs.",
            "",
        ]
    env_lines = _render_env_block(spec["env_vars"])
    if env_lines:
        rust_log_idx = lines.index(f"    RUST_LOG={'debug' if spec['deployment_profile'] == 'debug' else 'info'}") + 1
        lines[rust_log_idx:rust_log_idx] = [""] + env_lines
    if spec["runtime_run_commands"]:
        perms = _openshift_perms(["/app"]) if spec["openshift"] else f"RUN chown -R {spec['uid']}:{spec['gid']} /app"
        perms_idx = lines.index(perms)
        lines[perms_idx:perms_idx] = _render_run_commands(spec["runtime_run_commands"]) + [""]
    if spec["include_healthcheck"]:
        lines.extend(["", _healthcheck("rust", spec["port"], spec["health_path"], spec)])
    if spec["stop_signal"]:
        lines.extend(["", f"STOPSIGNAL {spec['stop_signal']}"])
    lines.append("")
    _append_process_lines(lines, spec, f'ENTRYPOINT ["/app/{binary_name}"]', None)

    dockerfile = "\n".join(lines)
    stage = {
        "runtime_base": runtime_base,
        "user_line": "USER omitted for OpenShift random UID"
        if spec["openshift"] and spec["random_uid_compatible"]
        else f"USER {spec['uid']}",
        "notes": [
            "Angular UI and Rust API compile in separate builder stages; the Alpine runtime ships only SPA assets and the release binary."
        ],
    }
    return _advanced_result(
        spec,
        dockerfile,
        stage,
        ["frontend-build", "backend-build", "runtime"],
        {"frontend-build": frontend_node, "backend-build": rust_build_image, "runtime": runtime_base},
        "angular-rust",
    )


def _runtime_image_for_custom(spec: Dict[str, Any]) -> str:
    image = _custom_image(spec, "custom_runtime_image", "runtime_image")
    if image:
        return image
    family = spec.get("runtime_family")
    if family == "scratch":
        return "scratch"
    if family == "distroless":
        return "gcr.io/distroless/base-debian12:nonroot"
    if family == "ubi":
        return "registry.access.redhat.com/ubi9/ubi-minimal:9.5"
    if family == "alpine":
        return f"alpine:{spec['alpine_version']}"
    return "debian:12-slim"


def _builder_image_for_custom(spec: Dict[str, Any]) -> str:
    return _custom_image(spec, "custom_build_image", "builder_image") or "debian:12-slim"


def _runtime_supports_shell(image: str, spec: Dict[str, Any]) -> bool:
    family = spec.get("runtime_family")
    if image == "scratch" or family in ("scratch", "distroless"):
        return False
    low = image.lower()
    return "distroless" not in low and not low.endswith(":nonroot")


def _runtime_package_install(spec: Dict[str, Any], image: str) -> List[str]:
    packages = _dedupe(["ca-certificates"] + spec.get("runtime_packages", []))
    if not packages or not spec.get("install_runtime_packages"):
        return []
    low = image.lower()
    if "alpine" in low:
        return ["RUN apk add --no-cache " + " ".join(packages)]
    if "ubi" in low or "redhat" in low:
        return ["RUN microdnf install -y " + " ".join(packages) + " && microdnf clean all"]
    if image != "scratch" and "distroless" not in low:
        return [
            "RUN apt-get update && apt-get install -y --no-install-recommends "
            + " ".join(packages)
            + " \\\n    && rm -rf /var/lib/apt/lists/*"
        ]
    return []


def _generate_custom_runtime(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a first-class Dockerfile for unknown/custom runtimes."""
    builder_image = _builder_image_for_custom(spec)
    runtime_image = _runtime_image_for_custom(spec)
    app_dir = spec.get("working_directory") or spec["app_dir"]
    mode = spec.get("stage_mode", "three-stage")
    stages: List[str] = []
    lines: List[str] = [
        "# syntax=docker/dockerfile:1.7",
        "# ===== Generated by K8s AI SRE - custom runtime builder =====",
        "# Deterministic template for unknown/custom stacks.",
        "",
    ]

    if mode == "single-stage":
        stages = ["runtime"]
        lines.extend(
            [
                f"FROM {runtime_image} AS runtime",
                "",
                _oci_labels(spec["app_name"], "custom", spec["extra_labels"]),
                "",
                f"WORKDIR {app_dir}",
            ]
        )
        if _runtime_supports_shell(runtime_image, spec):
            lines.extend(_runtime_package_install(spec, runtime_image))
        lines.extend(dockerfile_templates.copy_source_lines(spec["source_copy_paths"]))
        if spec["dependency_install_command"] and _runtime_supports_shell(runtime_image, spec):
            lines.append(
                dockerfile_templates.mount_run(
                    spec["dependency_install_command"], spec, "custom", spec["package_manager"]
                )
            )
        if spec["build_command"] and _runtime_supports_shell(runtime_image, spec):
            lines.append(f"RUN {spec['build_command']}")
    else:
        stages = ["deps", "build", "runtime"]
        lines.extend(
            [
                "# ---------- Dependency cache stage ----------",
                f"FROM {builder_image} AS deps",
                "WORKDIR /workspace",
            ]
        )
        lines.extend(dockerfile_templates.copy_manifest_lines(spec["dependency_manifest_files"]))
        if spec["dependency_install_command"]:
            lines.append(
                dockerfile_templates.mount_run(
                    spec["dependency_install_command"], spec, "custom", spec["package_manager"]
                )
            )
        else:
            lines.append("RUN true")
        lines.extend(
            [
                "",
                "# ---------- Build stage ----------",
                "FROM deps AS build",
                "WORKDIR /workspace",
            ]
        )
        lines.extend(dockerfile_templates.copy_source_lines(spec["source_copy_paths"]))
        if spec["build_command"]:
            lines.append(f"RUN {spec['build_command']}")
        if mode == "test-stage" or spec.get("test_command"):
            stages.append("test")
            lines.extend(["", "FROM build AS test", f"RUN {spec.get('test_command') or 'true'}"])
        if mode == "lint-stage" or spec.get("lint_command"):
            stages.append("lint")
            lines.extend(["", "FROM build AS lint", f"RUN {spec.get('lint_command') or 'true'}"])
        if mode == "security-scan-stage" or spec.get("security_scan_command"):
            stages.append("security-scan")
            lines.extend(["", "FROM build AS security-scan", f"RUN {spec.get('security_scan_command') or 'true'}"])
        if mode == "sbom-stage":
            stages.append("sbom")
            lines.extend(
                [
                    "",
                    "FROM anchore/syft:v1.18.1 AS sbom",
                    "# Run this stage in CI with access to the built image when SBOM-in-image is required.",
                ]
            )
        if mode == "debug-stage" or spec.get("deployment_profile") == "debug":
            stages.append("debug")
            lines.extend(
                [
                    "",
                    f"FROM {builder_image} AS debug",
                    "WORKDIR /workspace",
                    "COPY --from=build /workspace /workspace",
                ]
            )
        lines.extend(
            [
                "",
                "# ---------- Runtime stage ----------",
                f"FROM {runtime_image} AS runtime",
                "",
                _oci_labels(spec["app_name"], "custom", spec["extra_labels"]),
                "",
                f"WORKDIR {app_dir}",
            ]
        )
        if _runtime_supports_shell(runtime_image, spec):
            lines.extend(_runtime_package_install(spec, runtime_image))
        copy_paths = spec["runtime_copy_paths"] or spec["artifact_paths"]
        lines.extend(dockerfile_templates.runtime_copy_lines(copy_paths, app_dir))

    if spec["env_vars"]:
        lines.extend([""] + _render_env_block(spec["env_vars"]))
    if spec["runtime_run_commands"] and _runtime_supports_shell(runtime_image, spec):
        lines.extend([""] + _render_run_commands(spec["runtime_run_commands"]))
    if spec["openshift"] and _runtime_supports_shell(runtime_image, spec):
        lines.extend(
            [
                "",
                f"RUN mkdir -p {app_dir} /tmp \\",
                f"    && chgrp -R 0 {app_dir} /tmp \\",
                f"    && chmod -R g+rwX {app_dir} /tmp",
            ]
        )
    if spec.get("volumes"):
        lines.append("VOLUME " + json.dumps(spec["volumes"]))
    lines.extend(["", _expose_line(spec)])
    if spec["include_healthcheck"]:
        lines.extend(["", _healthcheck("custom", spec["port"], spec["health_path"], spec)])
    if spec["stop_signal"]:
        lines.extend(["", f"STOPSIGNAL {spec['stop_signal']}"])
    if spec.get("non_root_user"):
        if spec["openshift"] and spec["random_uid_compatible"]:
            lines.extend(
                ["", "# OpenShift restricted SCC injects a random non-root UID; fixed USER intentionally omitted."]
            )
        elif runtime_image == "gcr.io/distroless/base-debian12:nonroot":
            lines.extend(["", "USER nonroot"])
        elif runtime_image != "scratch":
            lines.extend(["", f"USER {spec['uid']}:{spec['gid']}"])
    lines.append("")
    default_cmd = f"CMD {_cmd_json(spec['start_command'] or './app')}"
    _append_process_lines(lines, spec, None, default_cmd)

    dockerfile = _finalize_dockerfile("\n".join(lines), spec)
    stage = {
        "runtime_base": runtime_image,
        "user_line": "USER omitted for OpenShift random UID"
        if spec["openshift"] and spec["random_uid_compatible"]
        else f"USER {spec['uid']}:{spec['gid']}",
        "notes": [
            "Custom Runtime Builder mode treats unknown stacks as first-class apps.",
            "Set manifest files, dependency install, build, artifacts, and runtime copy paths to match your build system.",
        ],
    }
    result = {
        "ok": True,
        "spec": _safe_spec(spec),
        "dockerfile": dockerfile,
        "dockerignore": dockerignore_generator.generate_dockerignore("custom", spec),
        "security_context_yaml": security_context_generator.generate_security_context(spec),
        "build_commands": _build_scan_commands(spec),
        "security_checklist": _security_checklist(spec, stage),
        "compliance": {
            "frameworks": [
                "CIS Docker Benchmark",
                "NSA/CISA Kubernetes Hardening",
                "OCI Image Spec",
                "SLSA provenance",
            ],
            "notes": stage["notes"] + ["Pin every FROM to a @sha256 digest in CI for immutable, reproducible builds."],
        },
        "stages": stages,
        "base_images": {"builder": builder_image, "runtime": runtime_image},
    }
    return _enrich_result(result, spec)


def generate(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a hardened multi-stage Dockerfile + companions from a spec."""
    spec = _normalize(spec)
    if spec["language"] == "custom":
        return _generate_custom_runtime(spec)
    if spec["architecture"] == "angular-node":
        return _generate_angular_node(spec)
    if spec["architecture"] == "angular-rust":
        return _generate_angular_rust(spec)
    if spec["language"] == "node" and (
        spec["base_variant"] == "alpine-os"
        or spec["deployment_profile"] in ("nonprod", "debug")
        or str(spec["version"]).endswith("alpine3.23")
    ):
        return _generate_node_alpine_service(spec)

    language = spec["language"]
    builder_fn = _BUILDERS.get(language, _python_stage)
    stage = builder_fn(spec)
    custom_deps = _custom_image(spec, "custom_deps_image")
    custom_build = _custom_image(spec, "custom_build_image", "custom_backend_image")
    custom_runtime = _custom_image(spec, "custom_runtime_image")
    if custom_deps:
        stage["builder"] = _replace_from_alias(stage["builder"], "deps", custom_deps)
    if custom_build:
        before = stage["builder"]
        for alias in ("builder", "vendor"):
            stage["builder"] = _replace_from_alias(stage["builder"], alias, custom_build)
        if stage["builder"] == before and not custom_deps:
            stage["builder"] = _replace_first_from(stage["builder"], custom_build)
    if custom_runtime:
        stage["runtime_base"] = custom_runtime
        notes = list(stage.get("notes", []))
        notes.append(
            "Custom runtime image override is enabled; make sure it provides the shell/package manager/runtime assumptions used by this template."
        )
        stage["notes"] = notes
    is_static = stage.get("static", False)

    # ---- Assemble the runtime stage ----
    lines: List[str] = []
    lines.append("# syntax=docker/dockerfile:1.7")
    lines.append("# ===== Generated by K8s AI SRE - hardened multi-stage build =====")
    lines.append(
        f"# Stack: {CATALOG[language]['label']} {spec['version']} | "
        f"framework={spec['framework']} | hardening={spec['hardening']}"
    )
    lines.append("")
    lines.append("# ---------- Build stage(s) ----------")
    lines.append(stage["builder"].rstrip())
    lines.append("")
    lines.append("# ---------- Runtime stage ----------")
    lines.append(f"FROM {stage['runtime_base']} AS runtime")
    lines.append("")
    lines.append(_oci_labels(spec["app_name"], language, spec["extra_labels"]))
    lines.append("")

    # Create a non-root user only when the base has a shell/adduser and isn't
    # a distroless image that already ships `nonroot`.
    needs_user_create = stage["needs_shell"] and "nonroot" not in stage["user_line"] and not is_static
    if needs_user_create:
        lines.append("# Create an unprivileged user (CIS Docker Benchmark 4.1)")
        lines.append(
            "RUN groupadd --gid %d %s && useradd --uid %d --gid %d --no-create-home --shell /usr/sbin/nologin %s"
            % (spec["gid"], DEFAULT_USER, spec["uid"], spec["gid"], DEFAULT_USER)
            if language != "php"
            else "RUN addgroup -g %d %s && adduser -D -H -u %d -G %s -s /sbin/nologin %s"
            % (spec["gid"], DEFAULT_USER, spec["uid"], DEFAULT_USER, DEFAULT_USER)
        )
        lines.append("")

    lines.append("WORKDIR /app")
    for e in stage.get("env", []):
        lines.append(e)
    if stage.get("env"):
        lines.append("")
    env_lines = _render_env_block(spec["env_vars"])
    if env_lines:
        lines.extend(env_lines)
        lines.append("")
    for s in stage["runtime_setup"]:
        lines.append(s)
    if spec["runtime_run_commands"]:
        lines.extend(_render_run_commands(spec["runtime_run_commands"]))
    if spec["openshift"] and stage.get("needs_shell") and not is_static:
        lines.append(_openshift_perms(["/app", "/tmp"]))
    lines.append("")
    lines.append(_expose_line(spec))
    if spec["openshift"] and spec["random_uid_compatible"] and stage.get("needs_shell") and not is_static:
        lines.append("# OpenShift restricted SCC injects a random non-root UID; fixed USER intentionally omitted.")
    else:
        lines.append(stage["user_line"])
    if spec["include_healthcheck"]:
        lines.append(_healthcheck(language, spec["port"], spec["health_path"], spec))
    if spec["stop_signal"]:
        lines.append(f"STOPSIGNAL {spec['stop_signal']}")
    lines.append("")
    entry = "ENTRYPOINT" if is_static or language in ("go", "rust") else "CMD"
    # Distroless images set ENTRYPOINT to the interpreter; use CMD for args there.
    if stage["user_line"] == "USER nonroot" and language in ("python", "node", "java"):
        entry = "CMD"
    _append_process_lines(
        lines,
        spec,
        f"{entry} {stage['cmd']}" if entry == "ENTRYPOINT" else None,
        f"{entry} {stage['cmd']}" if entry == "CMD" else None,
    )

    dockerfile = _finalize_dockerfile("\n".join(lines), spec)

    # ---- Build / scan commands ----
    img = f"{spec['app_name']}:{'${IMAGE_VERSION:-latest}'}"
    build_commands = [
        {
            "label": "Build (BuildKit + provenance + SBOM)",
            "cmd": f"DOCKER_BUILDKIT=1 docker build --sbom=true --provenance=true -t {img} .",
            "note": "BuildKit attaches an SBOM + provenance attestation to the image.",
        },
        {
            "label": "Pin base image digests",
            "cmd": "docker buildx imagetools inspect <base-image>:<tag> --format '{{.Manifest.Digest}}'",
            "note": "Replace FROM tags with @sha256:... for reproducible, tamper-proof builds.",
        },
    ]
    if spec["include_sbom"]:
        build_commands += [
            {
                "label": "Generate SBOM (Syft)",
                "cmd": f"syft {img} -o spdx-json > sbom.spdx.json",
                "note": "SPDX SBOM for supply-chain compliance (SLSA / executive order 14028).",
            },
            {
                "label": "Scan for CVEs (Trivy)",
                "cmd": f"trivy image --severity HIGH,CRITICAL --exit-code 1 {img}",
                "note": "Fail CI on HIGH/CRITICAL findings.",
            },
            {
                "label": "Scan for CVEs (Grype, alt)",
                "cmd": f"grype {img} --fail-on high",
                "note": "Alternative scanner; cross-check Trivy results.",
            },
            {
                "label": "Lint the Dockerfile (Hadolint)",
                "cmd": "hadolint Dockerfile",
                "note": "Static analysis for Dockerfile best practices.",
            },
        ]

    notes = list(stage.get("notes", []))
    notes.append("Pin every FROM to a @sha256 digest in CI for immutable, reproducible builds.")
    notes.append("Inject build metadata: --build-arg VCS_REF=$(git rev-parse HEAD) etc. for OCI labels.")
    if spec["hardening"] != "hardened":
        notes.append("Switch hardening to 'hardened' (distroless) to remove the shell & package manager from prod.")

    base_images = {"runtime": stage["runtime_base"]}
    if custom_deps:
        base_images["deps"] = custom_deps
    if custom_build:
        base_images["builder"] = custom_build

    result = {
        "ok": True,
        "spec": {
            k: spec[k]
            for k in (
                "architecture",
                "deployment_profile",
                "base_variant",
                "language",
                "version",
                "framework",
                "package_manager",
                "port",
                "hardening",
                "app_name",
                "uid",
                "gid",
                "health_path",
                "use_custom_images",
                "custom_deps_image",
                "custom_build_image",
                "custom_backend_image",
                "custom_frontend_image",
                "custom_runtime_image",
                "additional_expose_ports",
                "build_args",
                "env_vars",
                "healthcheck_interval",
                "healthcheck_timeout",
                "healthcheck_start_period",
                "healthcheck_retries",
                "healthcheck_command",
                "entrypoint_override",
                "cmd_override",
                "stop_signal",
            )
        },
        "dockerfile": dockerfile,
        "dockerignore": _dockerignore(language),
        "security_context_yaml": _security_context_yaml(spec["uid"], spec["gid"]),
        "build_commands": build_commands,
        "security_checklist": _security_checklist(spec, stage),
        "compliance": {
            "frameworks": [
                "CIS Docker Benchmark",
                "NSA/CISA Kubernetes Hardening",
                "OCI Image Spec",
                "SLSA provenance",
            ],
            "notes": notes,
        },
        "stages": ["builder", "runtime"],
        "base_images": base_images,
    }
    return _enrich_result(result, spec)
