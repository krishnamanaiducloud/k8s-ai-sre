"""Shared catalog data for the Dockerfile generator.

The app is Python-first, so these modules mirror the requested TypeScript
template-engine split with importable Python modules used by the FastAPI
endpoint.
"""

from __future__ import annotations

from typing import Any, Dict


PLATFORMS: Dict[str, Dict[str, str]] = {
    "generic": {
        "label": "Generic Kubernetes",
        "description": "Portable manifests and Dockerfiles for any conformant cluster.",
    },
    "kind": {
        "label": "Kind",
        "description": "Local development cluster; standard Kubernetes YAML is emitted.",
    },
    "eks": {
        "label": "EKS",
        "description": "AWS managed Kubernetes; no provider-specific image assumptions are baked in.",
    },
    "aks": {
        "label": "AKS",
        "description": "Azure managed Kubernetes; standard pod security settings are emitted.",
    },
    "gke": {
        "label": "GKE",
        "description": "Google managed Kubernetes; portable manifests with provider notes only.",
    },
    "rke": {
        "label": "RKE",
        "description": "Rancher Kubernetes Engine; standard manifests plus Rancher notes.",
    },
    "rke2": {
        "label": "RKE2",
        "description": "Hardened Rancher Kubernetes Engine 2 target.",
    },
    "k3s": {
        "label": "K3s",
        "description": "Lightweight Kubernetes; favors small images and simple probes.",
    },
    "rancher": {
        "label": "Rancher",
        "description": "Rancher-managed clusters; no proprietary runtime assumptions.",
    },
    "openshift": {
        "label": "OpenShift",
        "description": "Restricted SCC, random UID compatibility, root group write permissions, optional Route.",
    },
    "bare-metal": {
        "label": "Bare Metal",
        "description": "Self-managed Kubernetes with portable manifests and explicit security context.",
    },
    "custom": {
        "label": "Custom / On-prem",
        "description": "Custom platform target with portable defaults.",
    },
}


STAGE_MODES: Dict[str, Dict[str, str]] = {
    "single-stage": {
        "label": "Single-stage",
        "description": "One runtime stage. Useful only for simple internal images or custom bases.",
    },
    "two-stage": {
        "label": "Two-stage builder/runtime",
        "description": "Build dependencies and artifacts in one builder, copy only runtime output.",
    },
    "three-stage": {
        "label": "Three-stage deps/build/runtime",
        "description": "Dependency cache, build, and runtime stages are isolated.",
    },
    "test-stage": {
        "label": "Test stage",
        "description": "Adds a targetable test stage before runtime.",
    },
    "lint-stage": {
        "label": "Lint stage",
        "description": "Adds a targetable lint stage before runtime.",
    },
    "security-scan-stage": {
        "label": "Security scan stage",
        "description": "Adds an optional scanner stage for CI target builds.",
    },
    "sbom-stage": {
        "label": "SBOM stage",
        "description": "Adds an optional SBOM target stage using Syft.",
    },
    "debug-stage": {
        "label": "Debug stage",
        "description": "Adds a non-production debug target with shell tools.",
    },
}


RUNTIME_FAMILIES: Dict[str, str] = {
    "auto": "Choose from the selected language and hardening profile.",
    "distroless": "Distroless runtime with no shell or package manager.",
    "scratch": "Scratch runtime for static binaries only.",
    "ubi": "Red Hat UBI runtime for OpenShift-friendly enterprise images.",
    "alpine": "Alpine runtime for small images where musl compatibility is acceptable.",
    "debian-slim": "Debian slim runtime for broad compatibility.",
    "custom": "Use the custom runtime image exactly as provided.",
}


PRESETS: Dict[str, Dict[str, Any]] = {
    "secure-node-api": {
        "label": "Secure Node.js API",
        "values": {
            "architecture": "single",
            "language": "node",
            "framework": "express",
            "package_manager": "npm",
            "version": "24.16-alpine3.23",
            "port": 8080,
            "hardening": "hardened",
            "stage_mode": "three-stage",
            "buildkit_enabled": True,
            "start_command": "node src/server.js",
            "include_tini": True,
            "include_healthcheck": True,
            "include_supply_chain": True,
        },
    },
    "secure-spring-boot-maven": {
        "label": "Secure Spring Boot Maven",
        "values": {
            "language": "java",
            "framework": "spring-boot",
            "package_manager": "maven",
            "version": "21",
            "port": 8080,
            "hardening": "hardened",
            "stage_mode": "three-stage",
            "buildkit_enabled": True,
            "include_supply_chain": True,
        },
    },
    "secure-python-fastapi": {
        "label": "Secure Python FastAPI",
        "values": {
            "language": "python",
            "framework": "fastapi",
            "package_manager": "pip",
            "version": "3.12",
            "port": 8000,
            "hardening": "hardened",
            "stage_mode": "three-stage",
            "buildkit_enabled": True,
            "start_command": "uvicorn main:app --host 0.0.0.0 --port 8000",
            "include_supply_chain": True,
        },
    },
    "secure-go-static": {
        "label": "Secure Go static binary",
        "values": {
            "language": "go",
            "package_manager": "gomod",
            "version": "1.23",
            "hardening": "hardened",
            "runtime_family": "distroless",
            "stage_mode": "three-stage",
            "buildkit_enabled": True,
            "start_command": "/app/app",
        },
    },
    "secure-dotnet-api": {
        "label": "Secure .NET API",
        "values": {
            "language": "dotnet",
            "framework": "aspnet",
            "package_manager": "nuget",
            "version": "8.0",
            "port": 8080,
            "hardening": "hardened",
            "stage_mode": "three-stage",
            "buildkit_enabled": True,
        },
    },
    "secure-react-nginx": {
        "label": "Secure React Nginx",
        "values": {
            "language": "node",
            "framework": "react-static",
            "package_manager": "npm",
            "version": "24.16-alpine3.23",
            "port": 8080,
            "hardening": "alpine",
            "stage_mode": "three-stage",
            "buildkit_enabled": True,
            "start_command": "nginx -g 'daemon off;'",
        },
    },
    "openshift-ubi-runtime": {
        "label": "OpenShift UBI runtime",
        "values": {
            "target_platform": "openshift",
            "openshift": True,
            "random_uid_compatible": True,
            "runtime_family": "ubi",
            "base_variant": "ubi-runtime",
            "use_custom_images": True,
            "custom_runtime_image": "registry.access.redhat.com/ubi9/ubi-minimal:9.5",
            "include_route": True,
        },
    },
    "distroless-runtime": {
        "label": "Distroless runtime",
        "values": {
            "hardening": "hardened",
            "runtime_family": "distroless",
            "remove_shell": True,
            "remove_package_managers": True,
        },
    },
    "alpine-minimal-runtime": {
        "label": "Alpine minimal runtime",
        "values": {
            "hardening": "alpine",
            "runtime_family": "alpine",
            "base_variant": "alpine-os",
            "install_runtime_packages": True,
        },
    },
    "custom-binary-runtime": {
        "label": "Custom binary runtime",
        "values": {
            "language": "custom",
            "runtime_family": "scratch",
            "stage_mode": "three-stage",
            "builder_image": "debian:12-slim",
            "runtime_image": "scratch",
            "dependency_manifest_files": "",
            "build_command": "make build",
            "artifact_paths": "dist/app:/app/app",
            "start_command": "/app/app",
            "include_healthcheck": False,
        },
    },
    "generic-enterprise-app": {
        "label": "Generic enterprise app",
        "values": {
            "language": "custom",
            "target_platform": "generic",
            "runtime_family": "debian-slim",
            "stage_mode": "three-stage",
            "builder_image": "debian:12-slim",
            "runtime_image": "debian:12-slim",
            "dependency_manifest_files": "package.json requirements.txt pom.xml build.gradle go.mod Cargo.toml *.csproj composer.json Gemfile",
            "dependency_install_command": "echo 'Set dependency install command for your stack'",
            "build_command": "echo 'Set build command for your stack'",
            "start_command": "./start.sh",
            "include_supply_chain": True,
        },
    },
}


def get_preset_values(preset_id: str) -> Dict[str, Any]:
    preset = PRESETS.get(str(preset_id or ""))
    if not preset:
        return {}
    return dict(preset.get("values") or {})
