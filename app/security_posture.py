"""Runtime security posture checks and warning logs."""

from __future__ import annotations

import logging
import os
from typing import Any

log = logging.getLogger(__name__)

_WARNED = False


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on", "enabled"}


def _text(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def current_posture() -> dict[str, Any]:
    profile = (_text("INSTALL_PROFILE") or _text("FEATURE_PROFILE") or "default").lower()
    production_like = profile in {"prod", "production", "pilot", "ha", "openshift", "prod-openshift"}
    auth_enabled = _bool_env("AUTH_ENABLED", False)
    readonly_open = _bool_env("READONLY_OPEN", True)
    cors = _text("CORS_ALLOW_ORIGINS", "*")
    rbac_read_secrets = _bool_env("RBAC_READ_SECRETS", False)
    remediation_enabled = _bool_env("REMEDIATION_ENABLED", False)
    remediation_dry_run = _bool_env("REMEDIATION_DRY_RUN", True)
    audit_enabled = _bool_env("AUDIT_ENABLED", True)
    trivy_insecure = _bool_env("TRIVY_INSECURE", False)
    insecure_demo_mode = _bool_env("INSECURE_DEMO_MODE", False)

    warnings: list[str] = []
    if insecure_demo_mode:
        warnings.append("INSECURE_DEMO_MODE is enabled; use only for local demos.")
    if not auth_enabled:
        warnings.append("AUTH_ENABLED is false; production pilots should enable auth.")
    if readonly_open and production_like:
        warnings.append("READONLY_OPEN is true in a production-like profile.")
    if cors == "*" and production_like:
        warnings.append("CORS_ALLOW_ORIGINS is wildcard in a production-like profile.")
    if rbac_read_secrets:
        warnings.append("RBAC_READ_SECRETS is true; Secret value access must be explicitly approved.")
    if remediation_enabled and not remediation_dry_run:
        warnings.append("Remediation can execute non-dry-run actions.")
    if not audit_enabled:
        warnings.append("AUDIT_ENABLED is false; enterprise pilots should keep audit logging enabled.")
    if trivy_insecure:
        warnings.append("TRIVY_INSECURE is true; registry TLS verification is disabled.")

    return {
        "profile": profile,
        "production_like": production_like,
        "insecure_demo_mode": insecure_demo_mode,
        "controls": {
            "auth_enabled": auth_enabled,
            "readonly_open": readonly_open,
            "cors_allow_origins": cors,
            "rbac_read_secrets": rbac_read_secrets,
            "remediation_enabled": remediation_enabled,
            "remediation_dry_run": remediation_dry_run,
            "audit_enabled": audit_enabled,
            "trivy_insecure": trivy_insecure,
        },
        "warnings": warnings,
        "status": "warning" if warnings else "ok",
    }


def log_startup_warnings() -> None:
    global _WARNED
    if _WARNED:
        return
    _WARNED = True
    posture = current_posture()
    for warning in posture["warnings"]:
        log.warning("security posture: %s", warning)
