"""HTTP audit classification for sensitive product actions."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    method: str
    pattern: str
    action: str
    resource_type: str
    include_query: tuple[str, ...] = field(default_factory=tuple)


AUDIT_RULES: tuple[AuditRule, ...] = (
    AuditRule("POST", "/analyze", "rca.generated", "rca"),
    AuditRule("POST", "/api/chat*", "rca.generated", "rca"),
    AuditRule("POST", "/api/generate*", "rca.generated", "rca"),
    AuditRule("GET", "/api/incidents*", "incident.viewed", "incident", ("namespace", "id")),
    AuditRule("GET", "/api/anomalies*", "incident.viewed", "incident", ("namespace",)),
    AuditRule("POST", "/api/remediation/execute*", "remediation.executed", "remediation"),
    AuditRule("POST", "/api/remediation/alert-action*", "remediation.recommended", "remediation"),
    AuditRule("POST", "/api/gitops*", "gitops.patch_generated", "gitops"),
    AuditRule("POST", "/api/gitops-reconcile*", "gitops.patch_generated", "gitops"),
    AuditRule("POST", "/api/drift*", "gitops.patch_generated", "gitops"),
    AuditRule("POST", "/api/security/settings*", "config.changed", "security_config"),
    AuditRule("POST", "/api/security/registry*", "integration.credentials_changed", "registry"),
    AuditRule("DELETE", "/api/security/registry*", "integration.credentials_changed", "registry"),
    AuditRule("POST", "/api/security/scanners/*/configure*", "integration.credentials_changed", "scanner"),
    AuditRule("DELETE", "/api/security/scanners/*", "integration.credentials_changed", "scanner"),
    AuditRule("POST", "/api/security/scan/download*", "report.export", "security_report", ("image", "format")),
    AuditRule("POST", "/api/security/scanners/*/scan/download*", "report.export", "security_report", ("format",)),
    AuditRule("POST", "/api/security/scan*", "scanner.execution", "scanner", ("image", "mode")),
    AuditRule("POST", "/api/security/scanners/*/scan*", "scanner.execution", "scanner"),
    AuditRule("GET", "/api/security/secrets*", "secret.access_attempted", "secret", ("namespace",)),
    AuditRule("POST", "/api/rbac*", "scanner.execution", "rbac"),
    AuditRule("POST", "/api/compliance*", "scanner.execution", "compliance"),
    AuditRule("POST", "/api/supply-chain*", "scanner.execution", "supply_chain"),
    AuditRule("GET", "/api/*/report*", "report.export", "report"),
    AuditRule("POST", "/api/viz/export*", "report.export", "visualization"),
    AuditRule("POST", "/api/auth/users*", "access.changed", "auth_user"),
    AuditRule("POST", "/api/auth/roles*", "access.changed", "auth_role"),
    AuditRule("POST", "/api/admin*", "config.changed", "admin"),
)


def classify_request(method: str, path: str) -> AuditRule | None:
    method = method.upper()
    for rule in AUDIT_RULES:
        if rule.method in {"*", method} and fnmatch.fnmatch(path, rule.pattern):
            return rule
    return None


def metadata_for_rule(rule: AuditRule, request: Any, status_code: int) -> dict[str, Any]:
    query = getattr(request, "query_params", {})
    return {
        "method": getattr(request, "method", ""),
        "path": getattr(getattr(request, "url", None), "path", ""),
        "status_code": status_code,
        "query": {
            key: query.get(key) for key in rule.include_query if hasattr(query, "get") and query.get(key) is not None
        },
    }
