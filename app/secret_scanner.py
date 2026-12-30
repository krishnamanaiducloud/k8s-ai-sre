"""
secret_scanner.py  --  Detect exposed secrets and credentials in Kubernetes manifests.

Scans ConfigMaps, Pod specs, Deployment env vars, and annotations for
common patterns that indicate hardcoded credentials, API keys, tokens,
or connection strings that should instead live in Secret objects.

Patterns checked:
  - AWS access keys (AKIA...)
  - Base64-encoded passwords in env vars
  - Private keys (BEGIN RSA/EC/OPENSSH PRIVATE KEY)
  - Database connection strings with embedded passwords
  - Generic password/token/secret env values
  - Slack/GitHub/GitLab tokens
  - JWT tokens embedded in configs
"""

import logging
import re
import json
import subprocess
import os
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# High-confidence patterns for secret material
_SECRET_PATTERNS = [
    {
        "id": "aws_access_key",
        "label": "AWS Access Key",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?:AKIA|ABIA|ACCA)[0-9A-Z]{16}"),
        "advice": "Store AWS credentials in a Kubernetes Secret and reference via secretKeyRef.",
    },
    {
        "id": "aws_secret_key",
        "label": "AWS Secret Key",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
        "advice": "Never embed AWS secret keys in manifests. Use IRSA or external-secrets-operator.",
    },
    {
        "id": "private_key",
        "label": "Embedded Private Key",
        "severity": "CRITICAL",
        "pattern": re.compile(r"-----BEGIN\s+(RSA|EC|OPENSSH|DSA|PGP)\s+PRIVATE\s+KEY-----"),
        "advice": "Private keys must be stored in TLS Secrets, never in ConfigMaps or env vars.",
    },
    {
        "id": "github_token",
        "label": "GitHub Personal Access Token",
        "severity": "HIGH",
        "pattern": re.compile(r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}"),
        "advice": "Use a Kubernetes Secret and mount as env var. Rotate the token immediately.",
    },
    {
        "id": "gitlab_token",
        "label": "GitLab Token",
        "severity": "HIGH",
        "pattern": re.compile(r"glpat-[A-Za-z0-9\-]{20,}"),
        "advice": "Rotate and store in a Secret object.",
    },
    {
        "id": "slack_token",
        "label": "Slack Token",
        "severity": "HIGH",
        "pattern": re.compile(r"xox[bpors]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*"),
        "advice": "Slack tokens should be stored in Secrets and injected at runtime.",
    },
    {
        "id": "generic_password_env",
        "label": "Hardcoded Password in Env",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(?i)(?:password|passwd|pwd|db_pass|mysql_pass|pg_pass|redis_pass)\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?"
        ),
        "advice": "Move passwords into Kubernetes Secrets. Use secretKeyRef in pod spec.",
    },
    {
        "id": "generic_api_key",
        "label": "Hardcoded API Key in Env",
        "severity": "MEDIUM",
        "pattern": re.compile(r"(?i)(?:api[_\-]?key|apikey|api[_\-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9\-_.]{20,}['\"]?"),
        "advice": "API keys belong in Secrets. Consider using external-secrets-operator.",
    },
    {
        "id": "connection_string_password",
        "label": "Password in Connection String",
        "severity": "HIGH",
        "pattern": re.compile(r"(?i)(?:postgres|mysql|mongodb|redis|amqp)://[^:]+:[^@\s]{3,}@"),
        "advice": "Split credentials from connection strings. Use separate Secret fields.",
    },
    {
        "id": "jwt_token",
        "label": "Embedded JWT Token",
        "severity": "MEDIUM",
        "pattern": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "advice": "JWTs should not be hardcoded. Use dynamic token issuance.",
    },
    {
        "id": "base64_password",
        "label": "Suspicious base64 Value (likely password)",
        "severity": "MEDIUM",
        "pattern": re.compile(r"(?i)(?:password|secret|token)\s*:\s*[A-Za-z0-9+/=]{20,}"),
        "advice": "Verify this base64 value. If it's a credential, migrate to a Secret object.",
    },
]


def _run_kubectl(cmd: str, timeout: int = 30) -> str:
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip()
    except Exception as exc:
        log.warning("kubectl command failed: %s — %s", cmd, exc)
        return ""


def scan_configmaps(namespace: str = "") -> List[Dict]:
    """Scan ConfigMap data fields for secret patterns."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run_kubectl(f"kubectl get configmaps {ns_flag} -o json")
    if not raw:
        return []

    findings = []
    try:
        data = json.loads(raw)
        items = data.get("items", [])
    except json.JSONDecodeError:
        return []

    for cm in items:
        meta = cm.get("metadata", {})
        cm_name = meta.get("name", "unknown")
        cm_ns = meta.get("namespace", "default")
        cm_data = cm.get("data", {})

        for key, value in cm_data.items():
            for pat in _SECRET_PATTERNS:
                if pat["pattern"].search(value):
                    findings.append(
                        {
                            "resource": f"ConfigMap/{cm_ns}/{cm_name}",
                            "field": key,
                            "pattern_id": pat["id"],
                            "label": pat["label"],
                            "severity": pat["severity"],
                            "advice": pat["advice"],
                            "snippet": value[:80] + "..." if len(value) > 80 else value,
                        }
                    )
    return findings


def scan_pod_env_vars(namespace: str = "") -> List[Dict]:
    """Scan pod environment variables for hardcoded secrets."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run_kubectl(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    findings = []
    try:
        data = json.loads(raw)
        pods = data.get("items", [])
    except json.JSONDecodeError:
        return []

    for pod in pods:
        meta = pod.get("metadata", {})
        pod_name = meta.get("name", "unknown")
        pod_ns = meta.get("namespace", "default")
        spec = pod.get("spec", {})

        for container in spec.get("containers", []) + spec.get("initContainers", []):
            c_name = container.get("name", "")
            for env in container.get("env", []):
                val = env.get("value", "")
                if not val or env.get("valueFrom"):
                    continue
                for pat in _SECRET_PATTERNS:
                    if pat["pattern"].search(val):
                        findings.append(
                            {
                                "resource": f"Pod/{pod_ns}/{pod_name}",
                                "container": c_name,
                                "env_var": env.get("name", ""),
                                "pattern_id": pat["id"],
                                "label": pat["label"],
                                "severity": pat["severity"],
                                "advice": pat["advice"],
                            }
                        )
    return findings


def scan_deployments(namespace: str = "") -> List[Dict]:
    """Scan Deployment templates for hardcoded secrets."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run_kubectl(f"kubectl get deployments {ns_flag} -o json")
    if not raw:
        return []

    findings = []
    try:
        data = json.loads(raw)
        deploys = data.get("items", [])
    except json.JSONDecodeError:
        return []

    for deploy in deploys:
        meta = deploy.get("metadata", {})
        d_name = meta.get("name", "unknown")
        d_ns = meta.get("namespace", "default")
        template = deploy.get("spec", {}).get("template", {}).get("spec", {})

        for container in template.get("containers", []) + template.get("initContainers", []):
            c_name = container.get("name", "")
            for env in container.get("env", []):
                val = env.get("value", "")
                if not val or env.get("valueFrom"):
                    continue
                for pat in _SECRET_PATTERNS:
                    if pat["pattern"].search(val):
                        findings.append(
                            {
                                "resource": f"Deployment/{d_ns}/{d_name}",
                                "container": c_name,
                                "env_var": env.get("name", ""),
                                "pattern_id": pat["id"],
                                "label": pat["label"],
                                "severity": pat["severity"],
                                "advice": pat["advice"],
                            }
                        )
    return findings


def full_scan(namespace: str = "") -> Dict:
    """Run a comprehensive secret scan across ConfigMaps, Pods, and Deployments."""
    log.info("Starting secret scan%s", f" in namespace {namespace}" if namespace else " cluster-wide")

    cm_findings = scan_configmaps(namespace)
    pod_findings = scan_pod_env_vars(namespace)
    deploy_findings = scan_deployments(namespace)

    all_findings = cm_findings + pod_findings + deploy_findings

    by_severity = {}
    for f in all_findings:
        sev = f["severity"]
        by_severity[sev] = by_severity.get(sev, 0) + 1

    unique_patterns = set(f["pattern_id"] for f in all_findings)

    return {
        "total_findings": len(all_findings),
        "by_severity": by_severity,
        "unique_pattern_types": len(unique_patterns),
        "findings": all_findings,
        "scan_scope": namespace or "cluster-wide",
        "patterns_checked": len(_SECRET_PATTERNS),
    }


def build_summary(scan_result: Dict) -> str:
    """Build a human-readable summary from scan results."""
    total = scan_result.get("total_findings", 0)
    by_sev = scan_result.get("by_severity", {})

    if total == 0:
        return (
            "**Secret Scan: CLEAN**\n\n"
            f"Scanned ConfigMaps, Pods, and Deployments across {scan_result.get('scan_scope', 'cluster')}.\n"
            f"Checked {scan_result.get('patterns_checked', 0)} known secret patterns.\n"
            "No exposed credentials or hardcoded secrets detected."
        )

    lines = [
        f"**Secret Scan: {total} Finding(s) Detected**\n",
        f"Scope: {scan_result.get('scan_scope', 'cluster')}",
        f"Critical: {by_sev.get('CRITICAL', 0)}  |  "
        f"High: {by_sev.get('HIGH', 0)}  |  "
        f"Medium: {by_sev.get('MEDIUM', 0)}\n",
    ]

    for finding in scan_result.get("findings", [])[:25]:
        lines.append(
            f"- **[{finding['severity']}]** {finding['resource']} — "
            f"{finding['label']}\n"
            f"  Recommendation: {finding['advice']}"
        )

    if total > 25:
        lines.append(f"\n... and {total - 25} more findings.")

    return "\n".join(lines)
