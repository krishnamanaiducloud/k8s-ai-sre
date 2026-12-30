"""
scanner_integrations.py — Third-party vulnerability scanner integrations.

Supports: Snyk, Wiz, Azure Defender, AWS Inspector/ECR scanning.
Each scanner is configured via environment variables and provides
a unified scan interface returning normalized results.

This module does NOT replace Trivy — it adds optional external scanners
that can be used alongside or instead of Trivy.
"""

import json
import logging
import os
import subprocess
import time
from typing import Dict, List, Optional

import requests

log = logging.getLogger("scanner_integrations")

# ---------------------------------------------------------------------------
# In-memory config store (per-process, never persisted to disk)
# ---------------------------------------------------------------------------
_SCANNER_CONFIGS: Dict[str, Dict] = {}
_SCAN_CACHE: Dict[str, Dict] = {}
_CACHE_TTL = 600  # 10 minutes

# Supported scanners
SUPPORTED_SCANNERS = {
    "snyk": {
        "name": "Snyk",
        "env_vars": ["SNYK_TOKEN"],
        "description": "Snyk Container vulnerability scanning",
        "docs_url": "https://docs.snyk.io/snyk-cli",
    },
    "wiz": {
        "name": "Wiz",
        "env_vars": ["WIZ_CLIENT_ID", "WIZ_CLIENT_SECRET"],
        "description": "Wiz cloud security scanning",
        "docs_url": "https://docs.wiz.io/wiz-docs/docs/using-the-wiz-cli",
    },
    "azure_defender": {
        "name": "Azure Defender",
        "env_vars": ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID"],
        "description": "Microsoft Defender for Containers",
        "docs_url": "https://learn.microsoft.com/en-us/azure/defender-for-cloud/",
    },
    "aws_inspector": {
        "name": "AWS Inspector",
        "env_vars": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"],
        "description": "AWS Inspector / ECR image scanning",
        "docs_url": "https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html",
    },
    "grype": {
        "name": "Grype (Anchore)",
        "env_vars": [],
        "description": "Anchore Grype vulnerability scanner (CLI)",
        "docs_url": "https://github.com/anchore/grype",
    },
}


# ---------------------------------------------------------------------------
# Configuration management
# ---------------------------------------------------------------------------


def get_configured_scanners() -> Dict[str, Dict]:
    """Return all scanners with their configuration status."""
    result = {}
    for scanner_id, info in SUPPORTED_SCANNERS.items():
        configured = _is_configured(scanner_id)
        result[scanner_id] = {
            **info,
            "configured": configured,
            "source": "env" if _has_env_vars(scanner_id) else ("manual" if scanner_id in _SCANNER_CONFIGS else "none"),
        }
    return result


def _has_env_vars(scanner_id: str) -> bool:
    """Check if required env vars are set for a scanner."""
    info = SUPPORTED_SCANNERS.get(scanner_id, {})
    env_vars = info.get("env_vars", [])
    if not env_vars:
        return False
    return all(os.environ.get(v) for v in env_vars)


def _is_configured(scanner_id: str) -> bool:
    """Check if a scanner has credentials (env or manual)."""
    if _has_env_vars(scanner_id):
        return True
    cfg = _SCANNER_CONFIGS.get(scanner_id, {})
    if scanner_id == "snyk":
        return bool(cfg.get("token"))
    if scanner_id == "wiz":
        return bool(cfg.get("client_id") and cfg.get("client_secret"))
    if scanner_id == "azure_defender":
        return bool(cfg.get("tenant_id") and cfg.get("client_id") and cfg.get("client_secret"))
    if scanner_id == "aws_inspector":
        return bool(cfg.get("access_key_id") and cfg.get("secret_access_key"))
    if scanner_id == "grype":
        return _is_grype_available()
    return False


def set_scanner_config(scanner_id: str, config: Dict) -> Dict:
    """Store scanner credentials in memory (never persisted)."""
    if scanner_id not in SUPPORTED_SCANNERS:
        return {"error": f"Unknown scanner: {scanner_id}"}
    _SCANNER_CONFIGS[scanner_id] = config
    # Clear cache for this scanner
    keys_to_remove = [k for k in _SCAN_CACHE if k.startswith(f"{scanner_id}:")]
    for k in keys_to_remove:
        del _SCAN_CACHE[k]
    log.info("scanner_integrations: config set for %s", scanner_id)
    return {"ok": True, "scanner": scanner_id, "configured": _is_configured(scanner_id)}


def clear_scanner_config(scanner_id: str) -> Dict:
    """Remove stored credentials for a scanner."""
    _SCANNER_CONFIGS.pop(scanner_id, None)
    keys_to_remove = [k for k in _SCAN_CACHE if k.startswith(f"{scanner_id}:")]
    for k in keys_to_remove:
        del _SCAN_CACHE[k]
    return {"ok": True}


def get_scanner_status(scanner_id: str) -> Dict:
    """Get detailed status for a specific scanner."""
    if scanner_id not in SUPPORTED_SCANNERS:
        return {"error": f"Unknown scanner: {scanner_id}"}
    info = SUPPORTED_SCANNERS[scanner_id]
    return {
        **info,
        "configured": _is_configured(scanner_id),
        "source": "env" if _has_env_vars(scanner_id) else ("manual" if scanner_id in _SCANNER_CONFIGS else "none"),
        "missing_env_vars": [v for v in info.get("env_vars", []) if not os.environ.get(v)],
    }


# ---------------------------------------------------------------------------
# Unified scan interface
# ---------------------------------------------------------------------------


def scan_image(scanner_id: str, image: str) -> Dict:
    """Run a vulnerability scan using the specified third-party scanner."""
    if scanner_id not in SUPPORTED_SCANNERS:
        return {"error": f"Unknown scanner: {scanner_id}", "scanner": scanner_id, "image": image}

    if not _is_configured(scanner_id):
        info = SUPPORTED_SCANNERS[scanner_id]
        return {
            "error": f"{info['name']} is not configured. "
            f"Set env vars: {', '.join(info['env_vars'])} or configure via API.",
            "scanner": scanner_id,
            "image": image,
            "docs_url": info["docs_url"],
        }

    # Check cache
    cache_key = f"{scanner_id}:{image}"
    if cache_key in _SCAN_CACHE:
        cached = _SCAN_CACHE[cache_key]
        if time.time() - cached["timestamp"] < _CACHE_TTL:
            return cached["data"]

    try:
        if scanner_id == "snyk":
            result = _scan_snyk(image)
        elif scanner_id == "wiz":
            result = _scan_wiz(image)
        elif scanner_id == "azure_defender":
            result = _scan_azure_defender(image)
        elif scanner_id == "aws_inspector":
            result = _scan_aws_inspector(image)
        elif scanner_id == "grype":
            result = _scan_grype(image)
        else:
            result = {"error": f"Scanner {scanner_id} not implemented", "scanner": scanner_id, "image": image}

        # Cache successful results
        if not result.get("error"):
            _SCAN_CACHE[cache_key] = {"data": result, "timestamp": time.time()}

        return result

    except Exception as exc:
        log.error("scanner_integrations: %s scan failed for %s: %s", scanner_id, image, exc)
        return {"error": str(exc), "scanner": scanner_id, "image": image}


# ---------------------------------------------------------------------------
# Snyk integration
# ---------------------------------------------------------------------------


def _get_snyk_token() -> Optional[str]:
    return os.environ.get("SNYK_TOKEN") or _SCANNER_CONFIGS.get("snyk", {}).get("token")


def _scan_snyk(image: str) -> Dict:
    """Scan image using Snyk CLI or API."""
    token = _get_snyk_token()
    if not token:
        return {"error": "SNYK_TOKEN not set", "scanner": "snyk", "image": image}

    # Try CLI first
    snyk_bin = _find_binary("snyk")
    if snyk_bin:
        return _scan_snyk_cli(snyk_bin, image, token)

    # Fall back to API
    return _scan_snyk_api(image, token)


def _scan_snyk_cli(snyk_bin: str, image: str, token: str) -> Dict:
    """Run snyk container test via CLI."""
    env = os.environ.copy()
    env["SNYK_TOKEN"] = token
    try:
        proc = subprocess.run(
            [snyk_bin, "container", "test", image, "--json"],
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        if proc.stdout and proc.stdout.strip().startswith("{"):
            data = json.loads(proc.stdout)
            return _normalize_snyk_result(data, image)
        return {"error": proc.stderr or "Snyk produced no output", "scanner": "snyk", "image": image}
    except subprocess.TimeoutExpired:
        return {"error": "Snyk scan timed out (5min)", "scanner": "snyk", "image": image}
    except Exception as exc:
        return {"error": str(exc), "scanner": "snyk", "image": image}


def _scan_snyk_api(image: str, token: str) -> Dict:
    """Scan image using Snyk REST API."""
    try:
        # Snyk API endpoint for container scanning
        headers = {"Authorization": f"token {token}", "Content-Type": "application/json"}

        # List orgs to get org_id
        orgs_resp = requests.get("https://api.snyk.io/rest/orgs?version=2024-06-21", headers=headers, timeout=30)
        if orgs_resp.status_code != 200:
            return {
                "error": f"Snyk API auth failed (HTTP {orgs_resp.status_code}). Check SNYK_TOKEN.",
                "scanner": "snyk",
                "image": image,
            }

        orgs = orgs_resp.json().get("data", [])
        if not orgs:
            return {"error": "No Snyk organizations found for this token.", "scanner": "snyk", "image": image}

        org_id = orgs[0].get("id")

        # Use the legacy test API for container images
        test_resp = requests.post(
            f"https://api.snyk.io/v1/test/docker/{requests.utils.quote(image, safe='')}",
            headers={"Authorization": f"token {token}"},
            json={},
            timeout=120,
        )

        if test_resp.status_code != 200:
            return {
                "error": f"Snyk container test failed (HTTP {test_resp.status_code})",
                "scanner": "snyk",
                "image": image,
            }

        return _normalize_snyk_result(test_resp.json(), image)

    except requests.exceptions.Timeout:
        return {"error": "Snyk API request timed out", "scanner": "snyk", "image": image}
    except Exception as exc:
        return {"error": str(exc), "scanner": "snyk", "image": image}


def _normalize_snyk_result(data: Dict, image: str) -> Dict:
    """Normalize Snyk output to common format."""
    vulns = data.get("vulnerabilities", [])
    by_severity = {}
    for v in vulns:
        sev = (v.get("severity", "unknown") or "unknown").upper()
        if sev == "NONE":
            sev = "LOW"
        if sev not in by_severity:
            by_severity[sev] = []
        by_severity[sev].append(
            {
                "cve_id": v.get("identifiers", {}).get("CVE", [""])[0]
                if isinstance(v.get("identifiers"), dict)
                else v.get("id", ""),
                "package": v.get("packageName", ""),
                "installed_version": v.get("version", ""),
                "fixed_version": v.get("fixedIn", [""])[0] if v.get("fixedIn") else None,
                "cvss_score": v.get("cvssScore"),
                "title": v.get("title", ""),
                "description": v.get("description", "")[:200],
                "exploitable": v.get("isUpgradable", False) or v.get("isPatchable", False),
            }
        )

    return {
        "scanner": "snyk",
        "image": image,
        "vulnerabilities": vulns[:50],
        "by_severity": by_severity,
        "summary": {
            "total": len(vulns),
            "critical": len(by_severity.get("CRITICAL", [])),
            "high": len(by_severity.get("HIGH", [])),
            "medium": len(by_severity.get("MEDIUM", [])),
            "low": len(by_severity.get("LOW", [])),
        },
    }


# ---------------------------------------------------------------------------
# Grype (Anchore) integration — CLI only, no credentials needed
# ---------------------------------------------------------------------------


def _is_grype_available() -> bool:
    return _find_binary("grype") is not None


def _scan_grype(image: str) -> Dict:
    """Scan image using Grype CLI."""
    grype_bin = _find_binary("grype")
    if not grype_bin:
        return {
            "error": "Grype binary not found. Install: https://github.com/anchore/grype#installation",
            "scanner": "grype",
            "image": image,
        }
    try:
        proc = subprocess.run(
            [grype_bin, image, "-o", "json"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if proc.stdout and proc.stdout.strip().startswith("{"):
            data = json.loads(proc.stdout)
            return _normalize_grype_result(data, image)
        return {"error": proc.stderr or "Grype produced no output", "scanner": "grype", "image": image}
    except subprocess.TimeoutExpired:
        return {"error": "Grype scan timed out (5min)", "scanner": "grype", "image": image}
    except Exception as exc:
        return {"error": str(exc), "scanner": "grype", "image": image}


def _normalize_grype_result(data: Dict, image: str) -> Dict:
    """Normalize Grype output to common format."""
    matches = data.get("matches", [])
    by_severity = {}
    for m in matches:
        vuln = m.get("vulnerability", {})
        sev = (vuln.get("severity", "Unknown") or "Unknown").upper()
        if sev == "NEGLIGIBLE":
            sev = "LOW"
        if sev not in by_severity:
            by_severity[sev] = []
        artifact = m.get("artifact", {})
        by_severity[sev].append(
            {
                "cve_id": vuln.get("id", ""),
                "package": artifact.get("name", ""),
                "installed_version": artifact.get("version", ""),
                "fixed_version": (vuln.get("fix", {}).get("versions") or [None])[0],
                "cvss_score": None,
                "title": vuln.get("description", "")[:100],
                "description": vuln.get("description", "")[:200],
                "exploitable": False,
            }
        )

    total = sum(len(v) for v in by_severity.values())
    return {
        "scanner": "grype",
        "image": image,
        "vulnerabilities": matches[:50],
        "by_severity": by_severity,
        "summary": {
            "total": total,
            "critical": len(by_severity.get("CRITICAL", [])),
            "high": len(by_severity.get("HIGH", [])),
            "medium": len(by_severity.get("MEDIUM", [])),
            "low": len(by_severity.get("LOW", [])),
        },
    }


# ---------------------------------------------------------------------------
# Wiz integration — API only
# ---------------------------------------------------------------------------


def _scan_wiz(image: str) -> Dict:
    """Scan image using Wiz API."""
    cfg = _SCANNER_CONFIGS.get("wiz", {})
    client_id = os.environ.get("WIZ_CLIENT_ID") or cfg.get("client_id")
    client_secret = os.environ.get("WIZ_CLIENT_SECRET") or cfg.get("client_secret")
    api_url = os.environ.get("WIZ_API_URL") or cfg.get("api_url", "https://api.us20.app.wiz.io")

    if not client_id or not client_secret:
        return {"error": "WIZ_CLIENT_ID and WIZ_CLIENT_SECRET required", "scanner": "wiz", "image": image}

    try:
        # Authenticate
        auth_resp = requests.post(
            "https://auth.app.wiz.io/oauth/token",
            json={
                "client_id": client_id,
                "client_secret": client_secret,
                "audience": "wiz-api",
                "grant_type": "client_credentials",
            },
            timeout=30,
        )
        if auth_resp.status_code != 200:
            return {"error": f"Wiz auth failed (HTTP {auth_resp.status_code})", "scanner": "wiz", "image": image}

        token = auth_resp.json().get("access_token")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        # Query vulnerabilities for the image via GraphQL
        query = """
        query ImageVulns($image: String!) {
          vulnerabilityFindings(first: 100, filterBy: {imageId: [$image]}) {
            nodes {
              id name severity description
              detailedName fixedVersion
              vulnerableAsset { name type }
            }
          }
        }"""
        gql_resp = requests.post(
            f"{api_url}/graphql",
            headers=headers,
            json={"query": query, "variables": {"image": image}},
            timeout=60,
        )

        if gql_resp.status_code != 200:
            return {"error": f"Wiz API query failed (HTTP {gql_resp.status_code})", "scanner": "wiz", "image": image}

        nodes = gql_resp.json().get("data", {}).get("vulnerabilityFindings", {}).get("nodes", [])
        return _normalize_wiz_result(nodes, image)

    except Exception as exc:
        return {"error": str(exc), "scanner": "wiz", "image": image}


def _normalize_wiz_result(nodes: List[Dict], image: str) -> Dict:
    """Normalize Wiz output to common format."""
    by_severity = {}
    for n in nodes:
        sev = (n.get("severity", "UNKNOWN") or "UNKNOWN").upper()
        if sev == "INFORMATIONAL":
            sev = "LOW"
        if sev not in by_severity:
            by_severity[sev] = []
        by_severity[sev].append(
            {
                "cve_id": n.get("name", ""),
                "package": n.get("detailedName", ""),
                "installed_version": "",
                "fixed_version": n.get("fixedVersion"),
                "cvss_score": None,
                "title": n.get("description", "")[:100],
                "description": n.get("description", "")[:200],
                "exploitable": False,
            }
        )

    total = sum(len(v) for v in by_severity.values())
    return {
        "scanner": "wiz",
        "image": image,
        "vulnerabilities": nodes[:50],
        "by_severity": by_severity,
        "summary": {
            "total": total,
            "critical": len(by_severity.get("CRITICAL", [])),
            "high": len(by_severity.get("HIGH", [])),
            "medium": len(by_severity.get("MEDIUM", [])),
            "low": len(by_severity.get("LOW", [])),
        },
    }


# ---------------------------------------------------------------------------
# Azure Defender for Containers
# ---------------------------------------------------------------------------


def _scan_azure_defender(image: str) -> Dict:
    """Query Azure Defender for container image vulnerabilities."""
    cfg = _SCANNER_CONFIGS.get("azure_defender", {})
    tenant_id = os.environ.get("AZURE_TENANT_ID") or cfg.get("tenant_id")
    client_id = os.environ.get("AZURE_CLIENT_ID") or cfg.get("client_id")
    client_secret = os.environ.get("AZURE_CLIENT_SECRET") or cfg.get("client_secret")
    subscription_id = os.environ.get("AZURE_SUBSCRIPTION_ID") or cfg.get("subscription_id")

    if not all([tenant_id, client_id, client_secret, subscription_id]):
        return {
            "error": "Azure credentials incomplete (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_SUBSCRIPTION_ID)",
            "scanner": "azure_defender",
            "image": image,
        }

    try:
        # Get Azure AD token
        token_resp = requests.post(
            f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "https://management.azure.com/.default",
                "grant_type": "client_credentials",
            },
            timeout=30,
        )
        if token_resp.status_code != 200:
            return {
                "error": f"Azure auth failed (HTTP {token_resp.status_code})",
                "scanner": "azure_defender",
                "image": image,
            }

        token = token_resp.json().get("access_token")
        headers = {"Authorization": f"Bearer {token}"}

        # Query Security Center for container assessments
        assessments_url = (
            f"https://management.azure.com/subscriptions/{subscription_id}"
            f"/providers/Microsoft.Security/assessments?api-version=2021-06-01"
        )
        assess_resp = requests.get(assessments_url, headers=headers, timeout=60)

        if assess_resp.status_code != 200:
            return {
                "error": f"Azure Security Center query failed (HTTP {assess_resp.status_code})",
                "scanner": "azure_defender",
                "image": image,
            }

        assessments = assess_resp.json().get("value", [])

        # Filter for container vulnerability assessments matching our image
        image_base = image.split(":")[0].split("/")[-1]
        container_vulns = [
            a
            for a in assessments
            if image_base.lower() in json.dumps(a).lower()
            and "container" in (a.get("properties", {}).get("displayName", "") or "").lower()
        ]

        return _normalize_azure_result(container_vulns, image)

    except Exception as exc:
        return {"error": str(exc), "scanner": "azure_defender", "image": image}


def _normalize_azure_result(assessments: List[Dict], image: str) -> Dict:
    """Normalize Azure Defender results to common format."""
    by_severity = {}
    for a in assessments:
        props = a.get("properties", {})
        sev = (props.get("status", {}).get("severity", "Unknown") or "Unknown").upper()
        if sev not in by_severity:
            by_severity[sev] = []
        by_severity[sev].append(
            {
                "cve_id": props.get("displayName", ""),
                "package": "",
                "installed_version": "",
                "fixed_version": None,
                "cvss_score": None,
                "title": props.get("displayName", ""),
                "description": (props.get("description", "") or "")[:200],
                "exploitable": False,
            }
        )

    total = sum(len(v) for v in by_severity.values())
    return {
        "scanner": "azure_defender",
        "image": image,
        "vulnerabilities": assessments[:50],
        "by_severity": by_severity,
        "summary": {
            "total": total,
            "critical": len(by_severity.get("CRITICAL", [])),
            "high": len(by_severity.get("HIGH", [])),
            "medium": len(by_severity.get("MEDIUM", [])),
            "low": len(by_severity.get("LOW", [])),
        },
    }


# ---------------------------------------------------------------------------
# AWS Inspector / ECR scanning
# ---------------------------------------------------------------------------


def _scan_aws_inspector(image: str) -> Dict:
    """Query AWS Inspector for ECR image scan results."""
    cfg = _SCANNER_CONFIGS.get("aws_inspector", {})
    access_key = os.environ.get("AWS_ACCESS_KEY_ID") or cfg.get("access_key_id")
    secret_key = os.environ.get("AWS_SECRET_ACCESS_KEY") or cfg.get("secret_access_key")
    region = os.environ.get("AWS_DEFAULT_REGION") or cfg.get("region", "us-east-1")

    if not access_key or not secret_key:
        return {
            "error": "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY required",
            "scanner": "aws_inspector",
            "image": image,
        }

    try:
        # Use AWS CLI if available (handles auth more robustly)
        aws_bin = _find_binary("aws")
        if aws_bin:
            return _scan_aws_cli(aws_bin, image, region)

        # Fallback: direct API call via boto3-style (simplified)
        return {
            "error": "AWS CLI not found. Install: https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2.html\n"
            "Or install boto3: pip install boto3",
            "scanner": "aws_inspector",
            "image": image,
            "docs_url": "https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html",
        }

    except Exception as exc:
        return {"error": str(exc), "scanner": "aws_inspector", "image": image}


def _scan_aws_cli(aws_bin: str, image: str, region: str) -> Dict:
    """Use AWS CLI to get ECR scan findings."""
    # Parse image to extract ECR components
    # Format: <account>.dkr.ecr.<region>.amazonaws.com/<repo>:<tag>
    parts = image.split("/")
    if "amazonaws.com" not in image:
        return {
            "error": "AWS Inspector requires an ECR image (e.g. 123456.dkr.ecr.us-east-1.amazonaws.com/myapp:latest)",
            "scanner": "aws_inspector",
            "image": image,
        }

    repo = "/".join(parts[1:]).split(":")[0]
    tag = image.split(":")[-1] if ":" in image else "latest"

    try:
        proc = subprocess.run(
            [
                aws_bin,
                "ecr",
                "describe-image-scan-findings",
                "--repository-name",
                repo,
                "--image-id",
                f"imageTag={tag}",
                "--region",
                region,
                "--output",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            # Try to trigger a scan first
            subprocess.run(
                [
                    aws_bin,
                    "ecr",
                    "start-image-scan",
                    "--repository-name",
                    repo,
                    "--image-id",
                    f"imageTag={tag}",
                    "--region",
                    region,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return {
                "error": f"ECR scan initiated for {repo}:{tag}. Re-check in a few minutes.",
                "scanner": "aws_inspector",
                "image": image,
            }

        data = json.loads(proc.stdout)
        findings = data.get("imageScanFindings", {})
        return _normalize_aws_result(findings, image)

    except Exception as exc:
        return {"error": str(exc), "scanner": "aws_inspector", "image": image}


def _normalize_aws_result(findings: Dict, image: str) -> Dict:
    """Normalize AWS ECR scan results."""
    finding_list = findings.get("findings", [])
    severity_counts = findings.get("findingSeverityCounts", {})

    by_severity = {}
    for f in finding_list:
        sev = (f.get("severity", "UNDEFINED") or "UNDEFINED").upper()
        if sev == "UNDEFINED" or sev == "INFORMATIONAL":
            sev = "LOW"
        if sev not in by_severity:
            by_severity[sev] = []
        attrs = {a["key"]: a["value"] for a in f.get("attributes", []) if "key" in a and "value" in a}
        by_severity[sev].append(
            {
                "cve_id": f.get("name", ""),
                "package": attrs.get("package_name", ""),
                "installed_version": attrs.get("package_version", ""),
                "fixed_version": None,
                "cvss_score": float(attrs.get("CVSS2_SCORE", 0) or 0),
                "title": f.get("description", "")[:100],
                "description": f.get("description", "")[:200],
                "exploitable": False,
            }
        )

    total = sum(len(v) for v in by_severity.values())
    return {
        "scanner": "aws_inspector",
        "image": image,
        "vulnerabilities": finding_list[:50],
        "by_severity": by_severity,
        "summary": {
            "total": total,
            "critical": int(severity_counts.get("CRITICAL", 0)),
            "high": int(severity_counts.get("HIGH", 0)),
            "medium": int(severity_counts.get("MEDIUM", 0)),
            "low": int(severity_counts.get("LOW", 0)),
        },
    }


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------


def _find_binary(name: str) -> Optional[str]:
    """Find a binary in PATH."""
    import shutil

    return shutil.which(name)
