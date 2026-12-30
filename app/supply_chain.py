"""
Supply Chain & SBOM Agent for K8s AI SRE platform.

Capabilities:
  - Pull SBOM from each running image (via Trivy CycloneDX integration,
    with Syft/Grype fallback when available).
  - Correlate with existing vuln feed (Trivy scan + Wiz/Snyk/etc. via
    scanner_integrations).
  - Flag images from untrusted or unverified registries.
  - Flag images that don't have a provenance attestation (Sigstore/Cosign).
  - Detect base images that are end-of-life or deprecated.
  - Risk-score each image for supply-chain posture.

Environment variables:
  SUPPLY_CHAIN_ENABLED       true/false  (default: true)
  SUPPLY_CHAIN_IGNORED_NS    comma-sep   (default: kube-system,kube-public,kube-node-lease)
  TRUSTED_REGISTRIES         comma-sep   (default: empty = all flagged as unverified)
  COSIGN_VERIFY_ENABLED      true/false  (default: true)
"""

import json
import logging
import os
import re
import subprocess
import threading

import kubectl_tool as _kubectl_tool
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("SUPPLY_CHAIN_ENABLED", "true").lower() != "false"
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("SUPPLY_CHAIN_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_TRUSTED_REGISTRIES = [r.strip() for r in os.environ.get("TRUSTED_REGISTRIES", "").split(",") if r.strip()]

_COSIGN_VERIFY = os.environ.get("COSIGN_VERIFY_ENABLED", "true").lower() != "false"

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None

# Known EOL / deprecated base images (pattern -> info)
_EOL_BASE_IMAGES = {
    r"^python:3\.[0-7][\.-]": {"base": "python:3.0-3.7", "eol": True, "note": "Python 3.7 reached EOL Jun 2023"},
    r"^python:2\.": {"base": "python:2.x", "eol": True, "note": "Python 2 reached EOL Jan 2020"},
    r"^node:1[0-5][\.-]": {"base": "node:10-15", "eol": True, "note": "Node.js 10-15 are EOL"},
    r"^node:16[\.-]": {"base": "node:16", "eol": True, "note": "Node.js 16 reached EOL Sep 2023"},
    r"^node:18[\.-]": {"base": "node:18", "eol": False, "note": "Node.js 18 maintenance until Apr 2025"},
    r"^ruby:2\.[0-6][\.-]": {"base": "ruby:2.0-2.6", "eol": True, "note": "Ruby 2.0-2.6 are EOL"},
    r"^ruby:2\.7[\.-]": {"base": "ruby:2.7", "eol": True, "note": "Ruby 2.7 reached EOL Mar 2023"},
    r"^golang:1\.(1[0-7]|[0-9])[\.-]": {
        "base": "golang:≤1.17",
        "eol": True,
        "note": "Go ≤1.17 no longer receives security updates",
    },
    r"^openjdk:([8-9]|1[0-6])[\.-]": {
        "base": "openjdk:8-16",
        "eol": True,
        "note": "OpenJDK 8-16 official images deprecated (use eclipse-temurin)",
    },
    r"^ubuntu:18\.04": {
        "base": "ubuntu:18.04",
        "eol": True,
        "note": "Ubuntu 18.04 (Bionic) standard support ended Jun 2023",
    },
    r"^ubuntu:16\.04": {"base": "ubuntu:16.04", "eol": True, "note": "Ubuntu 16.04 (Xenial) EOL Apr 2021"},
    r"^debian:stretch": {"base": "debian:stretch", "eol": True, "note": "Debian 9 (Stretch) EOL Jun 2022"},
    r"^debian:jessie": {"base": "debian:jessie", "eol": True, "note": "Debian 8 (Jessie) EOL Jun 2020"},
    r"^debian:buster": {"base": "debian:buster", "eol": True, "note": "Debian 10 (Buster) EOL Jun 2024"},
    r"^centos:": {"base": "centos", "eol": True, "note": "CentOS Linux is EOL — use Rocky/Alma/UBI"},
    r"^amazonlinux:1": {"base": "amazonlinux:1", "eol": True, "note": "Amazon Linux 1 EOL Dec 2023"},
    r"^alpine:3\.[0-9]([^0-9]|$)": {"base": "alpine:3.0-3.9", "eol": True, "note": "Alpine <3.10 no longer maintained"},
    r"^alpine:3\.1[0-5][\.-]": {"base": "alpine:3.10-3.15", "eol": True, "note": "Alpine 3.10-3.15 EOL"},
    r"^nginx:1\.(1[0-9]|[0-9])[\.-]": {"base": "nginx:<1.20", "eol": True, "note": "Nginx <1.20 past mainline support"},
    r"^php:7\.[0-3][\.-]": {"base": "php:7.0-7.3", "eol": True, "note": "PHP 7.0-7.3 are EOL"},
    r"^php:7\.4[\.-]": {"base": "php:7.4", "eol": True, "note": "PHP 7.4 reached EOL Nov 2022"},
    r"^php:8\.0[\.-]": {"base": "php:8.0", "eol": True, "note": "PHP 8.0 reached EOL Nov 2023"},
    r"^dotnet/aspnet:3\.": {"base": "dotnet:3.x", "eol": True, "note": ".NET 3.x reached EOL Dec 2022"},
    r"^dotnet/aspnet:5\.": {"base": "dotnet:5.0", "eol": True, "note": ".NET 5.0 reached EOL May 2022"},
    r"^dotnet/aspnet:6\.": {"base": "dotnet:6.0", "eol": False, "note": ".NET 6.0 LTS — EOL Nov 2024"},
}

# Well-known trusted registry prefixes
_DEFAULT_TRUSTED = [
    "gcr.io/",
    "us-docker.pkg.dev/",
    "europe-docker.pkg.dev/",
    "asia-docker.pkg.dev/",
    "registry.k8s.io/",
    "docker.io/library/",
    "ghcr.io/",
    "quay.io/",
    "public.ecr.aws/",
    "mcr.microsoft.com/",
]


# kubectlhelpers


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=timeout)


def _run_cmd(args: List[str], timeout: int = 60) -> Tuple[int, str, str]:
    """Run arbitrary command, return (returncode, stdout, stderr)."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return -1, "", f"Command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return -2, "", f"Command timed out after {timeout}s"
    except Exception as e:
        return -3, "", str(e)


# DataGatherers


def _get_running_images() -> List[Dict]:
    """Get all unique images from running pods with pod context."""
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        return []

    image_map: Dict[str, Dict] = {}
    for pod in data.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        if ns in _IGNORED_NS:
            continue
        if pod.get("status", {}).get("phase", "") != "Running":
            continue

        pod_name = pod.get("metadata", {}).get("name", "")
        for cs in pod.get("status", {}).get("containerStatuses", []):
            image = cs.get("image", "")
            image_id = cs.get("imageID", "")
            container = cs.get("name", "")
            if not image:
                continue

            if image not in image_map:
                image_map[image] = {
                    "image": image,
                    "image_id": image_id,
                    "pods": [],
                    "namespaces": set(),
                    "containers": [],
                }
            entry = image_map[image]
            entry["pods"].append(f"{ns}/{pod_name}")
            entry["namespaces"].add(ns)
            entry["containers"].append(container)
            if image_id and not entry["image_id"]:
                entry["image_id"] = image_id

    results = []
    for img, info in image_map.items():
        info["namespaces"] = sorted(info["namespaces"])
        info["pod_count"] = len(info["pods"])
        info["pods"] = info["pods"][:20]  # cap
        results.append(info)

    return results


# RegistryTrust Analysis


def _parse_registry(image: str) -> str:
    """Extract registry hostname from image reference."""
    # docker.io shorthand: library/nginx -> docker.io/library/nginx
    if "/" not in image.split(":")[0] or "." not in image.split("/")[0]:
        return "docker.io"
    return image.split("/")[0]


def _is_trusted_registry(image: str) -> Tuple[bool, str]:
    """Check if image comes from a trusted registry."""
    registry = _parse_registry(image)
    trusted_list = _TRUSTED_REGISTRIES if _TRUSTED_REGISTRIES else _DEFAULT_TRUSTED

    for prefix in trusted_list:
        # Match full image against prefix, or registry against domain
        if image.startswith(prefix) or registry == prefix.rstrip("/"):
            return True, registry

    # docker.io official images are trusted by default
    if registry == "docker.io" and ("library/" in image or "/" not in image.split(":")[0]):
        return True, registry

    return False, registry


# Provenance/ Cosign Verification


def _check_cosign(image: str) -> Dict:
    """Verify image signature via cosign."""
    if not _COSIGN_VERIFY:
        return {"checked": False, "reason": "cosign verification disabled"}

    # Check if cosign is available
    rc, _, _ = _run_cmd(["cosign", "version"], timeout=10)
    if rc != 0:
        return {"checked": False, "available": False, "reason": "cosign not installed"}

    # Try keyless verification (Sigstore/Fulcio)
    rc, stdout, stderr = _run_cmd(
        ["cosign", "verify", "--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*", image],
        timeout=30,
    )

    if rc == 0:
        return {
            "checked": True,
            "signed": True,
            "available": True,
            "method": "sigstore-keyless",
            "detail": "Image has valid Sigstore/Cosign signature",
        }

    # Try with just existence check of signature tag
    rc2, stdout2, stderr2 = _run_cmd(["cosign", "tree", image], timeout=20)

    has_sig = "sig" in stdout2.lower() or "signature" in stdout2.lower()
    has_att = "att" in stdout2.lower() or "attestation" in stdout2.lower()

    return {
        "checked": True,
        "signed": has_sig,
        "available": True,
        "has_attestation": has_att,
        "method": "cosign-tree" if has_sig else "none",
        "detail": ("Signature found via cosign tree" if has_sig else "No signature or attestation found"),
    }


# SBOMExtraction


def _get_sbom(image: str) -> Dict:
    """Extract SBOM via trivy (primary) or syft (fallback)."""
    # Try trivy first (already integrated)
    try:
        import trivy_scanner

        if trivy_scanner.is_available():
            sbom = trivy_scanner.get_sbom(image, fmt="cyclonedx")
            if sbom.get("available") and not sbom.get("error"):
                return {
                    "source": "trivy",
                    "available": True,
                    "total_components": sbom.get("total_components", 0),
                    "by_type": sbom.get("by_type", {}),
                    "licenses": sbom.get("licenses_summary", []),
                    "components": sbom.get("components", [])[:50],
                    "error": None,
                }
    except ImportError:
        pass

    # Fallback to syft
    rc, stdout, stderr = _run_cmd(["syft", image, "-o", "json", "--quiet"], timeout=120)
    if rc == 0 and stdout.startswith("{"):
        try:
            data = json.loads(stdout)
            artifacts = data.get("artifacts", [])
            by_type: Dict[str, int] = defaultdict(int)
            components = []
            licenses: Set[str] = set()
            for art in artifacts:
                art_type = art.get("type", "unknown")
                by_type[art_type] += 1
                for lic in art.get("licenses", []):
                    if isinstance(lic, str):
                        licenses.add(lic)
                    elif isinstance(lic, dict):
                        licenses.add(lic.get("value", lic.get("name", "")))
                if len(components) < 50:
                    components.append(
                        {
                            "name": art.get("name", ""),
                            "version": art.get("version", ""),
                            "type": art_type,
                        }
                    )
            return {
                "source": "syft",
                "available": True,
                "total_components": len(artifacts),
                "by_type": dict(by_type),
                "licenses": sorted(licenses),
                "components": components,
                "error": None,
            }
        except Exception:
            pass

    return {
        "source": "none",
        "available": False,
        "total_components": 0,
        "by_type": {},
        "licenses": [],
        "components": [],
        "error": "Neither trivy nor syft available for SBOM extraction",
    }


# VulnerabilityCorrelation


def _get_vuln_summary(image: str) -> Dict:
    """Get vulnerability summary from trivy + scanner_integrations."""
    result = {
        "scanned": False,
        "source": "none",
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "total": 0,
        "fixable": 0,
        "top_cves": [],
    }

    # Trivy scan
    try:
        import trivy_scanner

        if trivy_scanner.is_available():
            scan = trivy_scanner.scan_image(image, limit=10)
            if not scan.get("error"):
                summ = scan.get("summary", {})
                result["scanned"] = True
                result["source"] = "trivy"
                result["critical"] = summ.get("critical", 0)
                result["high"] = summ.get("high", 0)
                result["medium"] = summ.get("medium", 0)
                result["low"] = summ.get("low", 0)
                result["total"] = summ.get("total", 0)
                rows = list(trivy_scanner.findings(scan))
                result["fixable"] = sum(bool(row["fixed"]) for row in rows)
                result["top_cves"] = rows[:10]
                return result
    except ImportError:
        pass

    # scanner_integrations fallback (Wiz, Snyk, etc.)
    try:
        import scanner_integrations

        scanners = scanner_integrations.get_configured_scanners()
        for scanner_id in scanners:
            try:
                scan = scanner_integrations.scan_image(scanner_id, image)
                if scan and not scan.get("error"):
                    result["scanned"] = True
                    result["source"] = scanner_id
                    result["critical"] = scan.get("critical", 0)
                    result["high"] = scan.get("high", 0)
                    result["medium"] = scan.get("medium", 0)
                    result["low"] = scan.get("low", 0)
                    result["total"] = scan.get("total", 0)
                    return result
            except Exception:
                continue
    except (ImportError, AttributeError):
        pass

    return result


# BaseImage EOL Detection


def _check_base_image_eol(image: str) -> Optional[Dict]:
    """Check if the image reference matches known EOL/deprecated base images."""
    # Strip registry prefix for matching
    img_path = image
    if "/" in img_path and "." in img_path.split("/")[0]:
        # Remove registry: gcr.io/project/image -> project/image
        img_path = "/".join(img_path.split("/")[1:])
    # Also try without org: library/python -> python
    img_short = img_path.split("/")[-1] if "/" in img_path else img_path

    for pattern, info in _EOL_BASE_IMAGES.items():
        if re.search(pattern, img_short) or re.search(pattern, img_path):
            return {
                "matched": True,
                "base": info["base"],
                "eol": info["eol"],
                "note": info["note"],
            }
    return None


# ImageTag Analysis


def _analyze_tag(image: str) -> Dict:
    """Analyze image tag for supply-chain risks."""
    parts = image.rsplit(":", 1)
    tag = parts[1] if len(parts) > 1 else "latest"
    has_digest = "@sha256:" in image

    flags = []
    if tag == "latest" and not has_digest:
        flags.append("Uses :latest tag — not reproducible")
    if not has_digest:
        flags.append("No digest pin — vulnerable to tag mutation")
    if tag in ("dev", "staging", "test", "debug", "nightly", "canary", "edge"):
        flags.append(f"Non-production tag :{tag}")
    if re.match(r"^\d{8}$", tag) or re.match(r"^[a-f0-9]{7,12}$", tag):
        pass  # date or commit hash — acceptable
    if tag.endswith("-dirty"):
        flags.append("Dirty build tag — built from uncommitted changes")

    return {
        "tag": tag,
        "has_digest": has_digest,
        "flags": flags,
        "risk": "high" if len(flags) >= 2 else "medium" if flags else "low",
    }


# Per-ImageRisk Scoring


def _score_image(
    trusted: bool, signed: bool, eol_info: Optional[Dict], tag_analysis: Dict, vuln_summary: Dict, sbom: Dict
) -> Tuple[str, int, List[str]]:
    """Compute supply-chain risk score for an image."""
    score = 0
    reasons = []

    if not trusted:
        score += 15
        reasons.append("Untrusted/unverified registry")
    if not signed:
        score += 20
        reasons.append("No provenance attestation (unsigned)")
    if eol_info and eol_info.get("eol"):
        score += 25
        reasons.append(f"EOL base image: {eol_info['note']}")
    if tag_analysis.get("risk") == "high":
        score += 10
        reasons.extend(tag_analysis.get("flags", []))
    elif tag_analysis.get("risk") == "medium":
        score += 5
        reasons.extend(tag_analysis.get("flags", []))

    crit = vuln_summary.get("critical", 0)
    high = vuln_summary.get("high", 0)
    if crit > 0:
        score += 20
        reasons.append(f"{crit} critical CVEs")
    if high > 0:
        score += 10
        reasons.append(f"{high} high CVEs")

    if not sbom.get("available"):
        score += 5
        reasons.append("SBOM unavailable — supply chain opaque")

    if score >= 40:
        risk = "critical"
    elif score >= 25:
        risk = "high"
    elif score >= 15:
        risk = "medium"
    else:
        risk = "low"

    return risk, score, reasons


# MainAnalysis


def run_analysis(
    include_sbom: bool = True,
    include_vulns: bool = True,
    include_cosign: bool = True,
    max_images: int = 30,
    *,
    persist: bool = True,
) -> Dict:
    """Full supply chain analysis for all running images."""
    global _last_analysis

    now = datetime.now(timezone.utc).isoformat()

    images = _get_running_images()
    images_to_scan = images[:max_images]

    image_results = []
    risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    untrusted_count = 0
    unsigned_count = 0
    eol_count = 0
    tag_issue_count = 0
    total_components = 0
    total_cves = 0
    registries_seen: Dict[str, int] = defaultdict(int)

    for img_info in images_to_scan:
        image = img_info["image"]
        registry = _parse_registry(image)
        registries_seen[registry] += 1

        # Registry trust
        trusted, reg = _is_trusted_registry(image)
        if not trusted:
            untrusted_count += 1

        # Cosign / provenance
        cosign_result = {"checked": False, "signed": False, "reason": "skipped"}
        if include_cosign:
            cosign_result = _check_cosign(image)
        signed = cosign_result.get("signed", False)
        if not signed and cosign_result.get("checked", False):
            unsigned_count += 1

        # Base image EOL
        eol_info = _check_base_image_eol(image)
        if eol_info and eol_info.get("eol"):
            eol_count += 1

        # Tag analysis
        tag_analysis = _analyze_tag(image)
        if tag_analysis.get("flags"):
            tag_issue_count += 1

        # SBOM
        sbom = {
            "source": "none",
            "available": False,
            "total_components": 0,
            "by_type": {},
            "licenses": [],
            "components": [],
            "error": "skipped",
        }
        if include_sbom:
            sbom = _get_sbom(image)
        total_components += sbom.get("total_components", 0)

        # Vuln correlation
        vuln_summary = {
            "scanned": False,
            "source": "none",
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": 0,
            "fixable": 0,
            "top_cves": [],
        }
        if include_vulns:
            vuln_summary = _get_vuln_summary(image)
        total_cves += vuln_summary.get("total", 0)

        # Risk score
        risk, score, reasons = _score_image(trusted, signed, eol_info, tag_analysis, vuln_summary, sbom)
        risk_counts[risk] = risk_counts.get(risk, 0) + 1

        image_results.append(
            {
                "image": image,
                "image_id": img_info.get("image_id", ""),
                "registry": registry,
                "pod_count": img_info.get("pod_count", 0),
                "namespaces": img_info.get("namespaces", []),
                "risk": risk,
                "risk_score": score,
                "reasons": reasons,
                "trusted_registry": trusted,
                "cosign": {
                    "checked": cosign_result.get("checked", False),
                    "signed": signed,
                    "has_attestation": cosign_result.get("has_attestation", False),
                    "method": cosign_result.get("method", "none"),
                },
                "eol": eol_info or {"matched": False},
                "tag": tag_analysis,
                "sbom": {
                    "source": sbom.get("source", "none"),
                    "available": sbom.get("available", False),
                    "total_components": sbom.get("total_components", 0),
                    "by_type": sbom.get("by_type", {}),
                    "license_count": len(sbom.get("licenses", [])),
                    "top_licenses": sbom.get("licenses", [])[:10],
                },
                "vulns": {
                    "scanned": vuln_summary.get("scanned", False),
                    "source": vuln_summary.get("source", "none"),
                    "critical": vuln_summary.get("critical", 0),
                    "high": vuln_summary.get("high", 0),
                    "medium": vuln_summary.get("medium", 0),
                    "low": vuln_summary.get("low", 0),
                    "total": vuln_summary.get("total", 0),
                    "fixable": vuln_summary.get("fixable", 0),
                    "top_cves": vuln_summary.get("top_cves", [])[:5],
                },
            }
        )

    # Sort by risk score descending
    image_results.sort(key=lambda x: (-x["risk_score"], x["image"]))

    analysis = {
        "ts": now,
        "total_images": len(images),
        "scanned_images": len(images_to_scan),
        "inventory_only": not (include_vulns or include_cosign or include_sbom),
        "vuln_checks": sum(bool(row["vulns"]["scanned"]) for row in image_results),
        "signature_checks": sum(bool(row["cosign"]["checked"]) for row in image_results),
        "sbom_checks": sum(bool(row["sbom"]["available"]) for row in image_results),
        "risk_counts": risk_counts,
        "untrusted_count": untrusted_count,
        "unsigned_count": unsigned_count,
        "eol_count": eol_count,
        "tag_issue_count": tag_issue_count,
        "total_components": total_components,
        "total_cves": total_cves,
        "registries": dict(registries_seen),
        "images": image_results,
    }

    if persist:
        with _lock:
            _last_analysis = analysis

    log.info(
        "supply_chain: analysis complete — %d images, %d critical, %d untrusted, %d unsigned, %d EOL",
        len(images_to_scan),
        risk_counts.get("critical", 0),
        untrusted_count,
        unsigned_count,
        eol_count,
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    """Concise summary without full image details."""
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "total_images": a["total_images"],
        "scanned_images": a["scanned_images"],
        "risk_counts": a["risk_counts"],
        "untrusted_count": a["untrusted_count"],
        "unsigned_count": a["unsigned_count"],
        "eol_count": a["eol_count"],
        "tag_issue_count": a["tag_issue_count"],
        "total_components": a["total_components"],
        "total_cves": a["total_cves"],
        "registry_count": len(a.get("registries", {})),
    }


def get_untrusted_images() -> List[Dict]:
    if not _last_analysis:
        return []
    return [i for i in _last_analysis.get("images", []) if not i.get("trusted_registry")]


def get_unsigned_images() -> List[Dict]:
    if not _last_analysis:
        return []
    return [
        i
        for i in _last_analysis.get("images", [])
        if i.get("cosign", {}).get("checked") and not i.get("cosign", {}).get("signed")
    ]


def get_eol_images() -> List[Dict]:
    if not _last_analysis:
        return []
    return [i for i in _last_analysis.get("images", []) if i.get("eol", {}).get("eol")]


# LLMSummary


def build_llm_summary() -> str:
    """Build LLM-injectable supply chain posture narrative."""
    a = _last_analysis
    if not a:
        return "SUPPLY CHAIN: No analysis data available. Run a supply chain analysis first."

    lines = [
        f"SUPPLY CHAIN & SBOM ANALYSIS — {a['ts'][:16]}",
        "",
        f"IMAGES: {a['scanned_images']}/{a['total_images']} scanned",
        f"RISK: critical={a['risk_counts'].get('critical', 0)}, "
        f"high={a['risk_counts'].get('high', 0)}, "
        f"medium={a['risk_counts'].get('medium', 0)}, "
        f"low={a['risk_counts'].get('low', 0)}",
        "",
        "SUPPLY CHAIN FLAGS:",
        f"  Untrusted registries: {a['untrusted_count']}",
        f"  Unsigned (no provenance): {a['unsigned_count']}",
        f"  EOL base images: {a['eol_count']}",
        f"  Tag issues (:latest, no digest): {a['tag_issue_count']}",
        f"  Total SBOM components: {a['total_components']}",
        f"  Total CVEs: {a['total_cves']}",
    ]

    # Registries
    regs = a.get("registries", {})
    if regs:
        lines.append(f"\nREGISTRIES ({len(regs)}):")
        for reg, count in sorted(regs.items(), key=lambda x: -x[1]):
            lines.append(f"  {reg}: {count} images")

    # Critical/high risk images
    high_risk = [i for i in a.get("images", []) if i["risk"] in ("critical", "high")]
    if high_risk:
        lines.append(f"\nHIGH-RISK IMAGES ({len(high_risk)}):")
        for img in high_risk[:15]:
            lines.append(f"  [{img['risk'].upper()}] {img['image']}  (score={img['risk_score']})")
            for r in img.get("reasons", [])[:3]:
                lines.append(f"    → {r}")
            v = img.get("vulns", {})
            if v.get("total", 0) > 0:
                lines.append(f"    CVEs: {v['critical']} crit, {v['high']} high, {v['total']} total")

    # EOL images
    eol_imgs = [i for i in a.get("images", []) if i.get("eol", {}).get("eol")]
    if eol_imgs:
        lines.append(f"\nEOL BASE IMAGES ({len(eol_imgs)}):")
        for img in eol_imgs[:10]:
            eol = img.get("eol", {})
            lines.append(f"  {img['image']}")
            lines.append(f"    → {eol.get('note', 'EOL')}")

    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
