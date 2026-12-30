"""Dockerfile quality scoring."""

from __future__ import annotations

from typing import Any, Dict, List


WEIGHTS = {
    "critical": 18,
    "high": 11,
    "medium": 6,
    "low": 3,
    "info": 1,
}


CATEGORY_RULES = {
    "Security": {
        "root-user",
        "missing-user",
        "curl-pipe-bash",
        "secret-copy",
        "chmod-777",
        "missing-tini",
        "openshift-fixed-uid",
    },
    "Image size": {
        "latest-tag",
        "apk-cache",
        "apt-cache",
        "node-modules-copy",
        "java-target-copy",
        "too-many-run",
    },
    "Layer efficiency": {
        "dependency-layering",
        "buildkit-cache",
        "apt-update-split",
        "too-many-run",
    },
    "Reproducibility": {
        "latest-tag",
        "unpinned-digest",
        "secret-copy",
        "node-modules-copy",
        "java-target-copy",
    },
    "Kubernetes readiness": {
        "missing-expose",
        "missing-healthcheck",
        "missing-process",
        "readonly-writes",
    },
    "OpenShift readiness": {
        "openshift-fixed-uid",
        "chmod-777",
        "readonly-writes",
    },
    "Maintainability": {
        "missing-workdir",
        "missing-dockerignore",
        "dockerignore-gap",
        "too-many-run",
        "missing-multistage",
    },
}


def _deduct_for_category(category: str, issues: List[Dict[str, str]]) -> int:
    rules = CATEGORY_RULES[category]
    deduction = 0
    for issue in issues:
        if issue.get("rule") in rules:
            deduction += WEIGHTS.get(issue.get("severity", "info"), 1)
    return deduction


def score_dockerfile(
    issues: List[Dict[str, str]],
    spec: Dict[str, Any],
    dockerfile: str,
) -> Dict[str, Any]:
    categories: Dict[str, int] = {}
    for category in CATEGORY_RULES:
        categories[category] = max(0, 100 - _deduct_for_category(category, issues))

    if spec.get("hardening") == "hardened" or "distroless" in (dockerfile or "").lower():
        categories["Security"] = min(100, categories["Security"] + 4)
        categories["Image size"] = min(100, categories["Image size"] + 4)
    if spec.get("buildkit_enabled") and "--mount=type=cache" in (dockerfile or ""):
        categories["Layer efficiency"] = min(100, categories["Layer efficiency"] + 5)
    if spec.get("target_platform") == "openshift" and spec.get("random_uid_compatible"):
        categories["OpenShift readiness"] = min(100, categories["OpenShift readiness"] + 8)
    if spec.get("include_supply_chain") or spec.get("include_sbom"):
        categories["Reproducibility"] = min(100, categories["Reproducibility"] + 3)

    overall = round(sum(categories.values()) / max(1, len(categories)))
    top = issues[:6]
    remediations = [i.get("remediation", "") for i in top if i.get("remediation")]
    return {
        "overall": max(0, min(100, overall)),
        "categories": categories,
        "grade": "A"
        if overall >= 90
        else "B"
        if overall >= 80
        else "C"
        if overall >= 70
        else "D"
        if overall >= 60
        else "F",
        "summary": f"{len(issues)} validation finding(s); top score drivers are security, reproducibility, and Kubernetes readiness.",
        "remediations": remediations,
    }
