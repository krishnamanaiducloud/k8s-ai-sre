"""
image_tag_policy.py  --  Enforce container image tag policies.

Detects workloads using :latest tags, untagged images, non-registry-qualified
images, and images from untrusted registries. Enforcing image tag policies
is essential for reproducible deployments and supply chain security.
"""

import logging
import subprocess
import json
import os
import re
from typing import Dict, List

log = logging.getLogger(__name__)

_TRUSTED_REGISTRIES = set(
    os.environ.get("K8S_TRUSTED_REGISTRIES", "gcr.io,docker.io,registry.k8s.io,quay.io,ghcr.io,public.ecr.aws").split(
        ","
    )
)

_SKIP_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _parse_image(image: str) -> Dict:
    """Parse a container image reference into registry, repo, tag, and digest."""
    digest = ""
    tag = ""
    registry = ""
    repo = image

    # Split digest
    if "@" in repo:
        repo, digest = repo.rsplit("@", 1)

    # Split tag
    if ":" in repo:
        parts = repo.rsplit(":", 1)
        if "/" not in parts[1]:  # avoid splitting port numbers
            repo = parts[0]
            tag = parts[1]

    # Split registry
    if "/" in repo:
        first_part = repo.split("/")[0]
        if "." in first_part or ":" in first_part or first_part == "localhost":
            registry = first_part
            repo = "/".join(repo.split("/")[1:])

    return {
        "full": image,
        "registry": registry or "docker.io",
        "repository": repo,
        "tag": tag,
        "digest": digest,
        "has_tag": bool(tag),
        "has_digest": bool(digest),
    }


def scan_workload_images(namespace: str = "") -> List[Dict]:
    """Scan all workloads for image policy violations."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    violations = []
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            ns = meta.get("namespace", "")
            pod_name = meta.get("name", "")

            if ns in _SKIP_NAMESPACES:
                continue

            spec = pod.get("spec", {})
            all_containers = spec.get("containers", []) + spec.get("initContainers", [])

            for container in all_containers:
                image = container.get("image", "")
                c_name = container.get("name", "")
                parsed = _parse_image(image)
                pull_policy = container.get("imagePullPolicy", "")

                issues = []

                # Check :latest tag
                if parsed["tag"] == "latest":
                    issues.append(
                        {
                            "check": "latest_tag",
                            "severity": "HIGH",
                            "message": "Using :latest tag — deployments are not reproducible.",
                            "advice": "Pin to a specific version tag or use image digest.",
                        }
                    )

                # Check no tag at all
                if not parsed["has_tag"] and not parsed["has_digest"]:
                    issues.append(
                        {
                            "check": "no_tag",
                            "severity": "HIGH",
                            "message": "Image has no tag or digest — defaults to :latest.",
                            "advice": "Always specify an explicit tag or digest.",
                        }
                    )

                # Check untrusted registry
                registry_trusted = any(
                    parsed["registry"].endswith(tr.strip()) for tr in _TRUSTED_REGISTRIES if tr.strip()
                )
                if not registry_trusted and parsed["registry"]:
                    issues.append(
                        {
                            "check": "untrusted_registry",
                            "severity": "MEDIUM",
                            "message": f"Image from untrusted registry: {parsed['registry']}",
                            "advice": f"Use images from trusted registries: {', '.join(sorted(_TRUSTED_REGISTRIES))}",
                        }
                    )

                # Check pull policy with mutable tags
                if parsed["tag"] in ("latest", "dev", "staging", "nightly") and pull_policy != "Always":
                    issues.append(
                        {
                            "check": "mutable_tag_no_always_pull",
                            "severity": "MEDIUM",
                            "message": f"Mutable tag '{parsed['tag']}' with imagePullPolicy={pull_policy or 'IfNotPresent'}",
                            "advice": "Set imagePullPolicy: Always for mutable tags to avoid stale cached images.",
                        }
                    )

                if issues:
                    violations.append(
                        {
                            "namespace": ns,
                            "pod": pod_name,
                            "container": c_name,
                            "image": image,
                            "parsed": parsed,
                            "pull_policy": pull_policy,
                            "issues": issues,
                        }
                    )
    except json.JSONDecodeError:
        pass

    return violations


def get_unique_images(namespace: str = "") -> Dict:
    """Get a summary of all unique images used in the cluster."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return {"images": [], "total_unique": 0}

    images = {}
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            for container in pod.get("spec", {}).get("containers", []):
                image = container.get("image", "")
                if image not in images:
                    parsed = _parse_image(image)
                    images[image] = {
                        "image": image,
                        "registry": parsed["registry"],
                        "tag": parsed["tag"] or "(none)",
                        "count": 0,
                    }
                images[image]["count"] += 1
    except json.JSONDecodeError:
        pass

    sorted_images = sorted(images.values(), key=lambda x: x["count"], reverse=True)
    return {"images": sorted_images, "total_unique": len(sorted_images)}


def full_audit(namespace: str = "") -> Dict:
    """Run a comprehensive image tag policy audit."""
    log.info("Auditing image tag policies%s", f" in {namespace}" if namespace else "")

    violations = scan_workload_images(namespace)
    unique = get_unique_images(namespace)

    by_check = {}
    for v in violations:
        for issue in v["issues"]:
            check = issue["check"]
            by_check[check] = by_check.get(check, 0) + 1

    total_containers_scanned = unique.get("total_unique", 0)
    violation_count = len(violations)

    return {
        "total_unique_images": total_containers_scanned,
        "total_violations": violation_count,
        "by_check": by_check,
        "violations": violations,
        "top_images": unique.get("images", [])[:20],
        "scope": namespace or "cluster-wide",
    }


def build_summary(audit: Dict) -> str:
    """Build a readable image tag policy summary."""
    lines = [
        f"**Image Tag Policy Audit** ({audit.get('scope', 'cluster')})\n",
        f"Unique Images: {audit.get('total_unique_images', 0)}  |  Violations: {audit.get('total_violations', 0)}\n",
    ]

    by_check = audit.get("by_check", {})
    if by_check:
        lines.append("**Violation Breakdown:**")
        for check, count in sorted(by_check.items(), key=lambda x: x[1], reverse=True):
            lines.append(f"- {check.replace('_', ' ').title()}: {count}")
        lines.append("")

    violations = audit.get("violations", [])
    if violations:
        lines.append(f"**Violations ({len(violations)}):**")
        for v in violations[:20]:
            lines.append(f"- {v['namespace']}/{v['pod']} (`{v['container']}`): `{v['image']}`")
            for issue in v["issues"]:
                lines.append(f"  [{issue['severity']}] {issue['message']}")
    else:
        lines.append("All images comply with tag policies.")

    return "\n".join(lines)
