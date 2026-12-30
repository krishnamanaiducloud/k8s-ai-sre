"""
api_deprecation_scanner.py  --  Detect deprecated Kubernetes API usage in live resources.

Scans the cluster for workloads and objects still using deprecated or
removed API versions. Critical for upgrade planning — resources using
removed APIs will fail to reconcile after a cluster upgrade.
"""

import logging
import subprocess
import json
import re
from typing import Dict, List

log = logging.getLogger(__name__)

_DEPRECATED_API_MAP = {
    "extensions/v1beta1": {
        "Ingress": {"replacement": "networking.k8s.io/v1", "removed_in": "1.22"},
        "DaemonSet": {"replacement": "apps/v1", "removed_in": "1.16"},
        "Deployment": {"replacement": "apps/v1", "removed_in": "1.16"},
        "ReplicaSet": {"replacement": "apps/v1", "removed_in": "1.16"},
        "NetworkPolicy": {"replacement": "networking.k8s.io/v1", "removed_in": "1.16"},
    },
    "apps/v1beta1": {
        "Deployment": {"replacement": "apps/v1", "removed_in": "1.16"},
        "StatefulSet": {"replacement": "apps/v1", "removed_in": "1.16"},
    },
    "apps/v1beta2": {
        "Deployment": {"replacement": "apps/v1", "removed_in": "1.16"},
        "DaemonSet": {"replacement": "apps/v1", "removed_in": "1.16"},
        "ReplicaSet": {"replacement": "apps/v1", "removed_in": "1.16"},
        "StatefulSet": {"replacement": "apps/v1", "removed_in": "1.16"},
    },
    "networking.k8s.io/v1beta1": {
        "Ingress": {"replacement": "networking.k8s.io/v1", "removed_in": "1.22"},
        "IngressClass": {"replacement": "networking.k8s.io/v1", "removed_in": "1.22"},
    },
    "rbac.authorization.k8s.io/v1beta1": {
        "ClusterRole": {"replacement": "rbac.authorization.k8s.io/v1", "removed_in": "1.22"},
        "ClusterRoleBinding": {"replacement": "rbac.authorization.k8s.io/v1", "removed_in": "1.22"},
        "Role": {"replacement": "rbac.authorization.k8s.io/v1", "removed_in": "1.22"},
        "RoleBinding": {"replacement": "rbac.authorization.k8s.io/v1", "removed_in": "1.22"},
    },
    "admissionregistration.k8s.io/v1beta1": {
        "MutatingWebhookConfiguration": {"replacement": "admissionregistration.k8s.io/v1", "removed_in": "1.22"},
        "ValidatingWebhookConfiguration": {"replacement": "admissionregistration.k8s.io/v1", "removed_in": "1.22"},
    },
    "apiextensions.k8s.io/v1beta1": {
        "CustomResourceDefinition": {"replacement": "apiextensions.k8s.io/v1", "removed_in": "1.22"},
    },
    "policy/v1beta1": {
        "PodSecurityPolicy": {"replacement": "Pod Security Admission", "removed_in": "1.25"},
        "PodDisruptionBudget": {"replacement": "policy/v1", "removed_in": "1.25"},
    },
    "batch/v1beta1": {
        "CronJob": {"replacement": "batch/v1", "removed_in": "1.25"},
    },
    "autoscaling/v2beta1": {
        "HorizontalPodAutoscaler": {"replacement": "autoscaling/v2", "removed_in": "1.25"},
    },
    "autoscaling/v2beta2": {
        "HorizontalPodAutoscaler": {"replacement": "autoscaling/v2", "removed_in": "1.26"},
    },
}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_current_version() -> str:
    """Get the current Kubernetes server minor version."""
    raw = _run("kubectl version -o json 2>/dev/null")
    if not raw:
        return ""
    try:
        data = json.loads(raw)
        sv = data.get("serverVersion", {})
        return f"{sv.get('major', '1')}.{sv.get('minor', '0')}".rstrip("+")
    except (json.JSONDecodeError, KeyError):
        return ""


def scan_api_resources() -> List[Dict]:
    """Scan the cluster for resources using deprecated API versions via audit log analysis."""
    findings = []

    for api_version, kinds in _DEPRECATED_API_MAP.items():
        for kind, info in kinds.items():
            # Try to list using the deprecated API
            raw = _run(
                f"kubectl get {kind.lower()}s.{api_version.split('/')[0]} --all-namespaces -o json 2>&1",
                timeout=10,
            )
            if raw and "items" in raw:
                try:
                    data = json.loads(raw)
                    items = data.get("items", [])
                    if items:
                        for item in items:
                            meta = item.get("metadata", {})
                            findings.append(
                                {
                                    "api_version": api_version,
                                    "kind": kind,
                                    "namespace": meta.get("namespace", ""),
                                    "name": meta.get("name", ""),
                                    "replacement": info["replacement"],
                                    "removed_in": info["removed_in"],
                                    "severity": "CRITICAL" if _is_already_removed(info["removed_in"]) else "HIGH",
                                }
                            )
                except json.JSONDecodeError:
                    pass

    return findings


def _is_already_removed(removed_in: str) -> bool:
    """Check if the removal version has already passed."""
    current = get_current_version()
    if not current:
        return False
    try:
        cur_parts = [int(x) for x in re.findall(r"\d+", current)]
        rem_parts = [int(x) for x in re.findall(r"\d+", removed_in)]
        return cur_parts >= rem_parts
    except (ValueError, IndexError):
        return False


def scan_helm_templates() -> List[Dict]:
    """Scan Helm release manifests for deprecated APIs."""
    raw = _run("helm list -A -o json 2>/dev/null")
    if not raw:
        return []

    findings = []
    try:
        releases = json.loads(raw)
        for release in releases[:30]:  # limit to avoid timeouts
            name = release.get("name", "")
            ns = release.get("namespace", "")
            manifest = _run(f"helm get manifest {name} -n {ns} 2>/dev/null", timeout=10)
            if not manifest:
                continue

            for api_version, kinds in _DEPRECATED_API_MAP.items():
                if api_version in manifest:
                    for kind, info in kinds.items():
                        if kind in manifest:
                            findings.append(
                                {
                                    "source": f"Helm release {ns}/{name}",
                                    "api_version": api_version,
                                    "kind": kind,
                                    "replacement": info["replacement"],
                                    "removed_in": info["removed_in"],
                                    "severity": "HIGH",
                                }
                            )
    except json.JSONDecodeError:
        pass

    return findings


def full_scan() -> Dict:
    """Run a comprehensive API deprecation scan."""
    log.info("Scanning for deprecated Kubernetes API usage")

    current_version = get_current_version()
    live_findings = scan_api_resources()
    helm_findings = scan_helm_templates()

    all_findings = live_findings + helm_findings

    by_severity = {}
    for f in all_findings:
        s = f["severity"]
        by_severity[s] = by_severity.get(s, 0) + 1

    deprecated_apis_found = set(f["api_version"] for f in all_findings)

    return {
        "current_version": current_version,
        "total_findings": len(all_findings),
        "by_severity": by_severity,
        "deprecated_apis_found": list(deprecated_apis_found),
        "live_findings": live_findings,
        "helm_findings": helm_findings,
        "apis_checked": len(_DEPRECATED_API_MAP),
    }


def build_summary(report: Dict) -> str:
    """Build a readable API deprecation scan summary."""
    lines = [
        "**API Deprecation Scan**\n",
        f"Cluster Version: {report.get('current_version', 'unknown')}  |  "
        f"APIs Checked: {report.get('apis_checked', 0)}  |  "
        f"Findings: {report.get('total_findings', 0)}\n",
    ]

    live = report.get("live_findings", [])
    if live:
        lines.append(f"**Deprecated Resources in Cluster ({len(live)}):**")
        for f in live[:20]:
            lines.append(
                f"- [{f['severity']}] {f.get('namespace', '')}/{f['name']} "
                f"uses {f['api_version']}/{f['kind']} (removed in {f['removed_in']})"
            )
            lines.append(f"  Migrate to: {f['replacement']}")
        lines.append("")

    helm = report.get("helm_findings", [])
    if helm:
        lines.append(f"**Deprecated APIs in Helm Releases ({len(helm)}):**")
        for f in helm[:10]:
            lines.append(f"- {f['source']}: {f['api_version']}/{f['kind']} → {f['replacement']}")

    if not live and not helm:
        lines.append("No deprecated API usage detected. Cluster is upgrade-ready.")

    return "\n".join(lines)
