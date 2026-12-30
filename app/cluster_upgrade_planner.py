"""
cluster_upgrade_planner.py  --  Kubernetes version compatibility and upgrade planning.

Checks the current cluster version, identifies deprecated API usage,
evaluates addon compatibility, and produces a pre-flight checklist
for safe version upgrades.
"""

import logging
import subprocess
import json
import re
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# Known deprecated APIs removed in major K8s versions
_DEPRECATED_APIS = {
    "1.25": [
        {"api": "policy/v1beta1", "kind": "PodSecurityPolicy", "replacement": "Pod Security Admission (PSA)"},
        {"api": "batch/v1beta1", "kind": "CronJob", "replacement": "batch/v1 CronJob"},
    ],
    "1.26": [
        {"api": "autoscaling/v2beta2", "kind": "HorizontalPodAutoscaler", "replacement": "autoscaling/v2"},
        {
            "api": "flowcontrol.apiserver.k8s.io/v1beta1",
            "kind": "FlowSchema",
            "replacement": "flowcontrol.apiserver.k8s.io/v1beta3",
        },
    ],
    "1.27": [
        {"api": "storage.k8s.io/v1beta1", "kind": "CSIStorageCapacity", "replacement": "storage.k8s.io/v1"},
    ],
    "1.29": [
        {
            "api": "flowcontrol.apiserver.k8s.io/v1beta2",
            "kind": "FlowSchema",
            "replacement": "flowcontrol.apiserver.k8s.io/v1",
        },
    ],
    "1.32": [
        {
            "api": "flowcontrol.apiserver.k8s.io/v1beta3",
            "kind": "FlowSchema",
            "replacement": "flowcontrol.apiserver.k8s.io/v1",
        },
    ],
}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_cluster_version() -> Dict:
    """Retrieve the current cluster version information."""
    raw = _run("kubectl version -o json")
    if not raw:
        return {}

    try:
        data = json.loads(raw)
        server = data.get("serverVersion", {})
        client = data.get("clientVersion", {})

        return {
            "server_version": f"{server.get('major', '?')}.{server.get('minor', '?')}",
            "server_git_version": server.get("gitVersion", ""),
            "server_platform": server.get("platform", ""),
            "client_version": f"{client.get('major', '?')}.{client.get('minor', '?')}",
            "client_git_version": client.get("gitVersion", ""),
            "version_skew": _check_version_skew(server, client),
        }
    except json.JSONDecodeError:
        return {}


def _check_version_skew(server: Dict, client: Dict) -> Dict:
    """Check kubectl client/server version skew (must be within 1 minor version)."""
    try:
        server_minor = int(re.sub(r"[^0-9]", "", str(server.get("minor", "0"))))
        client_minor = int(re.sub(r"[^0-9]", "", str(client.get("minor", "0"))))
        skew = abs(server_minor - client_minor)
        return {
            "minor_version_difference": skew,
            "within_supported_skew": skew <= 1,
            "warning": f"kubectl version skew is {skew} minor versions (max supported: 1)" if skew > 1 else None,
        }
    except (ValueError, TypeError):
        return {"minor_version_difference": -1, "within_supported_skew": True, "warning": None}


def get_node_versions() -> List[Dict]:
    """Check Kubernetes version across all nodes for consistency."""
    raw = _run("kubectl get nodes -o json")
    if not raw:
        return []

    nodes = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            node_info = item.get("status", {}).get("nodeInfo", {})
            nodes.append(
                {
                    "name": meta.get("name", ""),
                    "kubelet_version": node_info.get("kubeletVersion", ""),
                    "container_runtime": node_info.get("containerRuntimeVersion", ""),
                    "os_image": node_info.get("osImage", ""),
                    "kernel_version": node_info.get("kernelVersion", ""),
                    "arch": node_info.get("architecture", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    return nodes


def check_api_deprecations(target_version: str = "") -> List[Dict]:
    """Scan for deprecated API usage that would break in the target version."""
    if not target_version:
        version_info = get_cluster_version()
        server_ver = version_info.get("server_version", "")
        match = re.search(r"(\d+)\.(\d+)", server_ver)
        if match:
            major, minor = int(match.group(1)), int(match.group(2))
            target_version = f"{major}.{minor + 1}"
        else:
            target_version = "1.30"

    findings = []
    for ver, deprecations in _DEPRECATED_APIS.items():
        if ver <= target_version:
            for dep in deprecations:
                raw = _run(f"kubectl get {dep['kind']} -A 2>&1")
                if raw and "error" not in raw.lower() and "no resources found" not in raw.lower():
                    findings.append(
                        {
                            "removed_in": ver,
                            "api": dep["api"],
                            "kind": dep["kind"],
                            "replacement": dep["replacement"],
                            "severity": "HIGH" if ver <= target_version else "MEDIUM",
                        }
                    )

    return findings


def generate_preflight_checklist(target_version: str = "") -> List[Dict]:
    """Generate a pre-upgrade checklist."""
    checks = []

    # Check etcd backup
    checks.append(
        {
            "item": "etcd backup",
            "description": "Take an etcd snapshot before upgrading",
            "command": "etcdctl snapshot save /tmp/etcd-backup-$(date +%Y%m%d).db",
            "critical": True,
        }
    )

    # Check PDB coverage
    checks.append(
        {
            "item": "PodDisruptionBudgets",
            "description": "Verify PDBs are configured for critical workloads to survive node drains",
            "command": "kubectl get pdb -A",
            "critical": True,
        }
    )

    # Check deprecated APIs
    deprecations = check_api_deprecations(target_version)
    if deprecations:
        checks.append(
            {
                "item": "Deprecated API migration",
                "description": f"{len(deprecations)} deprecated API(s) found that need migration",
                "details": deprecations,
                "critical": True,
            }
        )

    # Check node versions consistency
    checks.append(
        {
            "item": "Node version consistency",
            "description": "All nodes should be on the same minor version before upgrading control plane",
            "command": "kubectl get nodes -o wide",
            "critical": True,
        }
    )

    # Check addon compatibility
    checks.append(
        {
            "item": "Addon compatibility",
            "description": "Verify CNI, CSI drivers, and ingress controller support the target version",
            "command": "kubectl get pods -n kube-system",
            "critical": True,
        }
    )

    # Check certificate expiry
    checks.append(
        {
            "item": "Certificate expiry",
            "description": "Ensure all cluster certificates are valid for the upgrade window",
            "command": "kubeadm certs check-expiration",
            "critical": False,
        }
    )

    # Check available disk space
    checks.append(
        {
            "item": "Disk space on control plane",
            "description": "Ensure sufficient disk for etcd data growth during upgrade",
            "command": "df -h /var/lib/etcd",
            "critical": False,
        }
    )

    return checks


def full_report(target_version: str = "") -> Dict:
    """Generate a comprehensive upgrade planning report."""
    log.info("Generating cluster upgrade plan")

    version_info = get_cluster_version()
    nodes = get_node_versions()
    deprecations = check_api_deprecations(target_version)
    checklist = generate_preflight_checklist(target_version)

    node_versions = set(n.get("kubelet_version", "") for n in nodes)
    version_consistent = len(node_versions) <= 1

    return {
        "current_version": version_info,
        "target_version": target_version or "next minor",
        "nodes": nodes,
        "node_version_consistent": version_consistent,
        "unique_node_versions": list(node_versions),
        "api_deprecations": deprecations,
        "preflight_checklist": checklist,
    }


def build_summary(report: Dict) -> str:
    """Build a readable upgrade planning summary."""
    ver = report.get("current_version", {})
    lines = [
        "**Cluster Upgrade Planner**\n",
        f"Current Version: **{ver.get('server_git_version', 'unknown')}**",
        f"Target: **{report.get('target_version', 'next minor')}**",
        f"Nodes: {len(report.get('nodes', []))}  |  "
        f"Version Consistent: {'Yes' if report.get('node_version_consistent') else 'No'}\n",
    ]

    skew = ver.get("version_skew", {})
    if skew.get("warning"):
        lines.append(f"**Warning:** {skew['warning']}\n")

    deprecations = report.get("api_deprecations", [])
    if deprecations:
        lines.append(f"**Deprecated APIs ({len(deprecations)}):**")
        for d in deprecations:
            lines.append(f"- {d['kind']} ({d['api']}) removed in {d['removed_in']} — migrate to {d['replacement']}")
        lines.append("")

    lines.append("**Pre-Flight Checklist:**")
    for check in report.get("preflight_checklist", []):
        marker = "CRITICAL" if check.get("critical") else "recommended"
        lines.append(f"- [{marker}] {check['item']}: {check['description']}")

    return "\n".join(lines)
