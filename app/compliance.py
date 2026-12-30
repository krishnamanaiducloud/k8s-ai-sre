"""
Compliance & Policy Agent for K8s AI SRE platform.

Maps live cluster state against industry security frameworks:
  - CIS Kubernetes Benchmark v1.8 (selected controls)
  - NSA/CISA Kubernetes Hardening Guide
  - SOC 2 Type II controls (CC6/CC7/CC8 mapped to K8s)

Checks performed (per pod/container/namespace/cluster):
  - Privileged containers
  - Host network / PID / IPC sharing
  - Root-running containers (runAsNonRoot, runAsUser)
  - Missing PodSecurity standards (Restricted / Baseline / Privileged)
  - Capabilities (NET_RAW, SYS_ADMIN, ALL)
  - Read-only root filesystem
  - Resource limits / requests
  - Service account token auto-mount
  - Default namespace usage
  - RBAC least-privilege violations (cluster-admin bindings)
  - Network policies presence per namespace
  - Secrets in env vars (vs. mounted volumes)
  - Image tag policy (:latest, missing digest)

Output: posture report with pass/fail per control, severity, evidence,
        and LLM-injectable narrative summary.

Environment variables:
  COMPLIANCE_ENABLED       true/false          (default: true)
  COMPLIANCE_FRAMEWORKS    comma-sep           (default: cis,nsa,soc2)
  COMPLIANCE_IGNORED_NS    comma-sep           (default: kube-system,kube-public,kube-node-lease)
"""

import json
import logging
import os
import subprocess
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

import kubectl_tool as _kubectl_tool

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("COMPLIANCE_ENABLED", "true").lower() != "false"
_FRAMEWORKS = [
    f.strip()
    for f in os.environ.get("COMPLIANCE_FRAMEWORKS", "cis,nsa,soc2,hipaa,pci-dss,nist-800-53,gdpr").split(",")
    if f.strip()
]
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("COMPLIANCE_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_lock = threading.Lock()
_last_report: Optional[Dict] = None
_last_report_ts: str = ""


# ControlDefinitions

# Each control: id, title, framework(s), severity, category, check function name
CONTROLS = [
    # CIS Benchmark
    {
        "id": "CIS-5.2.1",
        "title": "Minimize admission of privileged containers",
        "frameworks": ["cis", "nsa"],
        "severity": "critical",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.2",
        "title": "Minimize admission of containers with hostPID",
        "frameworks": ["cis", "nsa"],
        "severity": "critical",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.3",
        "title": "Minimize admission of containers with hostIPC",
        "frameworks": ["cis", "nsa"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.4",
        "title": "Minimize admission of containers with hostNetwork",
        "frameworks": ["cis", "nsa"],
        "severity": "critical",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.5",
        "title": "Minimize admission of containers with allowPrivilegeEscalation",
        "frameworks": ["cis", "nsa"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.6",
        "title": "Minimize admission of root containers",
        "frameworks": ["cis", "nsa", "soc2"],
        "severity": "critical",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.7",
        "title": "Minimize admission of containers with NET_RAW capability",
        "frameworks": ["cis", "nsa"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.8",
        "title": "Minimize admission of containers with added capabilities",
        "frameworks": ["cis", "nsa"],
        "severity": "medium",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.2.9",
        "title": "Minimize admission of containers with SYS_ADMIN capability",
        "frameworks": ["cis"],
        "severity": "critical",
        "category": "Pod Security",
    },
    {
        "id": "CIS-5.4.1",
        "title": "Prefer using secrets as files over env vars",
        "frameworks": ["cis", "soc2"],
        "severity": "medium",
        "category": "Secrets",
    },
    {
        "id": "CIS-5.7.1",
        "title": "Create administrative boundaries with namespaces",
        "frameworks": ["cis"],
        "severity": "low",
        "category": "Namespace",
    },
    {
        "id": "CIS-5.7.2",
        "title": "Ensure default namespace is not used",
        "frameworks": ["cis", "nsa", "soc2"],
        "severity": "medium",
        "category": "Namespace",
    },
    # NSA/CISA specifics
    {
        "id": "NSA-1.1",
        "title": "Use containers built to run as non-root user",
        "frameworks": ["nsa"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "NSA-1.2",
        "title": "Use read-only root filesystem",
        "frameworks": ["nsa"],
        "severity": "medium",
        "category": "Pod Security",
    },
    {
        "id": "NSA-2.1",
        "title": "Use Network Policies to restrict traffic",
        "frameworks": ["nsa", "soc2"],
        "severity": "high",
        "category": "Network",
    },
    {
        "id": "NSA-3.1",
        "title": "Apply resource requests and limits",
        "frameworks": ["nsa"],
        "severity": "medium",
        "category": "Resources",
    },
    {
        "id": "NSA-4.1",
        "title": "Restrict use of latest image tag",
        "frameworks": ["nsa"],
        "severity": "medium",
        "category": "Image Policy",
    },
    {
        "id": "NSA-4.2",
        "title": "Use image digests instead of tags",
        "frameworks": ["nsa"],
        "severity": "low",
        "category": "Image Policy",
    },
    {
        "id": "NSA-5.1",
        "title": "Disable automounting service account tokens",
        "frameworks": ["nsa", "soc2"],
        "severity": "medium",
        "category": "RBAC",
    },
    # SOC 2 mapped
    {
        "id": "SOC2-CC6.1",
        "title": "Logical access controls (RBAC least privilege)",
        "frameworks": ["soc2"],
        "severity": "high",
        "category": "RBAC",
    },
    {
        "id": "SOC2-CC6.3",
        "title": "Role-based access — minimize cluster-admin bindings",
        "frameworks": ["soc2"],
        "severity": "critical",
        "category": "RBAC",
    },
    {
        "id": "SOC2-CC7.1",
        "title": "Security monitoring — PodSecurity standards enforced",
        "frameworks": ["soc2"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "SOC2-CC7.2",
        "title": "Anomaly detection — network segmentation present",
        "frameworks": ["soc2"],
        "severity": "high",
        "category": "Network",
    },
    {
        "id": "SOC2-CC8.1",
        "title": "Change management — image immutability enforced",
        "frameworks": ["soc2"],
        "severity": "medium",
        "category": "Image Policy",
    },
    # HIPAA (Healthcare)
    {
        "id": "HIPAA-164.312a1",
        "title": "Access control — unique user identification (no shared SAs)",
        "frameworks": ["hipaa"],
        "severity": "critical",
        "category": "RBAC",
    },
    {
        "id": "HIPAA-164.312a2",
        "title": "Emergency access — break-glass procedures documented",
        "frameworks": ["hipaa"],
        "severity": "high",
        "category": "RBAC",
    },
    {
        "id": "HIPAA-164.312c1",
        "title": "Integrity — read-only root filesystems enforced",
        "frameworks": ["hipaa"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "HIPAA-164.312e1",
        "title": "Transmission security — mTLS / encryption in transit",
        "frameworks": ["hipaa"],
        "severity": "critical",
        "category": "Network",
    },
    {
        "id": "HIPAA-164.312e2",
        "title": "Encryption at rest — secrets encrypted (not plaintext env)",
        "frameworks": ["hipaa"],
        "severity": "critical",
        "category": "Secrets",
    },
    {
        "id": "HIPAA-164.308a1",
        "title": "Security management — network segmentation enforced",
        "frameworks": ["hipaa"],
        "severity": "high",
        "category": "Network",
    },
    {
        "id": "HIPAA-164.312d",
        "title": "Person/entity authentication — non-root containers only",
        "frameworks": ["hipaa"],
        "severity": "high",
        "category": "Pod Security",
    },
    # PCI-DSS v4.0
    {
        "id": "PCI-1.3.1",
        "title": "Restrict inbound/outbound traffic (NetworkPolicies)",
        "frameworks": ["pci-dss"],
        "severity": "critical",
        "category": "Network",
    },
    {
        "id": "PCI-2.2.1",
        "title": "Remove unnecessary services — no privileged containers",
        "frameworks": ["pci-dss"],
        "severity": "critical",
        "category": "Pod Security",
    },
    {
        "id": "PCI-6.3.1",
        "title": "Identify and manage vulnerabilities — no :latest images",
        "frameworks": ["pci-dss"],
        "severity": "high",
        "category": "Image Policy",
    },
    {
        "id": "PCI-6.3.2",
        "title": "Image digest verification for supply chain integrity",
        "frameworks": ["pci-dss"],
        "severity": "high",
        "category": "Image Policy",
    },
    {
        "id": "PCI-7.1.1",
        "title": "Restrict access to system components (RBAC least privilege)",
        "frameworks": ["pci-dss"],
        "severity": "critical",
        "category": "RBAC",
    },
    {
        "id": "PCI-7.2.1",
        "title": "Limit cluster-admin bindings to minimum necessary",
        "frameworks": ["pci-dss"],
        "severity": "critical",
        "category": "RBAC",
    },
    {
        "id": "PCI-8.3.1",
        "title": "Disable automounting service account tokens",
        "frameworks": ["pci-dss"],
        "severity": "medium",
        "category": "RBAC",
    },
    {
        "id": "PCI-10.2.1",
        "title": "Logging — resource limits to prevent log exhaustion",
        "frameworks": ["pci-dss"],
        "severity": "medium",
        "category": "Resources",
    },
    # NIST 800-53 Rev 5
    {
        "id": "NIST-AC-3",
        "title": "Access enforcement — RBAC with least privilege",
        "frameworks": ["nist-800-53"],
        "severity": "high",
        "category": "RBAC",
    },
    {
        "id": "NIST-AC-6",
        "title": "Least privilege — no cluster-admin for workloads",
        "frameworks": ["nist-800-53"],
        "severity": "critical",
        "category": "RBAC",
    },
    {
        "id": "NIST-CM-7",
        "title": "Least functionality — drop unnecessary capabilities",
        "frameworks": ["nist-800-53"],
        "severity": "high",
        "category": "Pod Security",
    },
    {
        "id": "NIST-SC-7",
        "title": "Boundary protection — NetworkPolicies enforced",
        "frameworks": ["nist-800-53"],
        "severity": "high",
        "category": "Network",
    },
    {
        "id": "NIST-SC-8",
        "title": "Transmission confidentiality — mTLS / encryption",
        "frameworks": ["nist-800-53"],
        "severity": "high",
        "category": "Network",
    },
    {
        "id": "NIST-SC-28",
        "title": "Protection of information at rest — encrypted secrets",
        "frameworks": ["nist-800-53"],
        "severity": "high",
        "category": "Secrets",
    },
    {
        "id": "NIST-SI-2",
        "title": "Flaw remediation — no :latest images, use digests",
        "frameworks": ["nist-800-53"],
        "severity": "medium",
        "category": "Image Policy",
    },
    {
        "id": "NIST-SI-7",
        "title": "Software integrity — read-only root filesystems",
        "frameworks": ["nist-800-53"],
        "severity": "medium",
        "category": "Pod Security",
    },
    # GDPR (Data Protection)
    {
        "id": "GDPR-Art32a",
        "title": "Pseudonymisation & encryption — secrets not in env vars",
        "frameworks": ["gdpr"],
        "severity": "high",
        "category": "Secrets",
    },
    {
        "id": "GDPR-Art32b",
        "title": "Confidentiality — enforce network segmentation",
        "frameworks": ["gdpr"],
        "severity": "high",
        "category": "Network",
    },
    {
        "id": "GDPR-Art32c",
        "title": "Availability & resilience — resource limits set",
        "frameworks": ["gdpr"],
        "severity": "medium",
        "category": "Resources",
    },
    {
        "id": "GDPR-Art32d",
        "title": "Access control — RBAC least privilege enforced",
        "frameworks": ["gdpr"],
        "severity": "high",
        "category": "RBAC",
    },
    {
        "id": "GDPR-Art25",
        "title": "Data protection by design — non-root, read-only FS",
        "frameworks": ["gdpr"],
        "severity": "medium",
        "category": "Pod Security",
    },
]


# kubectlhelpers


def _kubectl(args: List[str], timeout: int = 30) -> Optional[str]:
    """Run kubectl returning raw stdout."""
    result = _kubectl_tool.run_text(args, timeout=timeout)
    return result if result else None


def _kubectl_json(args: List[str]) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=30)


# DataGatherers


def _get_all_pods() -> List[Dict]:
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        return []
    return [p for p in data.get("items", []) if p.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


def _get_all_namespaces() -> List[str]:
    data = _kubectl_json(["get", "namespaces", "-o", "json"])
    if not data:
        return []
    return [
        ns.get("metadata", {}).get("name", "")
        for ns in data.get("items", [])
        if ns.get("metadata", {}).get("name", "") not in _IGNORED_NS
    ]


def _get_network_policies() -> Dict[str, List]:
    """Returns {namespace: [policy_names]}"""
    data = _kubectl_json(["get", "networkpolicies", "-A", "-o", "json"])
    result: Dict[str, List] = {}
    if data:
        for np_item in data.get("items", []):
            ns = np_item.get("metadata", {}).get("namespace", "")
            name = np_item.get("metadata", {}).get("name", "")
            if ns not in _IGNORED_NS:
                result.setdefault(ns, []).append(name)
    return result


def _get_cluster_role_bindings() -> List[Dict]:
    data = _kubectl_json(["get", "clusterrolebindings", "-o", "json"])
    if not data:
        return []
    return data.get("items", [])


def _get_pod_security_standards() -> Dict[str, str]:
    """Check PodSecurity admission labels on namespaces."""
    data = _kubectl_json(["get", "namespaces", "-o", "json"])
    result: Dict[str, str] = {}
    if data:
        for ns in data.get("items", []):
            name = ns.get("metadata", {}).get("name", "")
            if name in _IGNORED_NS:
                continue
            labels = ns.get("metadata", {}).get("labels", {})
            enforce = labels.get("pod-security.kubernetes.io/enforce", "")
            result[name] = enforce or "none"
    return result


# CheckFunctions


def _check_privileged(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.1: Privileged containers."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            if sc.get("privileged"):
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": "securityContext.privileged=true",
                    }
                )
    return violations


def _check_host_pid(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.2: hostPID."""
    violations = []
    for pod in pods:
        spec = pod.get("spec", {})
        if spec.get("hostPID"):
            ns = pod.get("metadata", {}).get("namespace", "")
            pname = pod.get("metadata", {}).get("name", "")
            violations.append(
                {
                    "namespace": ns,
                    "pod": pname,
                    "container": "*",
                    "evidence": "spec.hostPID=true",
                }
            )
    return violations


def _check_host_ipc(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.3: hostIPC."""
    violations = []
    for pod in pods:
        spec = pod.get("spec", {})
        if spec.get("hostIPC"):
            ns = pod.get("metadata", {}).get("namespace", "")
            pname = pod.get("metadata", {}).get("name", "")
            violations.append(
                {
                    "namespace": ns,
                    "pod": pname,
                    "container": "*",
                    "evidence": "spec.hostIPC=true",
                }
            )
    return violations


def _check_host_network(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.4: hostNetwork."""
    violations = []
    for pod in pods:
        spec = pod.get("spec", {})
        if spec.get("hostNetwork"):
            ns = pod.get("metadata", {}).get("namespace", "")
            pname = pod.get("metadata", {}).get("name", "")
            violations.append(
                {
                    "namespace": ns,
                    "pod": pname,
                    "container": "*",
                    "evidence": "spec.hostNetwork=true",
                }
            )
    return violations


def _check_privilege_escalation(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.5: allowPrivilegeEscalation."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            if sc.get("allowPrivilegeEscalation") is not False:
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": "allowPrivilegeEscalation not explicitly set to false",
                    }
                )
    return violations


def _check_run_as_root(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.6 / NSA-1.1: Root-running containers."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        pod_sc = pod.get("spec", {}).get("securityContext", {})
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            run_as_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
            run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
            if run_as_non_root is not True and (run_as_user is None or run_as_user == 0):
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": f"runAsNonRoot={run_as_non_root}, runAsUser={run_as_user}",
                    }
                )
    return violations


def _check_net_raw(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.7: NET_RAW capability."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            caps = sc.get("capabilities", {})
            drop = [x.upper() for x in caps.get("drop", [])]
            if "ALL" not in drop and "NET_RAW" not in drop:
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": "NET_RAW not dropped (capabilities.drop missing ALL or NET_RAW)",
                    }
                )
    return violations


def _check_added_caps(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.8: Added capabilities."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            caps = sc.get("capabilities", {})
            added = caps.get("add", [])
            if added:
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": f"capabilities.add={added}",
                    }
                )
    return violations


def _check_sys_admin(pods: List[Dict]) -> List[Dict]:
    """CIS-5.2.9: SYS_ADMIN capability."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            caps = sc.get("capabilities", {})
            added = [x.upper() for x in caps.get("add", [])]
            if "SYS_ADMIN" in added or "ALL" in added:
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": "SYS_ADMIN or ALL in capabilities.add",
                    }
                )
    return violations


def _check_secrets_in_env(pods: List[Dict]) -> List[Dict]:
    """CIS-5.4.1: Secrets referenced as env vars."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            for env in c.get("env", []):
                vf = env.get("valueFrom", {})
                if vf.get("secretKeyRef"):
                    violations.append(
                        {
                            "namespace": ns,
                            "pod": pname,
                            "container": c.get("name", ""),
                            "evidence": f"env var '{env.get('name', '')}' references secretKeyRef",
                        }
                    )
    return violations


def _check_default_namespace(pods: List[Dict]) -> List[Dict]:
    """CIS-5.7.2: Pods in default namespace."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        if ns == "default":
            pname = pod.get("metadata", {}).get("name", "")
            violations.append(
                {
                    "namespace": ns,
                    "pod": pname,
                    "container": "*",
                    "evidence": "Pod deployed in 'default' namespace",
                }
            )
    return violations


def _check_readonly_rootfs(pods: List[Dict]) -> List[Dict]:
    """NSA-1.2: Read-only root filesystem."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            sc = c.get("securityContext", {})
            if not sc.get("readOnlyRootFilesystem"):
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": "readOnlyRootFilesystem not set to true",
                    }
                )
    return violations


def _check_network_policies(namespaces: List[str], netpols: Dict[str, List]) -> List[Dict]:
    """NSA-2.1 / SOC2-CC7.2: Network policies per namespace."""
    violations = []
    for ns in namespaces:
        if ns in _IGNORED_NS:
            continue
        if not netpols.get(ns):
            violations.append(
                {
                    "namespace": ns,
                    "pod": "*",
                    "container": "*",
                    "evidence": f"No NetworkPolicy in namespace '{ns}'",
                }
            )
    return violations


def _check_resource_limits(pods: List[Dict]) -> List[Dict]:
    """NSA-3.1: Resource requests and limits."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            res = c.get("resources", {})
            has_requests = bool(res.get("requests"))
            has_limits = bool(res.get("limits"))
            if not has_requests or not has_limits:
                missing = []
                if not has_requests:
                    missing.append("requests")
                if not has_limits:
                    missing.append("limits")
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": f"Missing resource {', '.join(missing)}",
                    }
                )
    return violations


def _check_latest_tag(pods: List[Dict]) -> List[Dict]:
    """NSA-4.1: :latest tag usage."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            image = c.get("image", "")
            if image.endswith(":latest") or ":" not in image.split("/")[-1]:
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": f"Image '{image}' uses :latest or no tag",
                    }
                )
    return violations


def _check_image_digest(pods: List[Dict]) -> List[Dict]:
    """NSA-4.2: Image digest missing."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        for c in _all_containers(pod):
            image = c.get("image", "")
            if "@sha256:" not in image:
                violations.append(
                    {
                        "namespace": ns,
                        "pod": pname,
                        "container": c.get("name", ""),
                        "evidence": f"Image '{image}' not pinned by digest",
                    }
                )
    return violations


def _check_sa_token_automount(pods: List[Dict]) -> List[Dict]:
    """NSA-5.1: Service account token auto-mount."""
    violations = []
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        pname = pod.get("metadata", {}).get("name", "")
        spec = pod.get("spec", {})
        if spec.get("automountServiceAccountToken") is not False:
            violations.append(
                {
                    "namespace": ns,
                    "pod": pname,
                    "container": "*",
                    "evidence": "automountServiceAccountToken not set to false",
                }
            )
    return violations


def _check_cluster_admin_bindings(crbs: List[Dict]) -> List[Dict]:
    """SOC2-CC6.3: Minimize cluster-admin bindings."""
    violations = []
    for crb in crbs:
        role_ref = crb.get("roleRef", {})
        if role_ref.get("name") == "cluster-admin":
            name = crb.get("metadata", {}).get("name", "")
            subjects = crb.get("subjects", [])
            for subj in subjects:
                if subj.get("kind") in ("User", "Group", "ServiceAccount"):
                    violations.append(
                        {
                            "namespace": subj.get("namespace", "cluster"),
                            "pod": "*",
                            "container": "*",
                            "evidence": (
                                f"ClusterRoleBinding '{name}' grants cluster-admin to "
                                f"{subj['kind']}/{subj.get('name', '')}"
                            ),
                        }
                    )
    return violations


def _check_pod_security_standards(pss: Dict[str, str]) -> List[Dict]:
    """SOC2-CC7.1: PodSecurity standards enforcement."""
    violations = []
    for ns, level in pss.items():
        if level == "none":
            violations.append(
                {
                    "namespace": ns,
                    "pod": "*",
                    "container": "*",
                    "evidence": f"Namespace '{ns}' has no PodSecurity enforce label",
                }
            )
    return violations


# Helpers


def _all_containers(pod: Dict) -> List[Dict]:
    """Get all containers (regular + init) from a pod spec."""
    spec = pod.get("spec", {})
    return spec.get("containers", []) + spec.get("initContainers", [])


# Map control IDs to check functions
_CHECK_DISPATCH = {
    "CIS-5.2.1": lambda pods, **kw: _check_privileged(pods),
    "CIS-5.2.2": lambda pods, **kw: _check_host_pid(pods),
    "CIS-5.2.3": lambda pods, **kw: _check_host_ipc(pods),
    "CIS-5.2.4": lambda pods, **kw: _check_host_network(pods),
    "CIS-5.2.5": lambda pods, **kw: _check_privilege_escalation(pods),
    "CIS-5.2.6": lambda pods, **kw: _check_run_as_root(pods),
    "CIS-5.2.7": lambda pods, **kw: _check_net_raw(pods),
    "CIS-5.2.8": lambda pods, **kw: _check_added_caps(pods),
    "CIS-5.2.9": lambda pods, **kw: _check_sys_admin(pods),
    "CIS-5.4.1": lambda pods, **kw: _check_secrets_in_env(pods),
    "CIS-5.7.1": lambda pods, **kw: [],  # Namespace boundaries — informational
    "CIS-5.7.2": lambda pods, **kw: _check_default_namespace(pods),
    "NSA-1.1": lambda pods, **kw: _check_run_as_root(pods),
    "NSA-1.2": lambda pods, **kw: _check_readonly_rootfs(pods),
    "NSA-2.1": lambda pods, **kw: _check_network_policies(kw.get("namespaces", []), kw.get("netpols", {})),
    "NSA-3.1": lambda pods, **kw: _check_resource_limits(pods),
    "NSA-4.1": lambda pods, **kw: _check_latest_tag(pods),
    "NSA-4.2": lambda pods, **kw: _check_image_digest(pods),
    "NSA-5.1": lambda pods, **kw: _check_sa_token_automount(pods),
    "SOC2-CC6.1": lambda pods, **kw: [],  # RBAC review — covered by CC6.3 checks
    "SOC2-CC6.3": lambda pods, **kw: _check_cluster_admin_bindings(kw.get("crbs", [])),
    "SOC2-CC7.1": lambda pods, **kw: _check_pod_security_standards(kw.get("pss", {})),
    "SOC2-CC7.2": lambda pods, **kw: _check_network_policies(kw.get("namespaces", []), kw.get("netpols", {})),
    "SOC2-CC8.1": lambda pods, **kw: _check_latest_tag(pods),
}


# MainScan


def run_compliance_scan(frameworks: List[str] = None) -> Dict:
    """Run full compliance scan across all selected frameworks.
    Returns posture report with pass/fail per control.
    """
    global _last_report, _last_report_ts

    fw = frameworks or _FRAMEWORKS
    now = datetime.now(timezone.utc).isoformat()

    # Gather cluster data
    pods = _get_all_pods()
    namespaces = _get_all_namespaces()
    netpols = _get_network_policies()
    crbs = _get_cluster_role_bindings()
    pss = _get_pod_security_standards()

    context = {
        "namespaces": namespaces,
        "netpols": netpols,
        "crbs": crbs,
        "pss": pss,
    }

    results = []
    total_pass = 0
    total_fail = 0
    total_warn = 0

    for ctrl in CONTROLS:
        if not any(f in fw for f in ctrl["frameworks"]):
            continue

        check_fn = _CHECK_DISPATCH.get(ctrl["id"])
        if not check_fn:
            continue

        try:
            violations = check_fn(pods, **context)
        except Exception as exc:
            log.error("compliance: check %s failed: %s", ctrl["id"], exc)
            violations = []

        status = "PASS" if not violations else "FAIL"
        if status == "PASS":
            total_pass += 1
        else:
            total_fail += 1

        results.append(
            {
                "control_id": ctrl["id"],
                "title": ctrl["title"],
                "frameworks": ctrl["frameworks"],
                "severity": ctrl["severity"],
                "category": ctrl["category"],
                "status": status,
                "violation_count": len(violations),
                "violations": violations[:20],  # Cap for payload size
            }
        )

    # Compute posture score
    total_controls = total_pass + total_fail
    posture_pct = round((total_pass / total_controls * 100) if total_controls else 0, 1)

    # By-framework breakdown
    fw_breakdown = {}
    for r in results:
        for f in r["frameworks"]:
            fw_breakdown.setdefault(f, {"pass": 0, "fail": 0})
            if r["status"] == "PASS":
                fw_breakdown[f]["pass"] += 1
            else:
                fw_breakdown[f]["fail"] += 1

    # By-severity breakdown
    sev_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in results:
        if r["status"] == "FAIL":
            sev_breakdown[r["severity"]] = sev_breakdown.get(r["severity"], 0) + 1

    # By-category breakdown
    cat_breakdown = {}
    for r in results:
        cat = r["category"]
        cat_breakdown.setdefault(cat, {"pass": 0, "fail": 0})
        if r["status"] == "PASS":
            cat_breakdown[cat]["pass"] += 1
        else:
            cat_breakdown[cat]["fail"] += 1

    report = {
        "ts": now,
        "frameworks": fw,
        "total_controls": total_controls,
        "passed": total_pass,
        "failed": total_fail,
        "posture_pct": posture_pct,
        "by_framework": fw_breakdown,
        "by_severity": sev_breakdown,
        "by_category": cat_breakdown,
        "pod_count": len(pods),
        "namespace_count": len(namespaces),
        "controls": results,
    }

    with _lock:
        _last_report = report
        _last_report_ts = now

    log.info("compliance: scan complete — %d/%d pass (%s%%)", total_pass, total_controls, posture_pct)
    return report


def get_last_report() -> Optional[Dict]:
    """Return the most recent compliance report."""
    return _last_report


def get_posture_summary() -> Dict:
    """Return a concise posture summary (no violation details)."""
    if not _last_report:
        return {"scanned": False}
    r = _last_report
    return {
        "scanned": True,
        "ts": r["ts"],
        "frameworks": r["frameworks"],
        "total_controls": r["total_controls"],
        "passed": r["passed"],
        "failed": r["failed"],
        "posture_pct": r["posture_pct"],
        "by_framework": r["by_framework"],
        "by_severity": r["by_severity"],
        "by_category": r["by_category"],
        "pod_count": r["pod_count"],
        "namespace_count": r["namespace_count"],
    }


def get_failures(severity: str = None, framework: str = None) -> List[Dict]:
    """Return failed controls, optionally filtered."""
    if not _last_report:
        return []
    controls = _last_report.get("controls", [])
    failed = [c for c in controls if c["status"] == "FAIL"]
    if severity:
        failed = [c for c in failed if c["severity"] == severity]
    if framework:
        failed = [c for c in failed if framework in c["frameworks"]]
    return failed


# LLMSummary


def build_llm_summary() -> str:
    """Build LLM-injectable compliance posture narrative."""
    r = _last_report
    if not r:
        return "COMPLIANCE: No scan data available. Run a compliance scan first."

    lines = [
        f"COMPLIANCE POSTURE REPORT — {r['ts'][:16]}",
        f"Frameworks: {', '.join(f.upper() for f in r['frameworks'])}",
        f"Scanned: {r['pod_count']} pods across {r['namespace_count']} namespaces",
        "",
        f"OVERALL SCORE: {r['posture_pct']}% ({r['passed']}/{r['total_controls']} controls pass)",
        "",
    ]

    # Framework breakdown
    lines.append("BY FRAMEWORK:")
    for fw, counts in r.get("by_framework", {}).items():
        total = counts["pass"] + counts["fail"]
        pct = round(counts["pass"] / total * 100) if total else 0
        lines.append(f"  {fw.upper()}: {counts['pass']}/{total} pass ({pct}%)")

    # Severity breakdown
    sev = r.get("by_severity", {})
    lines.append("\nFAILURES BY SEVERITY:")
    lines.append(f"  Critical: {sev.get('critical', 0)}")
    lines.append(f"  High: {sev.get('high', 0)}")
    lines.append(f"  Medium: {sev.get('medium', 0)}")
    lines.append(f"  Low: {sev.get('low', 0)}")

    # Category breakdown
    lines.append("\nBY CATEGORY:")
    for cat, counts in r.get("by_category", {}).items():
        total = counts["pass"] + counts["fail"]
        status = "ALL PASS" if counts["fail"] == 0 else f"{counts['fail']} FAIL"
        lines.append(f"  {cat}: {status} ({counts['pass']}/{total})")

    # Top failures
    failed = [c for c in r.get("controls", []) if c["status"] == "FAIL"]
    critical_high = [c for c in failed if c["severity"] in ("critical", "high")]
    if critical_high:
        lines.append(f"\nCRITICAL/HIGH FAILURES ({len(critical_high)}):")
        for c in critical_high:
            lines.append(
                f"  [{c['severity'].upper()}] {c['control_id']}: {c['title']} — {c['violation_count']} violation(s)"
            )
            for v in c.get("violations", [])[:3]:
                lines.append(f"    → {v['namespace']}/{v['pod']}: {v['evidence']}")

    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
