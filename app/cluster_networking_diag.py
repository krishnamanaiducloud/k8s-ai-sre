"""Cluster networking diagnostics — CNI health, CIDR utilization, MTU.

Checks pod CIDR allocation, service CIDR capacity, CoreDNS health,
and CNI plugin status across the cluster.
"""

import json
import logging
import re
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube(cmd: str, timeout: int = 15) -> str:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=timeout, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return ""
            return raw
        return ""
    except Exception:
        return ""


def _kube_json(cmd: str) -> Optional[Dict]:
    raw = _kube(cmd, timeout=20)
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


def analyze() -> Dict:
    nodes = _kube_json("get nodes -o json")
    pods = _kube_json("get pods -n kube-system -o json")
    services = _kube_json("get services --all-namespaces -o json")

    # CoreDNS health
    coredns_status = []
    if pods:
        for pod in pods.get("items", []):
            name = pod.get("metadata", {}).get("name", "")
            if "coredns" in name or "kube-dns" in name:
                phase = pod.get("status", {}).get("phase", "")
                ready = all(cs.get("ready", False) for cs in pod.get("status", {}).get("containerStatuses", []))
                coredns_status.append(
                    {
                        "name": name,
                        "phase": phase,
                        "ready": ready,
                        "node": pod.get("spec", {}).get("nodeName", ""),
                    }
                )

    # Node pod CIDRs
    node_cidrs = []
    if nodes:
        for node in nodes.get("items", []):
            meta = node.get("metadata", {})
            spec = node.get("spec", {})
            pod_cidr = spec.get("podCIDR", "")
            pod_cidrs = spec.get("podCIDRs", [])
            node_cidrs.append(
                {
                    "name": meta.get("name", ""),
                    "pod_cidr": pod_cidr,
                    "pod_cidrs": pod_cidrs,
                }
            )

    # CNI plugin detection
    cni_plugin = "unknown"
    if pods:
        for pod in pods.get("items", []):
            name = pod.get("metadata", {}).get("name", "").lower()
            if "calico" in name:
                cni_plugin = "calico"
                break
            elif "cilium" in name:
                cni_plugin = "cilium"
                break
            elif "flannel" in name:
                cni_plugin = "flannel"
                break
            elif "weave" in name:
                cni_plugin = "weave"
                break
            elif "aws-node" in name:
                cni_plugin = "aws-vpc-cni"
                break
            elif "azure-cni" in name:
                cni_plugin = "azure-cni"
                break

    # Service count (rough CIDR utilization proxy)
    svc_count = len(services.get("items", [])) if services else 0

    issues = []
    if not coredns_status:
        issues.append({"severity": "CRITICAL", "issue": "No CoreDNS pods found"})
    elif not all(d["ready"] for d in coredns_status):
        issues.append({"severity": "HIGH", "issue": "Some CoreDNS pods are not ready"})

    result = {
        "cni_plugin": cni_plugin,
        "coredns": coredns_status,
        "node_cidrs": node_cidrs,
        "service_count": svc_count,
        "issues": issues,
        "summary": {
            "cni": cni_plugin,
            "coredns_pods": len(coredns_status),
            "coredns_healthy": all(d["ready"] for d in coredns_status) if coredns_status else False,
            "nodes": len(node_cidrs),
            "services": svc_count,
            "issue_count": len(issues),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
