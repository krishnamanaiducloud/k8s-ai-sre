"""
resource_leak_detector.py  --  Detect orphaned Kubernetes resources.

Finds leaked resources that consume cluster capacity but serve no purpose:
orphaned ReplicaSets, completed/failed Jobs not cleaned up, stale Endpoints,
unused ServiceAccounts, and abandoned Custom Resources.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def find_orphaned_replicasets(namespace: str = "") -> List[Dict]:
    """Find ReplicaSets with 0 desired replicas that aren't owned by a Deployment."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get replicasets {ns_flag} -o json")
    if not raw:
        return []

    orphans = []
    try:
        data = json.loads(raw)
        for rs in data.get("items", []):
            meta = rs.get("metadata", {})
            spec = rs.get("spec", {})
            status = rs.get("status", {})
            owners = meta.get("ownerReferences", [])

            desired = spec.get("replicas", 0)
            current = status.get("replicas", 0)

            if desired == 0 and current == 0:
                has_active_owner = False
                for owner in owners:
                    if owner.get("kind") == "Deployment":
                        has_active_owner = True
                        break

                if not has_active_owner:
                    orphans.append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "name": meta.get("name", ""),
                            "kind": "ReplicaSet",
                            "created": meta.get("creationTimestamp", ""),
                            "reason": "Zero replicas with no active Deployment owner",
                        }
                    )
    except json.JSONDecodeError:
        pass

    return orphans


def find_completed_jobs(namespace: str = "", max_age_hours: int = 72) -> List[Dict]:
    """Find completed or failed Jobs that haven't been cleaned up."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get jobs {ns_flag} -o json")
    if not raw:
        return []

    stale = []
    try:
        data = json.loads(raw)
        for job in data.get("items", []):
            meta = job.get("metadata", {})
            status = job.get("status", {})
            conditions = status.get("conditions", [])

            is_complete = any(c.get("type") == "Complete" and c.get("status") == "True" for c in conditions)
            is_failed = any(c.get("type") == "Failed" and c.get("status") == "True" for c in conditions)

            if is_complete or is_failed:
                stale.append(
                    {
                        "namespace": meta.get("namespace", ""),
                        "name": meta.get("name", ""),
                        "kind": "Job",
                        "status": "Complete" if is_complete else "Failed",
                        "completion_time": status.get("completionTime", ""),
                        "reason": "Completed/Failed Job not cleaned up — set ttlSecondsAfterFinished",
                    }
                )
    except json.JSONDecodeError:
        pass

    return stale


def find_unused_service_accounts(namespace: str = "") -> List[Dict]:
    """Find ServiceAccounts not used by any Pod."""
    ns_flag = f"-n {namespace}" if namespace else "-A"

    # Get all ServiceAccounts
    sa_raw = _run(f"kubectl get serviceaccounts {ns_flag} -o json")
    pod_raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not sa_raw:
        return []

    used_sas = set()
    try:
        pods = json.loads(pod_raw) if pod_raw else {"items": []}
        for pod in pods.get("items", []):
            ns = pod.get("metadata", {}).get("namespace", "")
            sa = pod.get("spec", {}).get("serviceAccountName", "default")
            used_sas.add(f"{ns}/{sa}")
    except json.JSONDecodeError:
        pass

    unused = []
    try:
        data = json.loads(sa_raw)
        for sa in data.get("items", []):
            meta = sa.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            key = f"{ns}/{name}"

            if name == "default":
                continue
            if ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            if key not in used_sas:
                unused.append(
                    {
                        "namespace": ns,
                        "name": name,
                        "kind": "ServiceAccount",
                        "created": meta.get("creationTimestamp", ""),
                        "reason": "ServiceAccount not referenced by any running Pod",
                    }
                )
    except json.JSONDecodeError:
        pass

    return unused


def find_stale_endpoints(namespace: str = "") -> List[Dict]:
    """Find Services with no ready endpoints (backends are down or removed)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get endpoints {ns_flag} -o json")
    if not raw:
        return []

    stale = []
    try:
        data = json.loads(raw)
        for ep in data.get("items", []):
            meta = ep.get("metadata", {})
            subsets = ep.get("subsets", [])

            ns = meta.get("namespace", "")
            name = meta.get("name", "")

            if ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            if name == "kubernetes":
                continue

            ready_count = sum(len(s.get("addresses", [])) for s in subsets)
            not_ready_count = sum(len(s.get("notReadyAddresses", [])) for s in subsets)

            if ready_count == 0 and not_ready_count == 0:
                stale.append(
                    {
                        "namespace": ns,
                        "name": name,
                        "kind": "Endpoints",
                        "reason": "Service has zero endpoints — no backend pods match the selector",
                    }
                )
    except json.JSONDecodeError:
        pass

    return stale


def find_orphaned_pvcs(namespace: str = "") -> List[Dict]:
    """Find PVCs not mounted by any Pod."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    pvc_raw = _run(f"kubectl get pvc {ns_flag} -o json")
    pod_raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not pvc_raw:
        return []

    mounted_pvcs = set()
    try:
        pods = json.loads(pod_raw) if pod_raw else {"items": []}
        for pod in pods.get("items", []):
            ns = pod.get("metadata", {}).get("namespace", "")
            for vol in pod.get("spec", {}).get("volumes", []):
                claim = vol.get("persistentVolumeClaim", {})
                if claim.get("claimName"):
                    mounted_pvcs.add(f"{ns}/{claim['claimName']}")
    except json.JSONDecodeError:
        pass

    orphans = []
    try:
        data = json.loads(pvc_raw)
        for pvc in data.get("items", []):
            meta = pvc.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            key = f"{ns}/{name}"

            if key not in mounted_pvcs:
                capacity = pvc.get("status", {}).get("capacity", {}).get("storage", "?")
                orphans.append(
                    {
                        "namespace": ns,
                        "name": name,
                        "kind": "PVC",
                        "capacity": capacity,
                        "reason": "PVC not mounted by any running Pod",
                    }
                )
    except json.JSONDecodeError:
        pass

    return orphans


def full_scan(namespace: str = "") -> Dict:
    """Run a comprehensive resource leak scan."""
    log.info("Scanning for orphaned resources%s", f" in {namespace}" if namespace else "")

    orphaned_rs = find_orphaned_replicasets(namespace)
    stale_jobs = find_completed_jobs(namespace)
    unused_sas = find_unused_service_accounts(namespace)
    stale_ep = find_stale_endpoints(namespace)
    orphaned_pvcs = find_orphaned_pvcs(namespace)

    all_leaks = orphaned_rs + stale_jobs + unused_sas + stale_ep + orphaned_pvcs

    by_kind = {}
    for leak in all_leaks:
        k = leak["kind"]
        by_kind[k] = by_kind.get(k, 0) + 1

    return {
        "total_leaks": len(all_leaks),
        "by_kind": by_kind,
        "orphaned_replicasets": orphaned_rs,
        "stale_jobs": stale_jobs,
        "unused_service_accounts": unused_sas,
        "stale_endpoints": stale_ep,
        "orphaned_pvcs": orphaned_pvcs,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable resource leak summary."""
    lines = [
        f"**Resource Leak Scan** ({report.get('scope', 'cluster')})\n",
        f"Total leaked resources: {report.get('total_leaks', 0)}\n",
    ]

    by_kind = report.get("by_kind", {})
    if by_kind:
        for kind, count in sorted(by_kind.items()):
            lines.append(f"- {kind}: {count}")
        lines.append("")

    for category, key in [
        ("Orphaned ReplicaSets", "orphaned_replicasets"),
        ("Stale Jobs", "stale_jobs"),
        ("Unused ServiceAccounts", "unused_service_accounts"),
        ("Empty Endpoints", "stale_endpoints"),
        ("Orphaned PVCs", "orphaned_pvcs"),
    ]:
        items = report.get(key, [])
        if items:
            lines.append(f"**{category} ({len(items)}):**")
            for item in items[:10]:
                lines.append(f"- {item.get('namespace', '')}/{item['name']}: {item['reason']}")
            if len(items) > 10:
                lines.append(f"  ... and {len(items) - 10} more")
            lines.append("")

    if report.get("total_leaks", 0) == 0:
        lines.append("No resource leaks detected. Cluster is clean.")

    return "\n".join(lines)
