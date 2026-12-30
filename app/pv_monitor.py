"""
pv_monitor.py  --  PersistentVolume and PVC usage monitoring.

Tracks PV/PVC binding state, storage capacity utilization, orphaned volumes,
and volumes approaching capacity limits. Helps prevent data-loss incidents
caused by full disks or unbound claims.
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


def _parse_storage(val: str) -> float:
    """Convert storage quantity to bytes."""
    val = val.strip()
    if not val:
        return 0.0
    multipliers = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4}
    for suffix, mult in multipliers.items():
        if val.endswith(suffix):
            try:
                return float(val[: -len(suffix)]) * mult
            except ValueError:
                return 0.0
    try:
        return float(val)
    except ValueError:
        return 0.0


def get_pvs() -> List[Dict]:
    """Retrieve all PersistentVolumes with status."""
    raw = _run("kubectl get pv -o json")
    if not raw:
        return []

    pvs = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})
            claim_ref = spec.get("claimRef", {})

            pvs.append(
                {
                    "name": meta.get("name", ""),
                    "capacity": spec.get("capacity", {}).get("storage", "0"),
                    "access_modes": spec.get("accessModes", []),
                    "reclaim_policy": spec.get("persistentVolumeReclaimPolicy", ""),
                    "storage_class": spec.get("storageClassName", ""),
                    "phase": status.get("phase", ""),
                    "claim_namespace": claim_ref.get("namespace", ""),
                    "claim_name": claim_ref.get("name", ""),
                    "volume_type": _detect_volume_type(spec),
                }
            )
    except json.JSONDecodeError:
        pass

    return pvs


def _detect_volume_type(spec: Dict) -> str:
    """Determine the volume plugin type from PV spec."""
    known_types = [
        "hostPath",
        "nfs",
        "csi",
        "awsElasticBlockStore",
        "gcePersistentDisk",
        "azureDisk",
        "azureFile",
        "cephfs",
        "iscsi",
        "local",
    ]
    for vtype in known_types:
        if vtype in spec:
            return vtype
    return "unknown"


def get_pvcs(namespace: str = "") -> List[Dict]:
    """Retrieve all PersistentVolumeClaims with status."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pvc {ns_flag} -o json")
    if not raw:
        return []

    pvcs = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})

            requested = spec.get("resources", {}).get("requests", {}).get("storage", "0")
            actual = status.get("capacity", {}).get("storage", "0")

            pvcs.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "phase": status.get("phase", ""),
                    "storage_class": spec.get("storageClassName", ""),
                    "access_modes": status.get("accessModes", spec.get("accessModes", [])),
                    "requested": requested,
                    "actual_capacity": actual,
                    "volume_name": spec.get("volumeName", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    return pvcs


def find_orphaned_pvs(pvs: List[Dict]) -> List[Dict]:
    """Identify PVs that are Released or Available with no active claim."""
    orphaned = []
    for pv in pvs:
        if pv["phase"] in ("Released", "Available") and pv.get("reclaim_policy") != "Delete":
            orphaned.append(pv)
    return orphaned


def find_pending_pvcs(pvcs: List[Dict]) -> List[Dict]:
    """Identify PVCs stuck in Pending state (not bound to any PV)."""
    return [pvc for pvc in pvcs if pvc["phase"] == "Pending"]


def find_capacity_concerns(pvcs: List[Dict]) -> List[Dict]:
    """Identify PVCs where actual capacity is near the requested capacity."""
    # Note: actual disk usage requires metrics-server or df inside the pod.
    # This checks for PVCs where the provisioned capacity equals the request
    # (no headroom for growth).
    concerns = []
    for pvc in pvcs:
        if pvc["phase"] != "Bound":
            continue
        req_bytes = _parse_storage(pvc["requested"])
        actual_bytes = _parse_storage(pvc["actual_capacity"])
        if req_bytes > 0 and actual_bytes > 0 and actual_bytes <= req_bytes:
            concerns.append(
                {
                    **pvc,
                    "note": "Provisioned capacity equals request — no room for unexpected growth.",
                }
            )
    return concerns


def get_storage_classes() -> List[Dict]:
    """Retrieve StorageClass configurations."""
    raw = _run("kubectl get storageclasses -o json")
    if not raw:
        return []

    classes = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            annotations = meta.get("annotations", {})
            is_default = annotations.get("storageclass.kubernetes.io/is-default-class") == "true"

            classes.append(
                {
                    "name": meta.get("name", ""),
                    "provisioner": item.get("provisioner", ""),
                    "reclaim_policy": item.get("reclaimPolicy", ""),
                    "volume_binding_mode": item.get("volumeBindingMode", ""),
                    "allow_expansion": item.get("allowVolumeExpansion", False),
                    "is_default": is_default,
                }
            )
    except json.JSONDecodeError:
        pass

    return classes


def full_report(namespace: str = "") -> Dict:
    """Generate a comprehensive PV/PVC health report."""
    log.info("Analyzing persistent storage health")

    pvs = get_pvs()
    pvcs = get_pvcs(namespace)
    storage_classes = get_storage_classes()

    orphaned = find_orphaned_pvs(pvs)
    pending = find_pending_pvcs(pvcs)
    capacity_concerns = find_capacity_concerns(pvcs)

    total_capacity_bytes = sum(_parse_storage(pv["capacity"]) for pv in pvs)
    total_capacity_gi = round(total_capacity_bytes / (1024**3), 1) if total_capacity_bytes else 0

    return {
        "total_pvs": len(pvs),
        "total_pvcs": len(pvcs),
        "total_storage_classes": len(storage_classes),
        "total_capacity_gi": total_capacity_gi,
        "orphaned_pvs": orphaned,
        "pending_pvcs": pending,
        "capacity_concerns": capacity_concerns,
        "pvs": pvs,
        "pvcs": pvcs,
        "storage_classes": storage_classes,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable PV/PVC summary."""
    lines = [
        f"**Persistent Storage Report** ({report.get('scope', 'cluster')})\n",
        f"PVs: {report.get('total_pvs', 0)}  |  PVCs: {report.get('total_pvcs', 0)}  |  "
        f"StorageClasses: {report.get('total_storage_classes', 0)}  |  "
        f"Total Capacity: {report.get('total_capacity_gi', 0)} Gi\n",
    ]

    orphaned = report.get("orphaned_pvs", [])
    if orphaned:
        lines.append(f"**Orphaned PVs ({len(orphaned)}):**")
        for pv in orphaned[:10]:
            lines.append(f"- {pv['name']} ({pv['capacity']}) — {pv['phase']}, reclaim: {pv['reclaim_policy']}")
        lines.append("")

    pending = report.get("pending_pvcs", [])
    if pending:
        lines.append(f"**Pending PVCs ({len(pending)}):**")
        for pvc in pending[:10]:
            lines.append(
                f"- {pvc['namespace']}/{pvc['name']} — requested {pvc['requested']}, "
                f"class: {pvc['storage_class'] or '(none)'}"
            )
        lines.append("")

    concerns = report.get("capacity_concerns", [])
    if concerns:
        lines.append(f"**Capacity Concerns ({len(concerns)}):**")
        for c in concerns[:10]:
            lines.append(
                f"- {c['namespace']}/{c['name']} — {c['actual_capacity']} provisioned = {c['requested']} requested"
            )

    if not orphaned and not pending and not concerns:
        lines.append("All persistent storage is healthy. No orphans, no pending claims, no capacity issues.")

    return "\n".join(lines)
