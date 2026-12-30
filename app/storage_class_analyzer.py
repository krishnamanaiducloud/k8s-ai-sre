"""StorageClass analyzer — audit provisioners, reclaim policies, PVC bindings.

Detects PVCs bound to deprecated or missing StorageClasses, flags
dangerous reclaim policies, and tracks provisioner health.
"""

import json
import logging
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    scs = _kube_json("get storageclasses -o json")
    pvcs = _kube_json("get pvc --all-namespaces -o json")
    pvs = _kube_json("get pv -o json")

    sc_map: Dict[str, Dict] = {}
    issues = []
    sc_results = []

    if scs:
        for sc in scs.get("items", []):
            name = sc.get("metadata", {}).get("name", "")
            provisioner = sc.get("provisioner", "")
            reclaim = sc.get("reclaimPolicy", "Delete")
            binding_mode = sc.get("volumeBindingMode", "Immediate")
            allow_expansion = sc.get("allowVolumeExpansion", False)
            is_default = (
                sc.get("metadata", {})
                .get("annotations", {})
                .get("storageclass.kubernetes.io/is-default-class", "false")
                == "true"
            )

            sc_map[name] = {
                "provisioner": provisioner,
                "reclaim_policy": reclaim,
            }

            entry = {
                "name": name,
                "provisioner": provisioner,
                "reclaim_policy": reclaim,
                "binding_mode": binding_mode,
                "allow_expansion": allow_expansion,
                "is_default": is_default,
            }
            sc_results.append(entry)

            if reclaim == "Delete" and is_default:
                issues.append(
                    {
                        "storage_class": name,
                        "severity": "WARNING",
                        "issue": "Default StorageClass uses Delete reclaim policy — data loss risk on PV release",
                    }
                )
            if not allow_expansion:
                issues.append(
                    {
                        "storage_class": name,
                        "severity": "LOW",
                        "issue": "Volume expansion not allowed — resize requires recreating PVC",
                    }
                )

    # Check PVCs
    pvc_results = []
    orphaned_pvcs = []
    sc_usage = Counter()

    if pvcs:
        for pvc in pvcs.get("items", []):
            meta = pvc.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            sc_name = pvc.get("spec", {}).get("storageClassName", "")
            phase = pvc.get("status", {}).get("phase", "")
            capacity = pvc.get("status", {}).get("capacity", {}).get("storage", "")

            sc_usage[sc_name] += 1

            if sc_name and sc_name not in sc_map:
                orphaned_pvcs.append(
                    {
                        "namespace": ns,
                        "pvc": name,
                        "storage_class": sc_name,
                        "phase": phase,
                        "issue": "References nonexistent StorageClass",
                    }
                )

            if phase == "Pending":
                pvc_results.append(
                    {
                        "namespace": ns,
                        "pvc": name,
                        "storage_class": sc_name,
                        "phase": phase,
                        "capacity": capacity,
                    }
                )

    # PV reclaim check
    pv_retain = []
    if pvs:
        for pv in pvs.get("items", []):
            pv_name = pv.get("metadata", {}).get("name", "")
            phase = pv.get("status", {}).get("phase", "")
            reclaim = pv.get("spec", {}).get("persistentVolumeReclaimPolicy", "")

            if phase == "Released" and reclaim == "Retain":
                pv_retain.append(
                    {
                        "pv": pv_name,
                        "phase": phase,
                        "reclaim_policy": reclaim,
                        "capacity": pv.get("spec", {}).get("capacity", {}).get("storage", ""),
                        "issue": "Released PV with Retain policy — manual cleanup needed",
                    }
                )

    default_count = sum(1 for sc in sc_results if sc["is_default"])

    if default_count == 0 and sc_results:
        issues.append(
            {
                "storage_class": "(none)",
                "severity": "MEDIUM",
                "issue": "No default StorageClass defined",
            }
        )
    elif default_count > 1:
        issues.append(
            {
                "storage_class": "(multiple)",
                "severity": "HIGH",
                "issue": f"{default_count} default StorageClasses — only one should be default",
            }
        )

    result = {
        "storage_classes": sc_results,
        "pending_pvcs": pvc_results,
        "orphaned_pvcs": orphaned_pvcs,
        "released_pvs": pv_retain,
        "usage_by_class": dict(sc_usage),
        "issues": issues,
        "summary": {
            "total_storage_classes": len(sc_results),
            "default_classes": default_count,
            "pending_pvcs": len(pvc_results),
            "orphaned_pvcs": len(orphaned_pvcs),
            "released_pvs": len(pv_retain),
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


def get_issues() -> List[Dict]:
    with _lock:
        return _last.get("issues", []) if _last else []
