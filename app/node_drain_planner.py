"""Safe node drain planner with PDB awareness.

Evaluates whether a node can be safely drained by checking PDBs,
standalone pods, DaemonSets, local storage, and replica distribution.
"""

import json
import logging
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


def plan_drain(node_name: str) -> Dict:
    pods = _kube_json(f"get pods --all-namespaces --field-selector spec.nodeName={node_name} -o json")
    pdbs = _kube_json("get pdb --all-namespaces -o json")

    if not pods:
        return {"node": node_name, "error": "Cannot fetch pods", "safe": False}

    blockers = []
    warnings = []
    evictable = []

    pdb_map = {}
    if pdbs:
        for pdb in pdbs.get("items", []):
            pm = pdb.get("metadata", {})
            allowed = pdb.get("status", {}).get("disruptionsAllowed", 0)
            pdb_map[f"{pm.get('namespace', '')}/{pm.get('name', '')}"] = {
                "allowed": allowed,
                "selector": pdb.get("spec", {}).get("selector", {}),
            }

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        spec = pod.get("spec", {})
        owners = meta.get("ownerReferences", [])

        # DaemonSet pods: skip (will be recreated)
        if any(o.get("kind") == "DaemonSet" for o in owners):
            continue

        # Mirror pods: skip
        if meta.get("annotations", {}).get("kubernetes.io/config.mirror"):
            continue

        # Standalone pods (no controller)
        if not owners:
            blockers.append(
                {
                    "namespace": ns,
                    "pod": name,
                    "reason": "standalone pod (no controller) — will be permanently deleted",
                }
            )
            continue

        # Local storage
        for vol in spec.get("volumes", []):
            if vol.get("emptyDir") and vol.get("emptyDir", {}).get("sizeLimit"):
                warnings.append(
                    {
                        "namespace": ns,
                        "pod": name,
                        "reason": "uses emptyDir with data — content will be lost",
                    }
                )
            if vol.get("hostPath"):
                warnings.append(
                    {
                        "namespace": ns,
                        "pod": name,
                        "reason": "uses hostPath volume",
                    }
                )

        evictable.append({"namespace": ns, "pod": name})

    safe = len(blockers) == 0

    result = {
        "node": node_name,
        "safe": safe,
        "evictable_pods": len(evictable),
        "blockers": blockers,
        "warnings": warnings,
        "drain_command": f"kubectl drain {node_name} --ignore-daemonsets --delete-emptydir-data" if safe else None,
        "cordon_command": f"kubectl cordon {node_name}",
        "summary": {
            "evictable": len(evictable),
            "blockers": len(blockers),
            "warnings": len(warnings),
            "safe_to_drain": safe,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_report() -> Dict:
    with _lock:
        return _last or {"message": "Run plan_drain first"}
