"""Stuck finalizer detector — find resources blocked from deletion.

Scans for resources with deletionTimestamp set but still present,
indicating a finalizer is preventing garbage collection.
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
            raw = _kubectl_run(cmd, timeout=25, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    # Check multiple resource types for stuck finalizers
    resource_types = [
        "namespaces",
        "pods",
        "persistentvolumeclaims",
        "persistentvolumes",
        "services",
        "deployments.apps",
        "statefulsets.apps",
        "jobs.batch",
    ]

    stuck = []
    for rt in resource_types:
        data = _kube_json(f"get {rt} --all-namespaces -o json")
        if not data:
            continue

        for item in data.get("items", []):
            meta = item.get("metadata", {})
            deletion_ts = meta.get("deletionTimestamp")
            finalizers = meta.get("finalizers", [])

            if deletion_ts and finalizers:
                stuck.append(
                    {
                        "kind": item.get("kind", rt),
                        "namespace": meta.get("namespace", ""),
                        "name": meta.get("name", ""),
                        "finalizers": finalizers,
                        "deletion_timestamp": deletion_ts,
                        "fix_cmd": _build_fix_cmd(item.get("kind", rt), meta),
                    }
                )

    # Also check for Terminating namespaces specifically
    ns_data = _kube_json("get namespaces -o json")
    terminating_ns = []
    if ns_data:
        for ns in ns_data.get("items", []):
            if ns.get("status", {}).get("phase") == "Terminating":
                name = ns.get("metadata", {}).get("name", "")
                fins = ns.get("metadata", {}).get("finalizers", [])
                terminating_ns.append(
                    {
                        "namespace": name,
                        "finalizers": fins,
                        "conditions": ns.get("status", {}).get("conditions", []),
                    }
                )

    result = {
        "stuck_resources": stuck,
        "terminating_namespaces": terminating_ns,
        "summary": {
            "total_stuck": len(stuck),
            "terminating_namespaces": len(terminating_ns),
            "by_kind": _count_by_kind(stuck),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _build_fix_cmd(kind: str, meta: Dict) -> str:
    ns = meta.get("namespace", "")
    name = meta.get("name", "")
    ns_flag = f" -n {ns}" if ns else ""
    kind_lower = kind.lower() if kind else "resource"
    return f'kubectl patch {kind_lower} {name}{ns_flag} -p \'{{"metadata":{{"finalizers":null}}}}\' --type=merge'


def _count_by_kind(stuck: List[Dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for s in stuck:
        k = s.get("kind", "unknown")
        counts[k] = counts.get(k, 0) + 1
    return counts


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_stuck() -> List[Dict]:
    with _lock:
        return _last.get("stuck_resources", []) if _last else []
