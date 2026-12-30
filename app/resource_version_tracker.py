"""Resource version churn tracker — detect update storms.

Identifies resources being updated at abnormally high rates which
may indicate misconfigured controllers or reconciliation loops.
"""

import json
import logging
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_history: Dict[str, List[str]] = defaultdict(list)  # resource_key -> list of resourceVersions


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


def snapshot() -> Dict:
    """Take a snapshot of resource versions for comparison."""
    resources = ["configmaps", "secrets", "deployments.apps", "services", "endpoints"]
    current = {}

    for rt in resources:
        data = _kube_json(f"get {rt} --all-namespaces -o json")
        if not data:
            continue
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            key = f"{rt}/{meta.get('namespace', '')}/{meta.get('name', '')}"
            rv = meta.get("resourceVersion", "")
            current[key] = rv
            _history[key].append(rv)
            # Keep bounded
            if len(_history[key]) > 100:
                _history[key] = _history[key][-100:]

    # Detect churn: resources whose version changed many times
    churning = []
    for key, versions in _history.items():
        unique = len(set(versions))
        if unique > 5 and len(versions) > 5:
            churn_rate = unique / len(versions)
            if churn_rate > 0.8:
                parts = key.split("/", 2)
                churning.append(
                    {
                        "kind": parts[0] if len(parts) > 0 else "",
                        "namespace": parts[1] if len(parts) > 1 else "",
                        "name": parts[2] if len(parts) > 2 else "",
                        "version_changes": unique,
                        "snapshots": len(versions),
                        "churn_rate": round(churn_rate, 2),
                    }
                )

    churning.sort(key=lambda c: -c["version_changes"])

    result = {
        "snapshot_size": len(current),
        "churning_resources": churning[:30],
        "summary": {
            "tracked_resources": len(current),
            "churning_count": len(churning),
            "history_depth": len(_history),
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


def get_churning() -> List[Dict]:
    with _lock:
        return _last.get("churning_resources", []) if _last else []
