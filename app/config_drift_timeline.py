"""Config drift timeline — ConfigMap/Secret change history visualization.

Tracks resource version changes and annotations to build a timeline
of configuration changes, suitable for timeline/activity-feed rendering.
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
    configmaps = _kube_json("get configmaps --all-namespaces -o json")
    secrets = _kube_json("get secrets --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces -o json")

    timeline = []
    drift_items = []

    # ConfigMap metadata (last modified approximation from managedFields)
    for kind, data in [("ConfigMap", configmaps), ("Secret", secrets)]:
        if not data:
            continue
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            rv = meta.get("resourceVersion", "")
            created = meta.get("creationTimestamp", "")
            managed_fields = meta.get("managedFields", [])

            # Get last update time from managedFields
            last_update = created
            last_manager = ""
            for mf in managed_fields:
                t = mf.get("time", "")
                if t > last_update:
                    last_update = t
                    last_manager = mf.get("manager", "")

            # Skip system namespaces for noise reduction
            if ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            # Skip service account secrets
            if kind == "Secret" and item.get("type") == "kubernetes.io/service-account-token":
                continue

            drift_items.append(
                {
                    "kind": kind,
                    "namespace": ns,
                    "name": name,
                    "created": created,
                    "last_modified": last_update,
                    "resource_version": rv,
                    "manager": last_manager,
                    "data_keys": list((item.get("data") or {}).keys())[:5] if kind == "ConfigMap" else [],
                }
            )

    # Sort by last_modified descending
    drift_items.sort(key=lambda d: d.get("last_modified", ""), reverse=True)

    # Build timeline entries from events related to ConfigMaps/Secrets
    if events:
        for ev in events.get("items", []):
            obj = ev.get("involvedObject", {})
            if obj.get("kind") in ("ConfigMap", "Secret"):
                timeline.append(
                    {
                        "timestamp": ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", ""),
                        "kind": obj.get("kind"),
                        "namespace": ev.get("metadata", {}).get("namespace", ""),
                        "name": obj.get("name", ""),
                        "reason": ev.get("reason", ""),
                        "message": ev.get("message", "")[:200],
                        "count": ev.get("count", 1),
                    }
                )

    timeline.sort(key=lambda t: t.get("timestamp", ""), reverse=True)

    result = {
        "timeline": timeline[:100],
        "recent_changes": drift_items[:50],
        "chart_config": {
            "chart_type": "timeline",
            "colors": {"ConfigMap": "#3b82f6", "Secret": "#f59e0b"},
        },
        "summary": {
            "total_configmaps": sum(1 for d in drift_items if d["kind"] == "ConfigMap"),
            "total_secrets": sum(1 for d in drift_items if d["kind"] == "Secret"),
            "recent_events": len(timeline),
            "most_changed": drift_items[0]["name"] if drift_items else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_timeline() -> List[Dict]:
    with _lock:
        return _last.get("timeline", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
