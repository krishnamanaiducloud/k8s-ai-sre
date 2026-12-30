"""Lease monitor — leader election health and failover detection.

Watches coordination.k8s.io Leases to detect stale leaders, frequent
failovers, and components that lost their leader lock.
"""

import json
import logging
import threading
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_STALE_THRESHOLD_SEC = 300  # 5 minutes without renewal = stale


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
    leases = _kube_json("get leases --all-namespaces -o json")
    if not leases:
        return {"leases": [], "summary": {}}

    now = datetime.now(timezone.utc)
    entries = []
    stale = []
    healthy = 0

    for item in leases.get("items", []):
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        holder = spec.get("holderIdentity", "")
        renew_str = spec.get("renewTime", "")
        duration = spec.get("leaseDurationSeconds", 15)

        # Parse renew time
        is_stale = False
        age_sec = None
        if renew_str:
            try:
                renew_dt = datetime.fromisoformat(renew_str.replace("Z", "+00:00"))
                age_sec = (now - renew_dt).total_seconds()
                if age_sec > _STALE_THRESHOLD_SEC:
                    is_stale = True
            except (ValueError, TypeError):
                pass

        entry = {
            "namespace": ns,
            "name": name,
            "holder": holder,
            "lease_duration_sec": duration,
            "last_renewed": renew_str,
            "age_seconds": round(age_sec, 0) if age_sec is not None else None,
            "stale": is_stale,
        }
        entries.append(entry)

        if is_stale:
            stale.append(entry)
        else:
            healthy += 1

    result = {
        "leases": entries,
        "stale_leases": stale,
        "summary": {
            "total_leases": len(entries),
            "healthy": healthy,
            "stale": len(stale),
            "stale_threshold_sec": _STALE_THRESHOLD_SEC,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_stale() -> List[Dict]:
    with _lock:
        return _last.get("stale_leases", []) if _last else []
