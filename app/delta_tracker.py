"""Snapshot and diff engine for findings across agent runs.

Tracks what's new, what resolved, and how long issues have been hanging around.
"""

import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

_lock = threading.Lock()
_snapshots: Dict[str, Dict] = {}  # domain -> {ts, findings_hash -> finding}
_MAX_HISTORY = 5  # keep it small, this is all in-memory


def _hash_finding(finding: Dict) -> str:
    """Create a stable hash for a finding to track across runs."""
    # Use a subset of keys for identity
    identity_keys = [
        "namespace",
        "pod",
        "name",
        "kind",
        "pattern",
        "image",
        "reason",
        "type",
        "rule",
        "resource",
        "container",
    ]
    parts = []
    for k in identity_keys:
        v = finding.get(k, "")
        if v:
            parts.append(f"{k}={v}")
    raw = "|".join(sorted(parts))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def snapshot_and_compare(domain: str, findings: List[Dict], severity_key: str = "severity") -> Dict:
    """
    Snapshot findings for a domain and compare with previous run.

    Returns:
        {
            "domain": str,
            "ts": str,
            "total": int,
            "new": [...],       # findings not in previous snapshot
            "resolved": [...],  # findings in previous but not current
            "persisted": [...], # findings in both, with age_hours
            "unchanged": bool,  # True if findings_set is identical
            "new_count": int,
            "resolved_count": int,
            "persisted_count": int,
        }
    """
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    # Build current snapshot
    current_map: Dict[str, Dict] = {}
    for f in findings:
        h = _hash_finding(f)
        current_map[h] = {**f, "_hash": h}

    with _lock:
        prev = _snapshots.get(domain)

        if prev is None:
            # First run — everything is new
            for h, f in current_map.items():
                f["_first_seen"] = now_iso
                f["_age_hours"] = 0

            _snapshots[domain] = {
                "ts": now_iso,
                "findings": current_map,
                "history": [],
            }

            return {
                "domain": domain,
                "ts": now_iso,
                "total": len(current_map),
                "new": list(current_map.values()),
                "resolved": [],
                "persisted": [],
                "unchanged": False,
                "new_count": len(current_map),
                "resolved_count": 0,
                "persisted_count": 0,
            }

        prev_map = prev.get("findings", {})
        prev_ts = prev.get("ts", now_iso)

        new_findings = []
        resolved_findings = []
        persisted_findings = []

        # New: in current but not previous
        for h, f in current_map.items():
            if h not in prev_map:
                f["_first_seen"] = now_iso
                f["_age_hours"] = 0
                new_findings.append(f)
            else:
                # Persisted — carry forward first_seen, compute age
                first_seen = prev_map[h].get("_first_seen", prev_ts)
                f["_first_seen"] = first_seen
                try:
                    age = (now - datetime.fromisoformat(first_seen.replace("Z", "+00:00"))).total_seconds() / 3600
                except Exception:
                    age = 0
                f["_age_hours"] = round(age, 1)
                persisted_findings.append(f)

        # Resolved: in previous but not current
        for h, f in prev_map.items():
            if h not in current_map:
                f["_resolved_at"] = now_iso
                resolved_findings.append(f)

        unchanged = set(current_map.keys()) == set(prev_map.keys())

        # Update snapshot
        history = prev.get("history", [])
        history.append({"ts": prev_ts, "total": len(prev_map)})
        if len(history) > _MAX_HISTORY:
            history = history[-_MAX_HISTORY:]

        _snapshots[domain] = {
            "ts": now_iso,
            "findings": current_map,
            "history": history,
        }

    return {
        "domain": domain,
        "ts": now_iso,
        "total": len(current_map),
        "new": new_findings,
        "resolved": resolved_findings,
        "persisted": persisted_findings,
        "unchanged": unchanged,
        "new_count": len(new_findings),
        "resolved_count": len(resolved_findings),
        "persisted_count": len(persisted_findings),
    }


def get_delta(domain: str) -> Optional[Dict]:
    """Get the last delta result for a domain."""
    snap = _snapshots.get(domain)
    if not snap:
        return None
    return {
        "domain": domain,
        "ts": snap["ts"],
        "total": len(snap.get("findings", {})),
        "history": snap.get("history", []),
    }


def get_all_deltas() -> Dict[str, Dict]:
    """Get delta summaries for all tracked domains."""
    result = {}
    for domain, snap in _snapshots.items():
        result[domain] = {
            "ts": snap["ts"],
            "total": len(snap.get("findings", {})),
            "history": snap.get("history", []),
        }
    return result


def has_changed(domain: str) -> bool:
    """Check if findings changed since last snapshot."""
    snap = _snapshots.get(domain)
    return snap is None  # If no snap, treat as changed
