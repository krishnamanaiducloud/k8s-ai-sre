"""Resource quota forecast — predict when namespaces approach limits.

Compares current usage vs hard limits on CPU, memory, pod count, and
storage to flag namespaces that are close to hitting their quotas.
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_WARN_THRESHOLD = float(os.environ.get("QUOTA_WARN_THRESHOLD", "0.80"))
_CRIT_THRESHOLD = float(os.environ.get("QUOTA_CRIT_THRESHOLD", "0.90"))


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


def _parse_quantity(v: str) -> float:
    """Parse k8s resource quantities like '500m', '2Gi', '100' into a float."""
    if not v:
        return 0.0
    v = str(v).strip()
    try:
        if v.endswith("m"):
            return float(v[:-1]) / 1000.0
        if v.endswith("Ki"):
            return float(v[:-2]) * 1024
        if v.endswith("Mi"):
            return float(v[:-2]) * 1024 * 1024
        if v.endswith("Gi"):
            return float(v[:-2]) * 1024 * 1024 * 1024
        if v.endswith("Ti"):
            return float(v[:-2]) * 1024 * 1024 * 1024 * 1024
        return float(v)
    except ValueError:
        return 0.0


def analyze() -> Dict:
    data = _kube_json("get resourcequotas --all-namespaces -o json")
    if not data:
        return {"quotas": [], "warnings": [], "summary": {"total": 0}}

    quotas = []
    warnings = []

    for item in data.get("items", []):
        meta = item.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        status = item.get("status", {})
        hard = status.get("hard", {})
        used = status.get("used", {})

        resources = []
        for key in hard:
            h = _parse_quantity(hard.get(key, "0"))
            u = _parse_quantity(used.get(key, "0"))
            pct = (u / h * 100) if h > 0 else 0.0

            severity = "OK"
            if pct >= _CRIT_THRESHOLD * 100:
                severity = "CRITICAL"
            elif pct >= _WARN_THRESHOLD * 100:
                severity = "WARNING"

            entry = {
                "resource": key,
                "hard": hard.get(key, "0"),
                "used": used.get(key, "0"),
                "percent_used": round(pct, 1),
                "severity": severity,
            }
            resources.append(entry)

            if severity != "OK":
                warnings.append(
                    {
                        "namespace": ns,
                        "quota": name,
                        "resource": key,
                        "percent_used": round(pct, 1),
                        "severity": severity,
                        "hard": hard.get(key, "0"),
                        "used": used.get(key, "0"),
                    }
                )

        quotas.append(
            {
                "namespace": ns,
                "name": name,
                "resources": resources,
            }
        )

    result = {
        "quotas": quotas,
        "warnings": sorted(warnings, key=lambda w: -w["percent_used"]),
        "summary": {
            "total_quotas": len(quotas),
            "namespaces_with_quotas": len(set(q["namespace"] for q in quotas)),
            "critical_count": sum(1 for w in warnings if w["severity"] == "CRITICAL"),
            "warning_count": sum(1 for w in warnings if w["severity"] == "WARNING"),
        },
        "thresholds": {"warn": _WARN_THRESHOLD, "critical": _CRIT_THRESHOLD},
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {"total_quotas": 0}


def get_warnings() -> List[Dict]:
    with _lock:
        return _last.get("warnings", []) if _last else []
