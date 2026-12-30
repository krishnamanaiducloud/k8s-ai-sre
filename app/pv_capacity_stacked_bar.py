"""PV capacity stacked bar chart — storage allocation visualization.

Produces stacked bar chart data showing PV/PVC capacity allocation
grouped by StorageClass or namespace with used/free breakdown.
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


def _parse_storage_gi(s: str) -> float:
    if not s:
        return 0.0
    if s.endswith("Ki"):
        return float(s[:-2]) / 1024 / 1024
    if s.endswith("Mi"):
        return float(s[:-2]) / 1024
    if s.endswith("Gi"):
        return float(s[:-2])
    if s.endswith("Ti"):
        return float(s[:-2]) * 1024
    return float(s) / (1024**3)


def analyze() -> Dict:
    pvcs = _kube_json("get pvc --all-namespaces -o json")
    pvs = _kube_json("get pv -o json")

    if not pvcs:
        return {"stacked_bar": {}, "summary": {}}

    # Group by namespace
    ns_data: Dict[str, Dict] = defaultdict(lambda: {"bound_gi": 0.0, "pending_gi": 0.0, "count": 0})
    # Group by storage class
    sc_data: Dict[str, Dict] = defaultdict(lambda: {"bound_gi": 0.0, "pending_gi": 0.0, "count": 0})

    for pvc in pvcs.get("items", []):
        meta = pvc.get("metadata", {})
        ns = meta.get("namespace", "")
        phase = pvc.get("status", {}).get("phase", "")
        sc = pvc.get("spec", {}).get("storageClassName", "default")
        capacity = pvc.get("status", {}).get("capacity", {}).get("storage", "")
        requested = pvc.get("spec", {}).get("resources", {}).get("requests", {}).get("storage", "")

        size_gi = _parse_storage_gi(capacity or requested)

        if phase == "Bound":
            ns_data[ns]["bound_gi"] += size_gi
            sc_data[sc]["bound_gi"] += size_gi
        else:
            ns_data[ns]["pending_gi"] += size_gi
            sc_data[sc]["pending_gi"] += size_gi

        ns_data[ns]["count"] += 1
        sc_data[sc]["count"] += 1

    # PV unbound capacity
    unbound_pv_gi = 0.0
    if pvs:
        for pv in pvs.get("items", []):
            if pv.get("status", {}).get("phase") in ("Available", "Released"):
                cap = pv.get("spec", {}).get("capacity", {}).get("storage", "")
                unbound_pv_gi += _parse_storage_gi(cap)

    # Build stacked bar by namespace
    ns_bars = sorted(
        [
            {
                "namespace": ns,
                "bound_gi": round(d["bound_gi"], 2),
                "pending_gi": round(d["pending_gi"], 2),
                "pvcs": d["count"],
            }
            for ns, d in ns_data.items()
        ],
        key=lambda b: -(b["bound_gi"] + b["pending_gi"]),
    )[:15]

    # Build stacked bar by storage class
    sc_bars = sorted(
        [
            {
                "storage_class": sc,
                "bound_gi": round(d["bound_gi"], 2),
                "pending_gi": round(d["pending_gi"], 2),
                "pvcs": d["count"],
            }
            for sc, d in sc_data.items()
        ],
        key=lambda b: -(b["bound_gi"] + b["pending_gi"]),
    )[:10]

    result = {
        "stacked_bar": {
            "by_namespace": {
                "data": ns_bars,
                "chart_type": "stacked_bar",
                "stacks": [
                    {"key": "bound_gi", "label": "Bound (Gi)", "color": "#22c55e"},
                    {"key": "pending_gi", "label": "Pending (Gi)", "color": "#f59e0b"},
                ],
                "x_axis": "namespace",
            },
            "by_storage_class": {
                "data": sc_bars,
                "chart_type": "stacked_bar",
                "stacks": [
                    {"key": "bound_gi", "label": "Bound (Gi)", "color": "#3b82f6"},
                    {"key": "pending_gi", "label": "Pending (Gi)", "color": "#f97316"},
                ],
                "x_axis": "storage_class",
            },
        },
        "summary": {
            "total_pvc_count": sum(d["count"] for d in ns_data.values()),
            "total_bound_gi": round(sum(d["bound_gi"] for d in ns_data.values()), 1),
            "total_pending_gi": round(sum(d["pending_gi"] for d in ns_data.values()), 1),
            "unbound_pv_gi": round(unbound_pv_gi, 1),
            "storage_classes": len(sc_data),
            "namespaces_with_pvcs": len(ns_data),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_stacked_bar() -> Dict:
    with _lock:
        return _last.get("stacked_bar", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
