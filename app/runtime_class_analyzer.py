"""Container runtime class analyzer.

Audits RuntimeClass usage across the cluster, detects pods requesting
nonexistent runtime classes, and reports runtime distribution.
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
    rcs = _kube_json("get runtimeclasses -o json")
    pods = _kube_json("get pods --all-namespaces -o json")

    available_classes = {}
    if rcs:
        for rc in rcs.get("items", []):
            name = rc.get("metadata", {}).get("name", "")
            handler = rc.get("handler", "")
            overhead = rc.get("overhead", {})
            scheduling = rc.get("scheduling", {})
            available_classes[name] = {
                "name": name,
                "handler": handler,
                "overhead": overhead,
                "node_selector": scheduling.get("nodeSelector", {}),
                "tolerations": scheduling.get("tolerations", []),
            }

    runtime_usage = Counter()
    mismatches = []

    if pods:
        for pod in pods.get("items", []):
            rc_name = pod.get("spec", {}).get("runtimeClassName")
            if rc_name:
                runtime_usage[rc_name] += 1
                if rc_name not in available_classes:
                    meta = pod.get("metadata", {})
                    mismatches.append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "pod": meta.get("name", ""),
                            "requested_runtime": rc_name,
                            "available_runtimes": list(available_classes.keys()),
                        }
                    )
            else:
                runtime_usage["<default>"] += 1

    result = {
        "available_classes": list(available_classes.values()),
        "usage_distribution": dict(runtime_usage),
        "mismatches": mismatches,
        "summary": {
            "runtime_classes_defined": len(available_classes),
            "pods_using_non_default": sum(v for k, v in runtime_usage.items() if k != "<default>"),
            "mismatched_pods": len(mismatches),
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
