"""Image pull analysis — latency, failure rate, registry health.

Scans pod events for image pull timings and failures, groups by
registry, and flags registries with high error rates.
"""

import json
import logging
import os
import re
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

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


def _extract_registry(image: str) -> str:
    """Extract registry hostname from image reference."""
    if "/" not in image:
        return "docker.io"
    first = image.split("/")[0]
    if "." in first or ":" in first or first == "localhost":
        return first
    return "docker.io"


def analyze() -> Dict:
    events = _kube_json("get events --all-namespaces --field-selector reason=Pulling -o json")
    failed_events = _kube_json("get events --all-namespaces --field-selector reason=Failed -o json")
    pods = _kube_json("get pods --all-namespaces -o json")

    registry_stats: Dict[str, Dict] = defaultdict(
        lambda: {"pulls": 0, "failures": 0, "images": set(), "namespaces": set()}
    )
    pull_failures = []
    images_in_use = set()

    # Analyze current pod images
    if pods:
        for pod in pods.get("items", []):
            for c in pod.get("spec", {}).get("containers", []):
                img = c.get("image", "")
                if img:
                    images_in_use.add(img)
                    reg = _extract_registry(img)
                    registry_stats[reg]["images"].add(img)
                    registry_stats[reg]["namespaces"].add(pod.get("metadata", {}).get("namespace", ""))

    # Count pull events
    if events:
        for ev in events.get("items", []):
            msg = ev.get("message", "")
            # Extract image name from "Pulling image ..."
            match = re.search(r'Pulling image "([^"]+)"', msg)
            if match:
                img = match.group(1)
                reg = _extract_registry(img)
                registry_stats[reg]["pulls"] += 1

    # Count failures
    if failed_events:
        for ev in failed_events.get("items", []):
            msg = ev.get("message", "")
            if "pull" in msg.lower() or "image" in msg.lower():
                match = re.search(r'image "([^"]+)"', msg)
                img = match.group(1) if match else "unknown"
                reg = _extract_registry(img)
                registry_stats[reg]["failures"] += 1
                pull_failures.append(
                    {
                        "namespace": ev.get("metadata", {}).get("namespace", ""),
                        "image": img,
                        "registry": reg,
                        "message": msg[:200],
                        "count": ev.get("count", 1),
                        "last_seen": ev.get("lastTimestamp", ""),
                    }
                )

    # Build summary per registry
    registries = []
    for reg, stats in registry_stats.items():
        total = stats["pulls"] + stats["failures"]
        error_rate = (stats["failures"] / total * 100) if total > 0 else 0
        registries.append(
            {
                "registry": reg,
                "total_pulls": stats["pulls"],
                "failures": stats["failures"],
                "error_rate_pct": round(error_rate, 1),
                "unique_images": len(stats["images"]),
                "namespaces": len(stats["namespaces"]),
                "health": "CRITICAL" if error_rate > 50 else ("WARNING" if error_rate > 10 else "OK"),
            }
        )

    registries.sort(key=lambda r: -r["failures"])

    result = {
        "registries": registries,
        "pull_failures": pull_failures[:50],
        "summary": {
            "total_registries": len(registries),
            "total_images": len(images_in_use),
            "unhealthy_registries": sum(1 for r in registries if r["health"] != "OK"),
            "total_failures": sum(r["failures"] for r in registries),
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


def get_failures() -> List[Dict]:
    with _lock:
        return _last.get("pull_failures", []) if _last else []
