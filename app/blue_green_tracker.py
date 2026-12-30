"""Blue/green and canary deployment tracker.

Detects blue/green patterns by finding paired deployments with label-based
service switching, and tracks which version is currently live.
"""

import json
import logging
import re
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

_BG_PATTERNS = re.compile(r"^(.*?)[-_]?(blue|green|canary|stable|preview|primary|secondary)$", re.IGNORECASE)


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
    deploys = _kube_json("get deployments --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")

    if not deploys:
        return {"pairs": [], "summary": {}}

    # Group deployments by potential base name
    groups: Dict[str, List[Dict]] = defaultdict(list)

    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        labels = dep.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {})

        match = _BG_PATTERNS.match(name)
        if match:
            base = match.group(1).rstrip("-_")
            variant = match.group(2).lower()
            key = f"{ns}/{base}"
            groups[key].append(
                {
                    "namespace": ns,
                    "name": name,
                    "variant": variant,
                    "replicas": dep.get("spec", {}).get("replicas", 0),
                    "available": dep.get("status", {}).get("availableReplicas", 0),
                    "image": _get_primary_image(dep),
                    "labels": labels,
                }
            )

    # Find actual pairs (blue+green, stable+canary, etc.)
    pairs = []
    for key, deps in groups.items():
        if len(deps) >= 2:
            # Determine which is active by checking service selector match
            active = None
            if services:
                for svc in services.get("items", []):
                    svc_ns = svc.get("metadata", {}).get("namespace", "")
                    selector = svc.get("spec", {}).get("selector", {})
                    for dep in deps:
                        if dep["namespace"] == svc_ns and _labels_match(selector, dep["labels"]):
                            active = dep["name"]

            pairs.append(
                {
                    "base_name": key,
                    "deployments": deps,
                    "active_deployment": active,
                    "strategy": _classify_strategy(deps),
                }
            )

    result = {
        "pairs": pairs,
        "summary": {
            "blue_green_pairs": len(pairs),
            "total_deployments_in_pairs": sum(len(p["deployments"]) for p in pairs),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _get_primary_image(dep: Dict) -> str:
    containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
    return containers[0].get("image", "") if containers else ""


def _labels_match(selector: Dict, labels: Dict) -> bool:
    if not selector:
        return False
    return all(labels.get(k) == v for k, v in selector.items())


def _classify_strategy(deps: List[Dict]) -> str:
    variants = {d["variant"] for d in deps}
    if {"blue", "green"} & variants:
        return "blue-green"
    if {"stable", "canary"} & variants:
        return "canary"
    if {"primary", "secondary"} & variants:
        return "primary-secondary"
    return "unknown"


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
