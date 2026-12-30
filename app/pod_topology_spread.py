"""Pod topology spread compliance analyzer.

Evaluates TopologySpreadConstraints across workloads, detects zone
imbalances, and identifies deployments that lack spread constraints.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_IMBALANCE_THRESHOLD = 0.3  # 30% skew triggers warning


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
    pods = _kube_json("get pods --all-namespaces -o json")
    nodes = _kube_json("get nodes -o json")
    deployments = _kube_json("get deployments --all-namespaces -o json")

    if not pods or not nodes:
        return {"workloads": [], "summary": {}}

    # Build node zone map
    node_zone: Dict[str, str] = {}
    for node in nodes.get("items", []):
        name = node.get("metadata", {}).get("name", "")
        labels = node.get("metadata", {}).get("labels", {})
        zone = labels.get(
            "topology.kubernetes.io/zone", labels.get("failure-domain.beta.kubernetes.io/zone", "unknown")
        )
        node_zone[name] = zone

    # Pod distribution by owner across zones
    owner_zone_dist: Dict[str, Counter] = defaultdict(Counter)
    owner_ns: Dict[str, str] = {}
    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        node_name = pod.get("spec", {}).get("nodeName", "")
        zone = node_zone.get(node_name, "unknown")
        owners = meta.get("ownerReferences", [])
        if owners:
            import re

            owner = owners[0].get("name", "")
            owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
            key = f"{ns}/{owner_clean}"
            owner_zone_dist[key][zone] += 1
            owner_ns[key] = ns

    # Analyze deployments for missing topology spread constraints
    missing_constraints = []
    has_constraints = []
    if deployments:
        for dep in deployments.get("items", []):
            meta = dep.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            template_spec = dep.get("spec", {}).get("template", {}).get("spec", {})
            tsc = template_spec.get("topologySpreadConstraints", [])
            replicas = dep.get("spec", {}).get("replicas", 1)

            if replicas >= 2 and not tsc:
                missing_constraints.append(
                    {
                        "namespace": ns,
                        "deployment": name,
                        "replicas": replicas,
                        "suggestion": "Add topologySpreadConstraints for zone resilience",
                    }
                )
            elif tsc:
                has_constraints.append(
                    {
                        "namespace": ns,
                        "deployment": name,
                        "constraints": len(tsc),
                        "topology_keys": [c.get("topologyKey", "") for c in tsc],
                    }
                )

    # Detect zone imbalances
    imbalanced = []
    for owner, zones in owner_zone_dist.items():
        total = sum(zones.values())
        if total < 2:
            continue
        zone_count = len(zones)
        if zone_count < 2:
            imbalanced.append(
                {
                    "workload": owner,
                    "namespace": owner_ns.get(owner, ""),
                    "total_pods": total,
                    "zones": dict(zones),
                    "issue": "All pods in single zone — no zone redundancy",
                    "severity": "HIGH",
                }
            )
            continue

        max_count = max(zones.values())
        min_count = min(zones.values())
        skew = (max_count - min_count) / total
        if skew > _IMBALANCE_THRESHOLD:
            imbalanced.append(
                {
                    "workload": owner,
                    "namespace": owner_ns.get(owner, ""),
                    "total_pods": total,
                    "zones": dict(zones),
                    "skew_pct": round(skew * 100, 1),
                    "issue": f"Zone skew {round(skew * 100)}% exceeds {round(_IMBALANCE_THRESHOLD * 100)}% threshold",
                    "severity": "MEDIUM",
                }
            )

    # Global zone distribution
    global_zone_dist = Counter()
    for zones in owner_zone_dist.values():
        global_zone_dist.update(zones)

    result = {
        "missing_constraints": missing_constraints[:50],
        "with_constraints": has_constraints,
        "imbalanced_workloads": imbalanced,
        "zone_distribution": dict(global_zone_dist),
        "summary": {
            "total_zones": len(global_zone_dist),
            "workloads_tracked": len(owner_zone_dist),
            "missing_spread_constraints": len(missing_constraints),
            "with_spread_constraints": len(has_constraints),
            "imbalanced_workloads": len(imbalanced),
            "single_zone_workloads": sum(1 for i in imbalanced if "single zone" in i.get("issue", "")),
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


def get_imbalanced() -> List[Dict]:
    with _lock:
        return _last.get("imbalanced_workloads", []) if _last else []
