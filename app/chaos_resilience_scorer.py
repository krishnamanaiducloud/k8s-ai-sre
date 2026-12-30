"""Chaos Resilience Scorer — proactive resilience assessment.

No APM platform provides this natively:
- Scores workload resilience without running chaos experiments
- Identifies single points of failure
- Assesses redundancy, distribution, and recovery capabilities
- Recommends chaos experiments to validate assumptions
- Produces resilience heat map data
"""

import json
import logging
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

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
    pods = _kube_json("get pods --all-namespaces -o json")
    deploys = _kube_json("get deployments --all-namespaces -o json")
    nodes = _kube_json("get nodes -o json")
    pdbs = _kube_json("get pdb --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")

    if not pods or not deploys:
        return {"scores": [], "summary": {}}

    now = datetime.now(timezone.utc)

    # Build node topology
    node_zones: Dict[str, str] = {}
    if nodes:
        for node in nodes.get("items", []):
            name = node.get("metadata", {}).get("name", "")
            labels = node.get("metadata", {}).get("labels", {})
            zone = labels.get("topology.kubernetes.io/zone", "default")
            node_zones[name] = zone

    # PDB coverage
    pdb_targets: Set[str] = set()
    if pdbs:
        for pdb in pdbs.get("items", []):
            ns = pdb.get("metadata", {}).get("namespace", "")
            selector = pdb.get("spec", {}).get("selector", {}).get("matchLabels", {})
            for key, val in selector.items():
                pdb_targets.add(f"{ns}/{key}={val}")

    # Analyze each deployment
    scores = []
    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        spec = dep.get("spec", {})
        desired = spec.get("replicas", 1)
        status = dep.get("status", {})
        available = status.get("availableReplicas", 0)

        # Template for matching pods
        template_labels = spec.get("template", {}).get("metadata", {}).get("labels", {})

        # Find pods for this deployment
        dep_pods = [
            p
            for p in pods.get("items", [])
            if p.get("metadata", {}).get("namespace") == ns
            and all(p.get("metadata", {}).get("labels", {}).get(k) == v for k, v in template_labels.items())
        ]

        # === SCORING DIMENSIONS ===
        dimension_scores = {}

        # 1. Redundancy (replicas > 1)
        if desired >= 3:
            dimension_scores["redundancy"] = 100
        elif desired == 2:
            dimension_scores["redundancy"] = 60
        else:
            dimension_scores["redundancy"] = 20

        # 2. Zone distribution
        pod_zones = set(node_zones.get(p.get("spec", {}).get("nodeName", ""), "") for p in dep_pods)
        pod_zones.discard("")
        total_zones = len(set(node_zones.values()))
        if total_zones > 1 and len(pod_zones) >= 2:
            dimension_scores["zone_spread"] = min(len(pod_zones) / total_zones * 100, 100)
        elif total_zones <= 1:
            dimension_scores["zone_spread"] = 50  # Single zone cluster
        else:
            dimension_scores["zone_spread"] = 20

        # 3. PDB protection
        has_pdb = any(f"{ns}/{k}={v}" in pdb_targets for k, v in template_labels.items())
        dimension_scores["pdb_protection"] = 100 if has_pdb else 0

        # 4. Health probes
        containers = spec.get("template", {}).get("spec", {}).get("containers", [])
        probe_score = 0
        for c in containers:
            has_liveness = "livenessProbe" in c
            has_readiness = "readinessProbe" in c
            has_startup = "startupProbe" in c
            probe_score += (33 if has_liveness else 0) + (34 if has_readiness else 0) + (33 if has_startup else 0)
        dimension_scores["health_probes"] = round(probe_score / max(len(containers), 1), 0)

        # 5. Resource limits (prevents noisy neighbor)
        limit_score = 0
        for c in containers:
            limits = c.get("resources", {}).get("limits", {})
            if limits.get("cpu") and limits.get("memory"):
                limit_score += 100
            elif limits.get("memory"):
                limit_score += 60
        dimension_scores["resource_limits"] = round(limit_score / max(len(containers), 1), 0)

        # 6. Rolling update strategy
        strategy = spec.get("strategy", {}).get("type", "")
        if strategy == "RollingUpdate":
            max_unavailable = spec.get("strategy", {}).get("rollingUpdate", {}).get("maxUnavailable", "25%")
            dimension_scores["update_strategy"] = 80 if max_unavailable == "0" else 60
        else:
            dimension_scores["update_strategy"] = 30

        # 7. Recovery speed (based on restart history)
        avg_restarts = sum(
            cs.get("restartCount", 0) for p in dep_pods for cs in p.get("status", {}).get("containerStatuses", [])
        ) / max(len(dep_pods), 1)
        if avg_restarts == 0:
            dimension_scores["stability"] = 100
        elif avg_restarts < 3:
            dimension_scores["stability"] = 70
        else:
            dimension_scores["stability"] = max(0, 100 - avg_restarts * 10)

        # Overall score (weighted average)
        weights = {
            "redundancy": 0.2,
            "zone_spread": 0.15,
            "pdb_protection": 0.15,
            "health_probes": 0.15,
            "resource_limits": 0.1,
            "update_strategy": 0.1,
            "stability": 0.15,
        }
        overall = sum(dimension_scores.get(k, 0) * w for k, w in weights.items())

        # Recommended chaos experiments
        experiments = []
        if dimension_scores["redundancy"] < 60:
            experiments.append({"type": "pod-kill", "reason": "Test single-replica failure handling"})
        if dimension_scores["zone_spread"] < 50:
            experiments.append({"type": "zone-failure", "reason": "Validate cross-zone failover"})
        if dimension_scores["stability"] < 70:
            experiments.append({"type": "resource-stress", "reason": "Test behavior under CPU/memory pressure"})
        if not has_pdb:
            experiments.append({"type": "node-drain", "reason": "Test disruption without PDB protection"})

        scores.append(
            {
                "namespace": ns,
                "workload": name,
                "overall_score": round(overall, 0),
                "grade": "A" if overall >= 80 else "B" if overall >= 60 else "C" if overall >= 40 else "F",
                "dimensions": dimension_scores,
                "single_points_of_failure": [k for k, v in dimension_scores.items() if v < 30],
                "recommended_experiments": experiments[:3],
                "replicas": desired,
                "color": "#22c55e" if overall >= 80 else "#f59e0b" if overall >= 50 else "#ef4444",
            }
        )

    scores.sort(key=lambda s: s["overall_score"])

    # Cluster-wide resilience
    avg_score = sum(s["overall_score"] for s in scores) / max(len(scores), 1)

    result = {
        "scores": scores[:40],
        "cluster_resilience": {
            "overall_score": round(avg_score, 0),
            "grade": "A" if avg_score >= 80 else "B" if avg_score >= 60 else "C" if avg_score >= 40 else "F",
            "weakest_dimension": min(
                [
                    "redundancy",
                    "zone_spread",
                    "pdb_protection",
                    "health_probes",
                    "resource_limits",
                    "update_strategy",
                    "stability",
                ],
                key=lambda d: sum(s["dimensions"].get(d, 0) for s in scores) / max(len(scores), 1),
            )
            if scores
            else "",
        },
        "chart_data": {
            "chart_type": "heatmap",
            "dimensions": list(weights.keys()),
            "workloads": [s["workload"] for s in scores[:20]],
            "values": [[s["dimensions"].get(d, 0) for d in weights] for s in scores[:20]],
        },
        "summary": {
            "workloads_assessed": len(scores),
            "avg_resilience_score": round(avg_score, 0),
            "critical_spof": sum(len(s["single_points_of_failure"]) for s in scores),
            "no_pdb_count": sum(1 for s in scores if s["dimensions"].get("pdb_protection", 0) == 0),
            "single_replica": sum(1 for s in scores if s["replicas"] == 1),
            "experiments_recommended": sum(len(s["recommended_experiments"]) for s in scores),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_scores() -> List[Dict]:
    with _lock:
        return _last.get("scores", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
