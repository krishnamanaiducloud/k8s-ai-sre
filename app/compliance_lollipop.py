"""Compliance lollipop chart — ranked security/best-practice scores.

Produces lollipop/Cleveland dot plot data ranking namespaces by
compliance score across multiple categories (RBAC, network policies,
resource limits, probes, security context).
"""

import json
import logging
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
    pods = _kube_json("get pods --all-namespaces -o json")
    netpols = _kube_json("get networkpolicies --all-namespaces -o json")
    namespaces = _kube_json("get namespaces -o json")

    if not pods:
        return {"lollipop": [], "summary": {}}

    # Per-namespace scoring
    ns_pods: Dict[str, List] = {}
    for pod in pods.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        if ns not in ns_pods:
            ns_pods[ns] = []
        ns_pods[ns].append(pod)

    # Network policies by namespace
    ns_netpol = set()
    if netpols:
        for np in netpols.get("items", []):
            ns_netpol.add(np.get("metadata", {}).get("namespace", ""))

    scores = []
    for ns, pod_list in ns_pods.items():
        total = len(pod_list)
        if total == 0:
            continue

        # 1. Resource limits score (% of containers with limits)
        containers_with_limits = 0
        total_containers = 0
        for pod in pod_list:
            for c in pod.get("spec", {}).get("containers", []):
                total_containers += 1
                if c.get("resources", {}).get("limits"):
                    containers_with_limits += 1
        limits_score = round(containers_with_limits / max(total_containers, 1) * 100, 0)

        # 2. Probes score (% with liveness + readiness)
        containers_with_probes = 0
        for pod in pod_list:
            for c in pod.get("spec", {}).get("containers", []):
                has_liveness = "livenessProbe" in c
                has_readiness = "readinessProbe" in c
                if has_liveness and has_readiness:
                    containers_with_probes += 1
        probes_score = round(containers_with_probes / max(total_containers, 1) * 100, 0)

        # 3. Security context score
        pods_with_sc = 0
        for pod in pod_list:
            has_sc = False
            if pod.get("spec", {}).get("securityContext", {}).get("runAsNonRoot"):
                has_sc = True
            for c in pod.get("spec", {}).get("containers", []):
                sc = c.get("securityContext", {})
                if sc.get("runAsNonRoot") or sc.get("readOnlyRootFilesystem"):
                    has_sc = True
            if has_sc:
                pods_with_sc += 1
        security_score = round(pods_with_sc / max(total, 1) * 100, 0)

        # 4. Network policy score
        netpol_score = 100 if ns in ns_netpol else 0

        # 5. Image hygiene (no :latest tags)
        good_images = 0
        for pod in pod_list:
            all_good = True
            for c in pod.get("spec", {}).get("containers", []):
                img = c.get("image", "")
                if ":latest" in img or ":" not in img.split("/")[-1]:
                    all_good = False
            if all_good:
                good_images += 1
        image_score = round(good_images / max(total, 1) * 100, 0)

        # Overall
        overall = round((limits_score + probes_score + security_score + netpol_score + image_score) / 5, 0)

        scores.append(
            {
                "namespace": ns,
                "overall": overall,
                "breakdown": {
                    "resource_limits": limits_score,
                    "health_probes": probes_score,
                    "security_context": security_score,
                    "network_policies": netpol_score,
                    "image_hygiene": image_score,
                },
                "pods": total,
                "color": _score_color(overall),
            }
        )

    scores.sort(key=lambda s: s["overall"])

    # Build lollipop data
    lollipop = [
        {
            "label": s["namespace"],
            "value": s["overall"],
            "breakdown": s["breakdown"],
            "color": s["color"],
            "dot_size": max(6, min(s["pods"], 20)),
        }
        for s in scores
    ]

    result = {
        "lollipop": lollipop[:30],
        "chart_config": {
            "chart_type": "lollipop",
            "orientation": "horizontal",
            "x_axis": {"label": "Compliance Score", "max": 100},
            "baseline": 60,
            "baseline_label": "Minimum Acceptable",
            "baseline_color": "#f59e0b",
            "categories": ["resource_limits", "health_probes", "security_context", "network_policies", "image_hygiene"],
            "category_colors": {
                "resource_limits": "#3b82f6",
                "health_probes": "#10b981",
                "security_context": "#8b5cf6",
                "network_policies": "#06b6d4",
                "image_hygiene": "#f59e0b",
            },
        },
        "summary": {
            "namespaces_scored": len(scores),
            "avg_score": round(sum(s["overall"] for s in scores) / max(len(scores), 1), 0),
            "below_threshold": sum(1 for s in scores if s["overall"] < 60),
            "perfect_score": sum(1 for s in scores if s["overall"] == 100),
            "weakest_category": _weakest_category(scores),
            "worst_namespace": scores[0]["namespace"] if scores else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _score_color(score: float) -> str:
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#f59e0b"
    return "#ef4444"


def _weakest_category(scores: List[Dict]) -> str:
    if not scores:
        return ""
    category_avgs = {}
    for cat in ["resource_limits", "health_probes", "security_context", "network_policies", "image_hygiene"]:
        category_avgs[cat] = sum(s["breakdown"][cat] for s in scores) / len(scores)
    return min(category_avgs, key=category_avgs.get)


def get_lollipop() -> List[Dict]:
    with _lock:
        return _last.get("lollipop", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
