"""
Resource Estimation Agent - Right-Sizing / VPA Integration.

Reads VerticalPodAutoscaler (VPA) objects from the cluster and provides
resource recommendations (CPU, memory) for containers. If right-sizing labels
are present, it will also read those for per-namespace scoping.

Capabilities:
  - Discover all VPA objects across namespaces
  - Read right-sizing namespace labels and VPA recommendations
  - Provide per-deployment/container resource recommendations
  - Compare current requests/limits vs recommended
  - Detect over-provisioned and under-provisioned containers
"""

import json
import logging
import os
import subprocess
import threading

import k8s_resources as _k8s_res
import kubectl_tool as _kubectl_tool
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    result = _kubectl_tool.run_json(args, timeout=timeout)
    if result is None:
        log.warning("vpa kubectl %s returned no data", " ".join(args[:3]))
    return result


def _parse_resource(val: str) -> str:
    """Return resource value as a human-readable string."""
    return str(val) if val else "—"


def _parse_cpu_millis(val: str) -> float:
    """Parse CPU value to millicores."""
    return _k8s_res.parse_cpu_millis(val)


def _parse_memory_mi(val: str) -> float:
    """Parse memory value to MiB."""
    return _k8s_res.parse_mem_mib(val)


def _get_vpas() -> List[Dict]:
    """Get all VerticalPodAutoscaler objects."""
    data = _kubectl_json(["get", "vpa", "-A", "-o", "json"])
    if not data:
        # Try with full resource name
        data = _kubectl_json(["get", "verticalpodautoscalers.autoscaling.k8s.io", "-A", "-o", "json"])
    return data.get("items", []) if data else []


def _get_deployments() -> List[Dict]:
    data = _kubectl_json(["get", "deployments", "-A", "-o", "json"])
    return data.get("items", []) if data else []


def _get_all_pods() -> List[Dict]:
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    return data.get("items", []) if data else []


RIGHT_SIZING_NAMESPACE_LABEL = os.environ.get("RIGHTSIZING_NAMESPACE_LABEL", "sre.ai/right-sizing-enabled")


def _get_right_sizing_labeled_namespaces() -> List[str]:
    """Find namespaces labeled for right-sizing."""
    data = _kubectl_json(["get", "namespaces", "-l", f"{RIGHT_SIZING_NAMESPACE_LABEL}=true", "-o", "json"])
    if not data:
        return []
    return [ns.get("metadata", {}).get("name", "") for ns in data.get("items", [])]


def _extract_vpa_recommendations(vpas: List[Dict]) -> List[Dict]:
    """Extract recommendations from VPA objects."""
    recs = []
    for vpa in vpas:
        meta = vpa.get("metadata", {})
        ns = meta.get("name_space", "") or meta.get("namespace", "")
        name = meta.get("name", "")
        spec = vpa.get("spec", {})
        target_ref = spec.get("targetRef", {})
        target_kind = target_ref.get("kind", "")
        target_name = target_ref.get("name", "")
        update_policy = spec.get("updatePolicy", {}).get("updateMode", "Off")

        status = vpa.get("status", {})
        reco = status.get("recommendation", {})
        container_recs = reco.get("containerRecommendations", [])

        for cr in container_recs:
            container_name = cr.get("containerName", "")
            lower = cr.get("lowerBound", {})
            target = cr.get("target", {})
            upper = cr.get("upperBound", {})
            uncapped = cr.get("uncappedTarget", {})

            recs.append(
                {
                    "namespace": ns,
                    "vpa_name": name,
                    "target_kind": target_kind,
                    "target_name": target_name,
                    "container": container_name,
                    "update_mode": update_policy,
                    "target_cpu": _parse_resource(target.get("cpu", "")),
                    "target_memory": _parse_resource(target.get("memory", "")),
                    "lower_cpu": _parse_resource(lower.get("cpu", "")),
                    "lower_memory": _parse_resource(lower.get("memory", "")),
                    "upper_cpu": _parse_resource(upper.get("cpu", "")),
                    "upper_memory": _parse_resource(upper.get("memory", "")),
                    "uncapped_cpu": _parse_resource(uncapped.get("cpu", "")),
                    "uncapped_memory": _parse_resource(uncapped.get("memory", "")),
                    "target_cpu_millis": _parse_cpu_millis(target.get("cpu", "")),
                    "target_memory_mi": _parse_memory_mi(target.get("memory", "")),
                }
            )

    return recs


def _compare_with_current(recs: List[Dict], deployments: List[Dict]) -> List[Dict]:
    """Compare VPA recommendations with current resource requests/limits."""
    # Build deployment container lookup: ns/deploy -> {container -> requests/limits}
    deploy_map: Dict[str, Dict[str, Dict]] = {}
    for dep in deployments:
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        key = f"{ns}/{name}"
        containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
        cmap = {}
        for c in containers:
            res = c.get("resources", {})
            cmap[c.get("name", "")] = {
                "requests_cpu": res.get("requests", {}).get("cpu", ""),
                "requests_memory": res.get("requests", {}).get("memory", ""),
                "limits_cpu": res.get("limits", {}).get("cpu", ""),
                "limits_memory": res.get("limits", {}).get("memory", ""),
            }
        deploy_map[key] = cmap

    enriched = []
    for rec in recs:
        key = f"{rec['namespace']}/{rec['target_name']}"
        current = deploy_map.get(key, {}).get(rec["container"], {})

        current_req_cpu = current.get("requests_cpu", "")
        current_req_mem = current.get("requests_memory", "")
        current_lim_cpu = current.get("limits_cpu", "")
        current_lim_mem = current.get("limits_memory", "")

        rec["current_requests_cpu"] = _parse_resource(current_req_cpu)
        rec["current_requests_memory"] = _parse_resource(current_req_mem)
        rec["current_limits_cpu"] = _parse_resource(current_lim_cpu)
        rec["current_limits_memory"] = _parse_resource(current_lim_mem)

        # Compute savings / deficit
        curr_cpu_m = _parse_cpu_millis(current_req_cpu)
        curr_mem_mi = _parse_memory_mi(current_req_mem)
        rec_cpu_m = rec["target_cpu_millis"]
        rec_mem_mi = rec["target_memory_mi"]

        rec["cpu_diff_millis"] = round(curr_cpu_m - rec_cpu_m, 1)
        rec["memory_diff_mi"] = round(curr_mem_mi - rec_mem_mi, 1)

        if curr_cpu_m > 0 and rec_cpu_m > 0:
            ratio = curr_cpu_m / rec_cpu_m
            if ratio > 1.5:
                rec["cpu_status"] = "over-provisioned"
            elif ratio < 0.7:
                rec["cpu_status"] = "under-provisioned"
            else:
                rec["cpu_status"] = "right-sized"
        else:
            rec["cpu_status"] = "no-data"

        if curr_mem_mi > 0 and rec_mem_mi > 0:
            ratio = curr_mem_mi / rec_mem_mi
            if ratio > 1.5:
                rec["memory_status"] = "over-provisioned"
            elif ratio < 0.7:
                rec["memory_status"] = "under-provisioned"
            else:
                rec["memory_status"] = "right-sized"
        else:
            rec["memory_status"] = "no-data"

        enriched.append(rec)

    return enriched


def run_analysis() -> Dict:
    """Full VPA/right-sizing resource estimation analysis."""
    global _last_analysis

    now = datetime.now(timezone.utc).isoformat()

    vpas = _get_vpas()
    deployments = _get_deployments()
    right_sizing_label_ns = _get_right_sizing_labeled_namespaces()

    recs = _extract_vpa_recommendations(vpas)
    enriched = _compare_with_current(recs, deployments)

    # Stats
    over_cpu = sum(1 for r in enriched if r["cpu_status"] == "over-provisioned")
    under_cpu = sum(1 for r in enriched if r["cpu_status"] == "under-provisioned")
    right_cpu = sum(1 for r in enriched if r["cpu_status"] == "right-sized")
    over_mem = sum(1 for r in enriched if r["memory_status"] == "over-provisioned")
    under_mem = sum(1 for r in enriched if r["memory_status"] == "under-provisioned")
    right_mem = sum(1 for r in enriched if r["memory_status"] == "right-sized")

    total_cpu_savings_millis = sum(
        r["cpu_diff_millis"] for r in enriched if r["cpu_status"] == "over-provisioned" and r["cpu_diff_millis"] > 0
    )
    total_mem_savings_mi = sum(
        r["memory_diff_mi"] for r in enriched if r["memory_status"] == "over-provisioned" and r["memory_diff_mi"] > 0
    )

    # Also gather current deployment resource info for deployments without VPA
    deploy_summary = []
    for dep in deployments:
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        replicas = dep.get("spec", {}).get("replicas", 0)
        containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
        for c in containers:
            res = c.get("resources", {})
            req_cpu = res.get("requests", {}).get("cpu", "")
            req_mem = res.get("requests", {}).get("memory", "")
            lim_cpu = res.get("limits", {}).get("cpu", "")
            lim_mem = res.get("limits", {}).get("memory", "")
            has_vpa = any(
                r["namespace"] == ns and r["target_name"] == name and r["container"] == c.get("name", "")
                for r in enriched
            )
            deploy_summary.append(
                {
                    "namespace": ns,
                    "deployment": name,
                    "container": c.get("name", ""),
                    "replicas": replicas,
                    "requests_cpu": _parse_resource(req_cpu),
                    "requests_memory": _parse_resource(req_mem),
                    "limits_cpu": _parse_resource(lim_cpu),
                    "limits_memory": _parse_resource(lim_mem),
                    "has_requests": bool(req_cpu or req_mem),
                    "has_limits": bool(lim_cpu or lim_mem),
                    "has_vpa": has_vpa,
                }
            )

    no_requests = sum(1 for d in deploy_summary if not d["has_requests"])
    no_limits = sum(1 for d in deploy_summary if not d["has_limits"])
    no_vpa = sum(1 for d in deploy_summary if not d["has_vpa"])

    analysis = {
        "ts": now,
        "vpa_count": len(vpas),
        "right_sizing_label_namespaces": right_sizing_label_ns,
        "right_sizing_label_ns_count": len(right_sizing_label_ns),
        "recommendations": enriched[:200],
        "recommendation_count": len(enriched),
        "deployments": deploy_summary[:200],
        "deployment_count": len(deploy_summary),
        "stats": {
            "over_provisioned_cpu": over_cpu,
            "under_provisioned_cpu": under_cpu,
            "right_sized_cpu": right_cpu,
            "over_provisioned_memory": over_mem,
            "under_provisioned_memory": under_mem,
            "right_sized_memory": right_mem,
            "total_cpu_savings_millis": round(total_cpu_savings_millis, 1),
            "total_memory_savings_mi": round(total_mem_savings_mi, 1),
            "no_requests_count": no_requests,
            "no_limits_count": no_limits,
            "no_vpa_count": no_vpa,
        },
    }

    with _lock:
        _last_analysis = analysis

    log.info(
        "vpa: analysis complete — %d VPAs, %d recommendations, %d deployments",
        len(vpas),
        len(enriched),
        len(deploy_summary),
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    with _lock:
        return _last_analysis


def get_summary() -> Dict:
    with _lock:
        if not _last_analysis:
            return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "vpa_count": a["vpa_count"],
        "right_sizing_label_ns_count": a["right_sizing_label_ns_count"],
        "recommendation_count": a["recommendation_count"],
        "deployment_count": a["deployment_count"],
        "stats": a["stats"],
    }
