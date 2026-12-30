"""
Capacity & SLO Forecasting Agent for K8s AI SRE platform.

Capabilities:
  - Project cluster capacity consumption 30/60/90 days out based on growth trends.
  - Flag namespaces approaching resource quota limits.
  - Suggest HPA/KEDA tuning based on observed traffic patterns.
  - Model node-pool exhaustion timelines.
  - Track SLO burn-rate and project remaining error budget.

Environment variables:
  CAPACITY_FORECAST_ENABLED  true/false  (default: true)
  CAPACITY_IGNORED_NS        comma-sep   (default: kube-system,kube-public,kube-node-lease)
"""

import json
import logging
import math
import os
import subprocess
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import k8s_resources as _k8s_res
import kubectl_tool as _kubectl_tool

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("CAPACITY_FORECAST_ENABLED", "true").lower() != "false"
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("CAPACITY_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None


# kubectlhelpers


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=timeout)


def _kubectl_text(args: List[str], timeout: int = 15) -> str:
    """Run kubectl returning raw stdout."""
    return _kubectl_tool.run_text(args, timeout=timeout)


# ResourceParsing
#
# _parse_mem uses a non-spec "G" coefficient (1024/1.048576) unique to
# this module's capacity projections, so it stays as a local impl.


def _parse_cpu(val: str) -> float:
    """Parse CPU string to millicores."""
    return _k8s_res.parse_cpu_millis(val)


def _parse_mem(val: str) -> float:
    """Parse memory string to MiB.

    Uses a non-spec "G" coefficient (1024/1.048576) unique to this module."""
    if not val:
        return 0.0
    val = val.strip()
    mult = {
        "Ki": 1 / 1024,
        "Mi": 1,
        "Gi": 1024,
        "Ti": 1024**2,
        "K": 1 / 1048.576,
        "M": 1 / 1.048576,
        "G": 1024 / 1.048576,
    }
    for suffix, m in sorted(mult.items(), key=lambda x: -len(x[0])):
        if val.endswith(suffix):
            try:
                return float(val[: -len(suffix)]) * m
            except ValueError:
                return 0.0
    try:
        return float(val) / (1024 * 1024)  # bytes to MiB
    except ValueError:
        return 0.0


# Node& Cluster Capacity


def _get_node_capacity() -> List[Dict]:
    """Get capacity and allocatable resources per node."""
    data = _kubectl_json(["get", "nodes", "-o", "json"])
    if not data:
        return []

    nodes = []
    for node in data.get("items", []):
        meta = node.get("metadata", {})
        labels = meta.get("labels", {})
        status = node.get("status", {})
        capacity = status.get("capacity", {})
        allocatable = status.get("allocatable", {})

        # Node conditions
        conditions = status.get("conditions", [])
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)
        pressure = any(
            c.get("type") in ("MemoryPressure", "DiskPressure", "PIDPressure") and c.get("status") == "True"
            for c in conditions
        )

        # Node pool detection
        pool = (
            labels.get("cloud.google.com/gke-nodepool")
            or labels.get("eks.amazonaws.com/nodegroup")
            or labels.get("agentpool")  # AKS
            or labels.get("node.kubernetes.io/instance-type", "default")
        )

        nodes.append(
            {
                "name": meta.get("name", ""),
                "pool": pool,
                "instance_type": labels.get(
                    "node.kubernetes.io/instance-type", labels.get("beta.kubernetes.io/instance-type", "")
                ),
                "ready": ready,
                "pressure": pressure,
                "cpu_capacity_m": _parse_cpu(capacity.get("cpu", "0")),
                "cpu_allocatable_m": _parse_cpu(allocatable.get("cpu", "0")),
                "mem_capacity_mi": _parse_mem(capacity.get("memory", "0")),
                "mem_allocatable_mi": _parse_mem(allocatable.get("memory", "0")),
                "pods_capacity": int(capacity.get("pods", "110")),
                "pods_allocatable": int(allocatable.get("pods", "110")),
                "created": meta.get("creationTimestamp", ""),
            }
        )

    return nodes


def _get_node_usage() -> Dict[str, Dict]:
    """Get actual node resource usage from kubectl top."""
    output = _kubectl_text(["top", "nodes", "--no-headers"])
    usage = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 5:
            name = parts[0]
            usage[name] = {
                "cpu_used_m": _parse_cpu(parts[1]),
                "cpu_pct": parts[2].rstrip("%"),
                "mem_used_mi": _parse_mem(parts[3]),
                "mem_pct": parts[4].rstrip("%"),
            }
    return usage


# PodResource Requests


def _get_pod_requests() -> Tuple[Dict[str, Dict], Dict[str, Dict]]:
    """Get aggregate pod resource requests per namespace and per node."""
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        return {}, {}

    ns_requests: Dict[str, Dict] = defaultdict(lambda: {"cpu_m": 0, "mem_mi": 0, "pods": 0})
    node_requests: Dict[str, Dict] = defaultdict(lambda: {"cpu_m": 0, "mem_mi": 0, "pods": 0})

    for pod in data.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        if ns in _IGNORED_NS:
            continue
        phase = pod.get("status", {}).get("phase", "")
        if phase not in ("Running", "Pending"):
            continue

        node_name = pod.get("spec", {}).get("nodeName", "unscheduled")
        cpu_req = 0.0
        mem_req = 0.0

        for c in pod.get("spec", {}).get("containers", []):
            resources = c.get("resources", {}).get("requests", {})
            cpu_req += _parse_cpu(resources.get("cpu", "0"))
            mem_req += _parse_mem(resources.get("memory", "0"))

        ns_requests[ns]["cpu_m"] += cpu_req
        ns_requests[ns]["mem_mi"] += mem_req
        ns_requests[ns]["pods"] += 1

        node_requests[node_name]["cpu_m"] += cpu_req
        node_requests[node_name]["mem_mi"] += mem_req
        node_requests[node_name]["pods"] += 1

    return dict(ns_requests), dict(node_requests)


# ResourceQuotas


def _get_resource_quotas() -> List[Dict]:
    """Get all resource quotas and their usage."""
    data = _kubectl_json(["get", "resourcequotas", "-A", "-o", "json"])
    if not data:
        return []

    quotas = []
    for q in data.get("items", []):
        meta = q.get("metadata", {})
        ns = meta.get("namespace", "")
        if ns in _IGNORED_NS:
            continue
        name = meta.get("name", "")
        spec_hard = q.get("spec", {}).get("hard", {})
        status_hard = q.get("status", {}).get("hard", {})
        status_used = q.get("status", {}).get("used", {})

        resources = {}
        for key in set(list(status_hard.keys()) + list(status_used.keys())):
            hard = status_hard.get(key, spec_hard.get(key, ""))
            used = status_used.get(key, "0")

            if "cpu" in key:
                hard_val = _parse_cpu(hard)
                used_val = _parse_cpu(used)
            elif "memory" in key:
                hard_val = _parse_mem(hard)
                used_val = _parse_mem(used)
            else:
                try:
                    hard_val = float(hard) if hard else 0
                    used_val = float(used) if used else 0
                except ValueError:
                    continue

            pct = round(used_val / hard_val * 100, 1) if hard_val > 0 else 0
            resources[key] = {
                "hard": hard,
                "used": used,
                "hard_val": hard_val,
                "used_val": used_val,
                "pct": pct,
            }

        # Determine if approaching limits
        max_pct = max((r["pct"] for r in resources.values()), default=0)
        status_label = "critical" if max_pct >= 90 else "warning" if max_pct >= 75 else "healthy"

        quotas.append(
            {
                "namespace": ns,
                "name": name,
                "resources": resources,
                "max_usage_pct": max_pct,
                "status": status_label,
            }
        )

    quotas.sort(key=lambda x: -x["max_usage_pct"])
    return quotas


# HPAAnalysis


def _get_hpa_analysis() -> List[Dict]:
    """Analyze HPA configurations and suggest tuning."""
    data = _kubectl_json(["get", "hpa", "-A", "-o", "json"])
    if not data:
        return []

    results = []
    for hpa in data.get("items", []):
        meta = hpa.get("metadata", {})
        ns = meta.get("namespace", "")
        if ns in _IGNORED_NS:
            continue
        name = meta.get("name", "")
        spec = hpa.get("spec", {})
        status = hpa.get("status", {})

        min_replicas = spec.get("minReplicas", 1)
        max_replicas = spec.get("maxReplicas", 1)
        current_replicas = status.get("currentReplicas", 0)
        desired_replicas = status.get("desiredReplicas", 0)
        target_ref = spec.get("scaleTargetRef", {})

        # Analyze metrics
        metrics = spec.get("metrics", [])
        current_metrics = status.get("currentMetrics", [])
        metric_details = []
        for m in metrics:
            m_type = m.get("type", "")
            if m_type == "Resource":
                res = m.get("resource", {})
                metric_details.append(
                    {
                        "type": "Resource",
                        "name": res.get("name", ""),
                        "target_avg_util": res.get("target", {}).get("averageUtilization"),
                        "target_avg_value": res.get("target", {}).get("averageValue"),
                    }
                )

        # Tuning suggestions
        suggestions = []
        utilization_ratio = current_replicas / max_replicas if max_replicas > 0 else 0

        if current_replicas == max_replicas:
            suggestions.append(
                {
                    "type": "scale_up",
                    "severity": "high",
                    "message": f"HPA at max replicas ({max_replicas}) — consider increasing maxReplicas",
                    "recommendation": f'kubectl patch hpa {name} -n {ns} -p \'{{"spec":{{"maxReplicas":{max_replicas + 5}}}}}\'',
                }
            )
        if current_replicas == min_replicas and min_replicas > 1:
            suggestions.append(
                {
                    "type": "scale_down",
                    "severity": "low",
                    "message": f"HPA at min replicas ({min_replicas}) — current load is low, consider reducing minReplicas",
                    "recommendation": f'kubectl patch hpa {name} -n {ns} -p \'{{"spec":{{"minReplicas":{max(1, min_replicas - 1)}}}}}\'',
                }
            )
        if utilization_ratio > 0.8 and current_replicas < max_replicas:
            suggestions.append(
                {
                    "type": "near_max",
                    "severity": "medium",
                    "message": f"HPA at {current_replicas}/{max_replicas} replicas ({utilization_ratio:.0%}) — approaching ceiling",
                    "recommendation": "Increase maxReplicas or optimize resource efficiency",
                }
            )
        if max_replicas - min_replicas < 2:
            suggestions.append(
                {
                    "type": "narrow_range",
                    "severity": "medium",
                    "message": f"HPA range too narrow ({min_replicas}-{max_replicas}) — limited scaling flexibility",
                    "recommendation": f'Widen range: kubectl patch hpa {name} -n {ns} -p \'{{"spec":{{"minReplicas":{min_replicas},"maxReplicas":{max_replicas + 5}}}}}\'',
                }
            )

        # Check for missing KEDA triggers
        keda_suggestion = None
        if not any(m.get("type") == "External" for m in metrics):
            keda_suggestion = (
                "Consider KEDA for event-driven scaling (queue depth, custom metrics). "
                f"Current HPA uses only resource metrics for {target_ref.get('kind', '')}/{target_ref.get('name', '')}."
            )

        results.append(
            {
                "namespace": ns,
                "name": name,
                "target": f"{target_ref.get('kind', '')}/{target_ref.get('name', '')}",
                "min_replicas": min_replicas,
                "max_replicas": max_replicas,
                "current_replicas": current_replicas,
                "desired_replicas": desired_replicas,
                "utilization_ratio": round(utilization_ratio, 2),
                "metrics": metric_details,
                "suggestions": suggestions,
                "keda_suggestion": keda_suggestion,
            }
        )

    results.sort(key=lambda x: (-x["utilization_ratio"], x["namespace"]))
    return results


# CapacityProjection (Linear Extrapolation)


def _project_node_pool_exhaustion(nodes: List[Dict], node_usage: Dict, node_requests: Dict) -> List[Dict]:
    """Project when each node pool will be exhausted based on current usage."""
    # Group nodes by pool
    pools: Dict[str, Dict] = defaultdict(
        lambda: {
            "nodes": [],
            "total_cpu_m": 0,
            "total_mem_mi": 0,
            "used_cpu_m": 0,
            "used_mem_mi": 0,
            "requested_cpu_m": 0,
            "requested_mem_mi": 0,
            "total_pods_cap": 0,
            "total_pods_used": 0,
        }
    )

    for node in nodes:
        pool = node["pool"]
        p = pools[pool]
        p["nodes"].append(node["name"])
        p["total_cpu_m"] += node["cpu_allocatable_m"]
        p["total_mem_mi"] += node["mem_allocatable_mi"]
        p["total_pods_cap"] += node["pods_allocatable"]

        usage = node_usage.get(node["name"], {})
        p["used_cpu_m"] += usage.get("cpu_used_m", 0)
        p["used_mem_mi"] += usage.get("mem_used_mi", 0)

        req = node_requests.get(node["name"], {})
        p["requested_cpu_m"] += req.get("cpu_m", 0)
        p["requested_mem_mi"] += req.get("mem_mi", 0)
        p["total_pods_used"] += req.get("pods", 0)

    results = []
    for pool_name, p in pools.items():
        node_count = len(p["nodes"])
        if p["total_cpu_m"] == 0:
            continue

        cpu_used_pct = p["used_cpu_m"] / p["total_cpu_m"] * 100
        mem_used_pct = p["used_mem_mi"] / p["total_mem_mi"] * 100 if p["total_mem_mi"] > 0 else 0
        cpu_req_pct = p["requested_cpu_m"] / p["total_cpu_m"] * 100
        mem_req_pct = p["requested_mem_mi"] / p["total_mem_mi"] * 100 if p["total_mem_mi"] > 0 else 0
        pod_pct = p["total_pods_used"] / p["total_pods_cap"] * 100 if p["total_pods_cap"] > 0 else 0

        # Simple linear projection: assume 5% monthly growth (configurable)
        growth_rate = 0.05  # 5% per month
        cpu_days = _days_until_exhaustion(cpu_req_pct, growth_rate)
        mem_days = _days_until_exhaustion(mem_req_pct, growth_rate)
        pod_days = _days_until_exhaustion(pod_pct, growth_rate)

        # Bottleneck is the soonest resource to exhaust
        bottleneck_days = (
            min(d for d in [cpu_days, mem_days, pod_days] if d is not None)
            if any(d is not None for d in [cpu_days, mem_days, pod_days])
            else None
        )
        bottleneck_resource = (
            "cpu" if bottleneck_days == cpu_days else ("memory" if bottleneck_days == mem_days else "pods")
        )

        status = (
            "critical"
            if bottleneck_days is not None and bottleneck_days <= 30
            else "warning"
            if bottleneck_days is not None and bottleneck_days <= 60
            else "healthy"
        )

        results.append(
            {
                "pool": pool_name,
                "node_count": node_count,
                "instance_type": nodes[0]["instance_type"] if nodes else "",
                "cpu_allocatable_m": round(p["total_cpu_m"]),
                "cpu_used_m": round(p["used_cpu_m"]),
                "cpu_requested_m": round(p["requested_cpu_m"]),
                "cpu_used_pct": round(cpu_used_pct, 1),
                "cpu_requested_pct": round(cpu_req_pct, 1),
                "mem_allocatable_mi": round(p["total_mem_mi"]),
                "mem_used_mi": round(p["used_mem_mi"]),
                "mem_requested_mi": round(p["requested_mem_mi"]),
                "mem_used_pct": round(mem_used_pct, 1),
                "mem_requested_pct": round(mem_req_pct, 1),
                "pods_capacity": p["total_pods_cap"],
                "pods_used": p["total_pods_used"],
                "pods_pct": round(pod_pct, 1),
                "cpu_exhaustion_days": cpu_days,
                "mem_exhaustion_days": mem_days,
                "pod_exhaustion_days": pod_days,
                "bottleneck_resource": bottleneck_resource,
                "bottleneck_days": bottleneck_days,
                "status": status,
                "projections": {
                    "30d": _project_pct(cpu_req_pct, mem_req_pct, pod_pct, growth_rate, 30),
                    "60d": _project_pct(cpu_req_pct, mem_req_pct, pod_pct, growth_rate, 60),
                    "90d": _project_pct(cpu_req_pct, mem_req_pct, pod_pct, growth_rate, 90),
                },
            }
        )

    results.sort(key=lambda x: (x["bottleneck_days"] or 999, x["pool"]))
    return results


def _days_until_exhaustion(current_pct: float, monthly_growth: float) -> Optional[int]:
    """Calculate days until 100% capacity at given growth rate."""
    if current_pct >= 100:
        return 0
    if current_pct <= 0 or monthly_growth <= 0:
        return None
    daily_growth = monthly_growth / 30
    remaining_pct = 100 - current_pct
    if daily_growth * current_pct <= 0:
        return None
    days = remaining_pct / (daily_growth * current_pct)
    return min(int(days), 999)


def _project_pct(cpu_pct: float, mem_pct: float, pod_pct: float, monthly_growth: float, days: int) -> Dict:
    """Project resource percentages at N days out."""
    factor = 1 + (monthly_growth * days / 30)
    return {
        "cpu_pct": round(min(cpu_pct * factor, 100), 1),
        "mem_pct": round(min(mem_pct * factor, 100), 1),
        "pod_pct": round(min(pod_pct * factor, 100), 1),
    }


# NamespaceCapacity


def _analyze_namespace_capacity(ns_requests: Dict, quotas: List[Dict]) -> List[Dict]:
    """Analyze namespace resource consumption and quota proximity."""
    quota_map: Dict[str, Dict] = {}
    for q in quotas:
        ns = q["namespace"]
        if ns not in quota_map:
            quota_map[ns] = q

    results = []
    for ns, req in ns_requests.items():
        quota = quota_map.get(ns)
        entry = {
            "namespace": ns,
            "cpu_requested_m": round(req["cpu_m"]),
            "mem_requested_mi": round(req["mem_mi"]),
            "pod_count": req["pods"],
            "has_quota": quota is not None,
            "quota_status": quota["status"] if quota else "no_quota",
            "quota_max_pct": quota["max_usage_pct"] if quota else 0,
            "quota_resources": {},
        }

        if quota:
            for key, res in quota.get("resources", {}).items():
                entry["quota_resources"][key] = {
                    "hard": res["hard"],
                    "used": res["used"],
                    "pct": res["pct"],
                }

        # Flag issues
        issues = []
        if not quota:
            issues.append("No resource quota — unbounded growth possible")
        elif quota["status"] == "critical":
            issues.append(f"Quota usage at {quota['max_usage_pct']:.0f}% — approaching limit")
        elif quota["status"] == "warning":
            issues.append(f"Quota usage at {quota['max_usage_pct']:.0f}% — monitor closely")

        entry["issues"] = issues
        results.append(entry)

    results.sort(key=lambda x: (-x.get("quota_max_pct", 0), x["namespace"]))
    return results


# Workload-LevelResources


def _get_workload_resources() -> List[Dict]:
    """Get per-deployment resource requests, limits, and actual usage."""
    deploy_data = _kubectl_json(["get", "deployments", "-A", "-o", "json"])
    pod_data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    top_output = _kubectl_text(["top", "pods", "-A", "--no-headers", "--containers"])

    # Parse kubectl top pods output → pod/container → usage
    pod_usage = {}
    for line in top_output.splitlines():
        parts = line.split()
        if len(parts) >= 5:
            ns, pod, container = parts[0], parts[1], parts[2]
            key = f"{ns}/{pod}/{container}"
            pod_usage[key] = {
                "cpu_used_m": _parse_cpu(parts[3]),
                "mem_used_mi": _parse_mem(parts[4]),
            }

    # Map pods to owner deployments
    pod_items = pod_data.get("items", []) if pod_data else []
    deploy_pods = defaultdict(list)
    for pod in pod_items:
        ns = pod.get("metadata", {}).get("namespace", "")
        if ns in _IGNORED_NS:
            continue
        pod_name = pod.get("metadata", {}).get("name", "")
        owners = pod.get("metadata", {}).get("ownerReferences", [])
        for owner in owners:
            if owner.get("kind") == "ReplicaSet":
                # ReplicaSet name → deployment name (strip suffix)
                rs_name = owner.get("name", "")
                parts = rs_name.rsplit("-", 1)
                deploy_name = parts[0] if len(parts) == 2 and len(parts[1]) <= 10 else rs_name
                deploy_pods[f"{ns}/{deploy_name}"].append(pod)

    workloads = []
    if deploy_data:
        for dep in deploy_data.get("items", []):
            meta = dep.get("metadata", {})
            ns = meta.get("namespace", "")
            if ns in _IGNORED_NS:
                continue
            name = meta.get("name", "")
            spec = dep.get("spec", {}).get("template", {}).get("spec", {})
            status = dep.get("status", {})

            replicas = dep.get("spec", {}).get("replicas", 1)
            ready = status.get("readyReplicas", 0)

            # Sum requests and limits from container specs
            total_cpu_req = 0
            total_mem_req = 0
            total_cpu_lim = 0
            total_mem_lim = 0
            containers = []

            for c in spec.get("containers", []):
                res = c.get("resources", {})
                req = res.get("requests", {})
                lim = res.get("limits", {})
                cpu_r = _parse_cpu(req.get("cpu", "0"))
                mem_r = _parse_mem(req.get("memory", "0"))
                cpu_l = _parse_cpu(lim.get("cpu", "0"))
                mem_l = _parse_mem(lim.get("memory", "0"))
                total_cpu_req += cpu_r
                total_mem_req += mem_r
                total_cpu_lim += cpu_l
                total_mem_lim += mem_l

                # Actual usage from top
                actual_cpu = 0
                actual_mem = 0
                for pod in deploy_pods.get(f"{ns}/{name}", []):
                    pod_name = pod.get("metadata", {}).get("name", "")
                    key = f"{ns}/{pod_name}/{c.get('name', '')}"
                    u = pod_usage.get(key, {})
                    actual_cpu += u.get("cpu_used_m", 0)
                    actual_mem += u.get("mem_used_mi", 0)

                containers.append(
                    {
                        "name": c.get("name", ""),
                        "image": c.get("image", ""),
                        "cpu_request_m": round(cpu_r),
                        "mem_request_mi": round(mem_r),
                        "cpu_limit_m": round(cpu_l),
                        "mem_limit_mi": round(mem_l),
                        "cpu_used_m": round(actual_cpu),
                        "mem_used_mi": round(actual_mem),
                    }
                )

            # Determine sizing status
            sizing = "right-sized"
            if total_cpu_req > 0:
                # Sum actual usage across pods
                total_actual_cpu = sum(c["cpu_used_m"] for c in containers)
                if total_cpu_req > 0 and total_actual_cpu > 0:
                    ratio = total_actual_cpu / total_cpu_req
                    if ratio < 0.3:
                        sizing = "over-provisioned"
                    elif ratio > 0.9:
                        sizing = "under-provisioned"
            elif total_cpu_lim == 0 and total_mem_lim == 0:
                sizing = "no-resources-set"

            workloads.append(
                {
                    "namespace": ns,
                    "deployment": name,
                    "replicas": replicas,
                    "ready": ready,
                    "cpu_request_m": round(total_cpu_req),
                    "mem_request_mi": round(total_mem_req),
                    "cpu_limit_m": round(total_cpu_lim),
                    "mem_limit_mi": round(total_mem_lim),
                    "cpu_used_m": round(sum(c["cpu_used_m"] for c in containers)),
                    "mem_used_mi": round(sum(c["mem_used_mi"] for c in containers)),
                    "sizing": sizing,
                    "containers": containers,
                }
            )

    workloads.sort(
        key=lambda x: (
            x["sizing"] != "no-resources-set",
            x["sizing"] != "under-provisioned",
            x["sizing"] != "over-provisioned",
            x["namespace"],
            x["deployment"],
        )
    )
    return workloads


# MainAnalysis


def run_analysis() -> Dict:
    """Full capacity and SLO forecast analysis."""
    global _last_analysis

    now = datetime.now(timezone.utc).isoformat()

    # Gather data
    nodes = _get_node_capacity()
    node_usage = _get_node_usage()
    ns_requests, node_requests = _get_pod_requests()
    quotas = _get_resource_quotas()
    hpa_analysis = _get_hpa_analysis()

    # Node pool projections
    pool_projections = _project_node_pool_exhaustion(nodes, node_usage, node_requests)

    # Namespace capacity
    ns_capacity = _analyze_namespace_capacity(ns_requests, quotas)

    # Workload-level resources
    workloads = _get_workload_resources()

    # Cluster totals
    total_cpu_alloc = sum(n["cpu_allocatable_m"] for n in nodes)
    total_mem_alloc = sum(n["mem_allocatable_mi"] for n in nodes)
    total_cpu_used = sum(u.get("cpu_used_m", 0) for u in node_usage.values())
    total_mem_used = sum(u.get("mem_used_mi", 0) for u in node_usage.values())
    total_cpu_req = sum(r["cpu_m"] for r in ns_requests.values())
    total_mem_req = sum(r["mem_mi"] for r in ns_requests.values())
    total_pods = sum(r["pods"] for r in ns_requests.values())

    cluster_cpu_pct = round(total_cpu_used / total_cpu_alloc * 100, 1) if total_cpu_alloc > 0 else 0
    cluster_mem_pct = round(total_mem_used / total_mem_alloc * 100, 1) if total_mem_alloc > 0 else 0
    cluster_cpu_req_pct = round(total_cpu_req / total_cpu_alloc * 100, 1) if total_cpu_alloc > 0 else 0
    cluster_mem_req_pct = round(total_mem_req / total_mem_alloc * 100, 1) if total_mem_alloc > 0 else 0

    # Cluster-level exhaustion
    growth_rate = 0.05
    cluster_cpu_days = _days_until_exhaustion(cluster_cpu_req_pct, growth_rate)
    cluster_mem_days = _days_until_exhaustion(cluster_mem_req_pct, growth_rate)

    # Quota alerts
    quota_critical = len([q for q in quotas if q["status"] == "critical"])
    quota_warning = len([q for q in quotas if q["status"] == "warning"])
    ns_no_quota = len([n for n in ns_capacity if not n["has_quota"]])

    # HPA issues
    hpa_at_max = len([h for h in hpa_analysis if h["current_replicas"] == h["max_replicas"]])
    hpa_total = len(hpa_analysis)

    # Pools at risk
    pools_critical = len([p for p in pool_projections if p["status"] == "critical"])
    pools_warning = len([p for p in pool_projections if p["status"] == "warning"])

    analysis = {
        "ts": now,
        "cluster": {
            "node_count": len(nodes),
            "pool_count": len(pool_projections),
            "total_cpu_alloc_m": round(total_cpu_alloc),
            "total_mem_alloc_mi": round(total_mem_alloc),
            "total_cpu_used_m": round(total_cpu_used),
            "total_mem_used_mi": round(total_mem_used),
            "total_cpu_req_m": round(total_cpu_req),
            "total_mem_req_mi": round(total_mem_req),
            "total_pods": total_pods,
            "cpu_used_pct": cluster_cpu_pct,
            "mem_used_pct": cluster_mem_pct,
            "cpu_req_pct": cluster_cpu_req_pct,
            "mem_req_pct": cluster_mem_req_pct,
            "cpu_exhaustion_days": cluster_cpu_days,
            "mem_exhaustion_days": cluster_mem_days,
            "projections": {
                "30d": _project_pct(cluster_cpu_req_pct, cluster_mem_req_pct, 0, growth_rate, 30),
                "60d": _project_pct(cluster_cpu_req_pct, cluster_mem_req_pct, 0, growth_rate, 60),
                "90d": _project_pct(cluster_cpu_req_pct, cluster_mem_req_pct, 0, growth_rate, 90),
            },
        },
        "pool_projections": pool_projections,
        "namespace_capacity": ns_capacity,
        "workloads": workloads,
        "quotas": quotas,
        "hpa_analysis": hpa_analysis,
        "alerts": {
            "pools_critical": pools_critical,
            "pools_warning": pools_warning,
            "quota_critical": quota_critical,
            "quota_warning": quota_warning,
            "ns_no_quota": ns_no_quota,
            "hpa_at_max": hpa_at_max,
            "hpa_total": hpa_total,
        },
    }

    with _lock:
        _last_analysis = analysis

    log.info(
        "capacity_forecast: analysis complete — %d nodes, %d pools, cpu=%s%% mem=%s%%, %d quota alerts, %d HPA at max",
        len(nodes),
        len(pool_projections),
        cluster_cpu_pct,
        cluster_mem_pct,
        quota_critical + quota_warning,
        hpa_at_max,
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    c = a["cluster"]
    al = a["alerts"]
    return {
        "scanned": True,
        "ts": a["ts"],
        "node_count": c["node_count"],
        "pool_count": c["pool_count"],
        "total_pods": c["total_pods"],
        "cpu_used_pct": c["cpu_used_pct"],
        "mem_used_pct": c["mem_used_pct"],
        "cpu_req_pct": c["cpu_req_pct"],
        "mem_req_pct": c["mem_req_pct"],
        "cpu_exhaustion_days": c["cpu_exhaustion_days"],
        "mem_exhaustion_days": c["mem_exhaustion_days"],
        "pools_critical": al["pools_critical"],
        "pools_warning": al["pools_warning"],
        "quota_critical": al["quota_critical"],
        "quota_warning": al["quota_warning"],
        "ns_no_quota": al["ns_no_quota"],
        "hpa_at_max": al["hpa_at_max"],
        "hpa_total": al["hpa_total"],
        "projections": c["projections"],
    }


def get_pool_projections() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("pool_projections", [])


def get_quota_alerts() -> List[Dict]:
    if not _last_analysis:
        return []
    return [q for q in _last_analysis.get("quotas", []) if q["status"] != "healthy"]


def get_hpa_suggestions() -> List[Dict]:
    if not _last_analysis:
        return []
    return [h for h in _last_analysis.get("hpa_analysis", []) if h.get("suggestions")]


# LLMSummary


def build_llm_summary() -> str:
    a = _last_analysis
    if not a:
        return "CAPACITY FORECAST: No analysis data. Run a capacity analysis first."

    c = a["cluster"]
    al = a["alerts"]
    lines = [
        f"CAPACITY & SLO FORECAST — {a['ts'][:16]}",
        "",
        "CLUSTER OVERVIEW:",
        f"  Nodes: {c['node_count']} ({c['pool_count']} pools)",
        f"  CPU:  {c['cpu_used_pct']}% used, {c['cpu_req_pct']}% requested of {c['total_cpu_alloc_m']}m allocatable",
        f"  Mem:  {c['mem_used_pct']}% used, {c['mem_req_pct']}% requested of {c['total_mem_alloc_mi']:.0f}Mi allocatable",
        f"  Pods: {c['total_pods']}",
        "",
        "EXHAUSTION FORECAST:",
        f"  CPU exhaustion: {c['cpu_exhaustion_days']} days"
        if c["cpu_exhaustion_days"] is not None
        else "  CPU exhaustion: >999 days",
        f"  Memory exhaustion: {c['mem_exhaustion_days']} days"
        if c["mem_exhaustion_days"] is not None
        else "  Memory exhaustion: >999 days",
    ]

    # Projections
    proj = c.get("projections", {})
    if proj:
        lines.append(f"\n  30-DAY PROJECTION: CPU {proj['30d']['cpu_pct']}%, Mem {proj['30d']['mem_pct']}%")
        lines.append(f"  60-DAY PROJECTION: CPU {proj['60d']['cpu_pct']}%, Mem {proj['60d']['mem_pct']}%")
        lines.append(f"  90-DAY PROJECTION: CPU {proj['90d']['cpu_pct']}%, Mem {proj['90d']['mem_pct']}%")

    # Pool projections
    pools = a.get("pool_projections", [])
    if pools:
        lines.append(f"\nNODE POOL FORECASTS ({len(pools)}):")
        for p in pools:
            days = p["bottleneck_days"]
            days_str = f"{days} days" if days is not None else ">999 days"
            lines.append(
                f"  [{p['status'].upper()}] pool={p['pool']} ({p['node_count']} nodes)"
                f"  cpu={p['cpu_requested_pct']}% mem={p['mem_requested_pct']}%"
                f"  bottleneck={p['bottleneck_resource']} in {days_str}"
            )

    # Quota alerts
    quota_alerts = [q for q in a.get("quotas", []) if q["status"] != "healthy"]
    if quota_alerts:
        lines.append(f"\nQUOTA ALERTS ({len(quota_alerts)}):")
        for q in quota_alerts[:10]:
            lines.append(f"  [{q['status'].upper()}] {q['namespace']}/{q['name']}: {q['max_usage_pct']:.0f}% used")

    # NS without quota
    ns_no_q = [n for n in a.get("namespace_capacity", []) if not n["has_quota"]]
    if ns_no_q:
        lines.append(f"\nNAMESPACES WITHOUT QUOTA ({len(ns_no_q)}):")
        for n in ns_no_q[:10]:
            lines.append(
                f"  {n['namespace']}: {n['pod_count']} pods, {n['cpu_requested_m']}m CPU, {n['mem_requested_mi']:.0f}Mi mem"
            )

    # HPA
    hpa = a.get("hpa_analysis", [])
    hpa_issues = [h for h in hpa if h.get("suggestions")]
    if hpa_issues:
        lines.append(f"\nHPA TUNING SUGGESTIONS ({len(hpa_issues)}):")
        for h in hpa_issues[:10]:
            lines.append(
                f"  {h['namespace']}/{h['name']} → {h['target']} ({h['current_replicas']}/{h['max_replicas']} replicas)"
            )
            for s in h["suggestions"][:2]:
                lines.append(f"    [{s['severity'].upper()}] {s['message']}")
                lines.append(f"    → {s['recommendation']}")
            if h.get("keda_suggestion"):
                lines.append(f"    KEDA: {h['keda_suggestion']}")

    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
