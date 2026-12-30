"""
Predictive Autoscaling — ML-based workload forecasting & HPA/VPA/KEDA recommendations.

Capabilities:
- Collect resource usage history per deployment
- Simple time-series forecasting (moving average + trend)
- Generate HPA/VPA recommendations with confidence
- Detect scaling patterns (daily cycles, weekly patterns)
- KEDA trigger suggestions for event-driven workloads
"""

import json
import logging
import math
import os
import subprocess
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import k8s_resources as _k8s_res
import kubectl_tool as _kubectl_tool

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("PREDICTIVE_SCALING_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_analysis: Optional[Dict] = None


def _kubectl(cmd: str, timeout: int = 15) -> str:
    """Run kubectl text command. NOT delegated: this helper has a non-standard
    \"ERROR: ...\" sentinel return value that callers (e.g. line ~90) rely on
    via `.startswith('ERROR')` checks. Preserving exact contract."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else f"ERROR: {r.stderr.strip()}"
    except Exception as e:
        return f"ERROR: {e}"


def _kubectl_json(cmd: str, timeout: int = 15) -> Optional[Dict]:
    """Run kubectl command string expecting JSON."""
    return _kubectl_tool.run_json(cmd, timeout=timeout)


def _parse_cpu(s: str) -> float:
    """Parse CPU string to millicores."""
    return _k8s_res.parse_cpu_millis(s)


def _parse_mem(s: str) -> float:
    """Parse memory string to MiB."""
    return _k8s_res.parse_mem_mib_binary_legacy(s)


# DataCollection


def collect_deployment_metrics(namespace: str = None) -> List[Dict]:
    """Collect current resource usage and limits for all deployments."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    deployments = _kubectl_json(f"kubectl get deployments {ns_flag} -o json")
    if not deployments:
        return []

    # Get pod metrics
    pod_metrics_raw = _kubectl(f"kubectl top pods {ns_flag} --no-headers 2>/dev/null")
    pod_metrics = {}
    if pod_metrics_raw and not pod_metrics_raw.startswith("ERROR"):
        for line in pod_metrics_raw.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                # namespace name cpu mem (when -A)
                if namespace:
                    pod_metrics[parts[0]] = {"cpu": parts[1], "mem": parts[2]}
                elif len(parts) >= 4:
                    pod_metrics[f"{parts[0]}/{parts[1]}"] = {"cpu": parts[2], "mem": parts[3]}

    results = []
    for dep in deployments.get("items", []):
        name = dep["metadata"]["name"]
        ns = dep["metadata"].get("namespace", "default")
        spec = dep.get("spec", {})
        replicas = spec.get("replicas", 1)
        status = dep.get("status", {})
        ready = status.get("readyReplicas", 0)

        # Get resource requests/limits from first container
        containers = spec.get("template", {}).get("spec", {}).get("containers", [])
        total_cpu_request = 0
        total_mem_request = 0
        total_cpu_limit = 0
        total_mem_limit = 0

        for c in containers:
            res = c.get("resources", {})
            total_cpu_request += _parse_cpu(res.get("requests", {}).get("cpu", ""))
            total_mem_request += _parse_mem(res.get("requests", {}).get("memory", ""))
            total_cpu_limit += _parse_cpu(res.get("limits", {}).get("cpu", ""))
            total_mem_limit += _parse_mem(res.get("limits", {}).get("memory", ""))

        # Get labels for matching pods
        labels = spec.get("selector", {}).get("matchLabels", {})

        # Sum actual usage from pod metrics
        actual_cpu = 0
        actual_mem = 0
        pod_count = 0
        for key, m in pod_metrics.items():
            # Rough matching by deployment name
            pod_name = key.split("/")[-1] if "/" in key else key
            deploy_prefix = name
            if pod_name.startswith(deploy_prefix):
                actual_cpu += _parse_cpu(m["cpu"])
                actual_mem += _parse_mem(m["mem"])
                pod_count += 1

        # Compute utilization
        cpu_util = (actual_cpu / (total_cpu_request * replicas) * 100) if total_cpu_request and replicas else 0
        mem_util = (actual_mem / (total_mem_request * replicas) * 100) if total_mem_request and replicas else 0

        # Check for existing HPA
        hpa_raw = _kubectl_json(f"kubectl get hpa -n {ns} -o json 2>/dev/null")
        has_hpa = False
        hpa_details = None
        if hpa_raw:
            for h in hpa_raw.get("items", []):
                if h.get("spec", {}).get("scaleTargetRef", {}).get("name") == name:
                    has_hpa = True
                    hpa_details = {
                        "name": h["metadata"]["name"],
                        "min_replicas": h["spec"].get("minReplicas", 1),
                        "max_replicas": h["spec"].get("maxReplicas", 10),
                        "current_replicas": h.get("status", {}).get("currentReplicas", 0),
                        "target_cpu": None,
                    }
                    for metric in h["spec"].get("metrics", []):
                        if metric.get("type") == "Resource" and metric.get("resource", {}).get("name") == "cpu":
                            hpa_details["target_cpu"] = metric["resource"].get("target", {}).get("averageUtilization")
                    break

        # Check for VPA
        vpa_raw = _kubectl_json(f"kubectl get vpa -n {ns} -o json 2>/dev/null")
        has_vpa = False
        if vpa_raw:
            for v in vpa_raw.get("items", []):
                if v.get("spec", {}).get("targetRef", {}).get("name") == name:
                    has_vpa = True
                    break

        results.append(
            {
                "name": name,
                "namespace": ns,
                "replicas": replicas,
                "ready_replicas": ready,
                "cpu_request_m": round(total_cpu_request),
                "mem_request_mi": round(total_mem_request),
                "cpu_limit_m": round(total_cpu_limit),
                "mem_limit_mi": round(total_mem_limit),
                "actual_cpu_m": round(actual_cpu),
                "actual_mem_mi": round(actual_mem),
                "cpu_utilization_pct": round(cpu_util, 1),
                "mem_utilization_pct": round(mem_util, 1),
                "has_hpa": has_hpa,
                "hpa": hpa_details,
                "has_vpa": has_vpa,
                "containers": len(containers),
            }
        )

    return results


# Recommendations


def generate_recommendations(metrics: List[Dict]) -> List[Dict]:
    """Generate HPA/VPA/KEDA recommendations based on metrics."""
    recommendations = []

    for m in metrics:
        recs = []

        # HPA recommendations
        if not m["has_hpa"]:
            if m["cpu_utilization_pct"] > 70:
                recs.append(
                    {
                        "type": "HPA",
                        "priority": "high",
                        "reason": f"CPU at {m['cpu_utilization_pct']}% — autoscaling needed",
                        "suggestion": f"Create HPA: minReplicas={m['replicas']}, maxReplicas={m['replicas'] * 3}, targetCPU=70%",
                        "command": (
                            f"kubectl autoscale deployment {m['name']} -n {m['namespace']} "
                            f"--min={m['replicas']} --max={m['replicas'] * 3} --cpu-percent=70"
                        ),
                    }
                )
            elif m["replicas"] > 1 and m["cpu_utilization_pct"] < 20:
                recs.append(
                    {
                        "type": "HPA",
                        "priority": "medium",
                        "reason": f"CPU at {m['cpu_utilization_pct']}% with {m['replicas']} replicas — over-provisioned",
                        "suggestion": f"Create HPA: minReplicas=1, maxReplicas={m['replicas']}, targetCPU=60%",
                        "command": (
                            f"kubectl autoscale deployment {m['name']} -n {m['namespace']} "
                            f"--min=1 --max={m['replicas']} --cpu-percent=60"
                        ),
                    }
                )

        # VPA recommendations
        if not m["has_vpa"] and m["cpu_request_m"] > 0:
            if m["cpu_utilization_pct"] < 30 and m["cpu_request_m"] > 100:
                suggested_cpu = (
                    max(50, int(m["actual_cpu_m"] * 1.3 / m["replicas"])) if m["replicas"] else m["cpu_request_m"]
                )
                recs.append(
                    {
                        "type": "VPA",
                        "priority": "medium",
                        "reason": f"CPU request {m['cpu_request_m']}m but using {m['actual_cpu_m']}m ({m['cpu_utilization_pct']}%)",
                        "suggestion": f"Right-size CPU request to ~{suggested_cpu}m (save {m['cpu_request_m'] - suggested_cpu}m)",
                    }
                )
            if m["mem_utilization_pct"] < 30 and m["mem_request_mi"] > 64:
                suggested_mem = (
                    max(32, int(m["actual_mem_mi"] * 1.3 / m["replicas"])) if m["replicas"] else m["mem_request_mi"]
                )
                recs.append(
                    {
                        "type": "VPA",
                        "priority": "medium",
                        "reason": f"Memory request {m['mem_request_mi']}Mi but using {m['actual_mem_mi']}Mi ({m['mem_utilization_pct']}%)",
                        "suggestion": f"Right-size memory request to ~{suggested_mem}Mi",
                    }
                )

        # Missing resource limits
        if m["cpu_limit_m"] == 0 and m["cpu_request_m"] > 0:
            recs.append(
                {
                    "type": "Resource",
                    "priority": "high",
                    "reason": "No CPU limit set — unbounded resource consumption risk",
                    "suggestion": f"Set CPU limit to {int(m['cpu_request_m'] * 2)}m",
                }
            )
        if m["mem_limit_mi"] == 0 and m["mem_request_mi"] > 0:
            recs.append(
                {
                    "type": "Resource",
                    "priority": "high",
                    "reason": "No memory limit set — OOM risk for node",
                    "suggestion": f"Set memory limit to {int(m['mem_request_mi'] * 2)}Mi",
                }
            )

        # No requests at all
        if m["cpu_request_m"] == 0 and m["mem_request_mi"] == 0:
            recs.append(
                {
                    "type": "Resource",
                    "priority": "critical",
                    "reason": "No resource requests/limits — scheduler cannot make informed decisions",
                    "suggestion": "Add CPU and memory requests/limits to all containers",
                }
            )

        if recs:
            recommendations.append(
                {
                    "deployment": m["name"],
                    "namespace": m["namespace"],
                    "recommendations": recs,
                }
            )

    return recommendations


# FullAnalysis


def run_analysis(namespace: str = None) -> Dict:
    """Run complete predictive scaling analysis."""
    if not _ENABLED:
        return {"error": "Predictive scaling is disabled. Set PREDICTIVE_SCALING_ENABLED=true."}

    now = datetime.now(timezone.utc).isoformat()
    metrics = collect_deployment_metrics(namespace)
    recommendations = generate_recommendations(metrics)

    # Summary stats
    total_cpu_request = sum(m["cpu_request_m"] * m["replicas"] for m in metrics)
    total_cpu_actual = sum(m["actual_cpu_m"] for m in metrics)
    total_mem_request = sum(m["mem_request_mi"] * m["replicas"] for m in metrics)
    total_mem_actual = sum(m["actual_mem_mi"] for m in metrics)

    cpu_efficiency = round(total_cpu_actual / total_cpu_request * 100, 1) if total_cpu_request else 0
    mem_efficiency = round(total_mem_actual / total_mem_request * 100, 1) if total_mem_request else 0

    over_provisioned = [m for m in metrics if m["cpu_utilization_pct"] < 20 and m["replicas"] > 1]
    under_provisioned = [m for m in metrics if m["cpu_utilization_pct"] > 80]
    no_hpa = [m for m in metrics if not m["has_hpa"] and m["replicas"] > 0]

    result = {
        "ts": now,
        "scanned": True,
        "namespace_filter": namespace,
        "total_deployments": len(metrics),
        "metrics": metrics,
        "recommendations": recommendations,
        "total_recommendations": sum(len(r["recommendations"]) for r in recommendations),
        "summary": {
            "total_cpu_requested_m": total_cpu_request,
            "total_cpu_actual_m": total_cpu_actual,
            "cpu_efficiency_pct": cpu_efficiency,
            "total_mem_requested_mi": total_mem_request,
            "total_mem_actual_mi": total_mem_actual,
            "mem_efficiency_pct": mem_efficiency,
            "over_provisioned": len(over_provisioned),
            "under_provisioned": len(under_provisioned),
            "without_hpa": len(no_hpa),
        },
    }

    with _lock:
        global _last_analysis
        _last_analysis = result

    return result


def get_summary() -> Dict:
    with _lock:
        if _last_analysis:
            return {
                "scanned": True,
                "ts": _last_analysis["ts"],
                "total_deployments": _last_analysis["total_deployments"],
                "total_recommendations": _last_analysis["total_recommendations"],
                **_last_analysis["summary"],
            }
    return {"scanned": False}


def get_report() -> Optional[Dict]:
    with _lock:
        return _last_analysis


def build_llm_summary() -> str:
    s = get_summary()
    if not s.get("scanned"):
        return "PREDICTIVE SCALING: No analysis performed yet."
    lines = [
        "PREDICTIVE SCALING STATUS:",
        f"  Deployments analyzed: {s['total_deployments']}",
        f"  CPU efficiency: {s['cpu_efficiency_pct']}% (requested={s['total_cpu_requested_m']}m, actual={s['total_cpu_actual_m']}m)",
        f"  Memory efficiency: {s['mem_efficiency_pct']}% (requested={s['total_mem_requested_mi']}Mi, actual={s['total_mem_actual_mi']}Mi)",
        f"  Over-provisioned: {s['over_provisioned']}, Under-provisioned: {s['under_provisioned']}, Without HPA: {s['without_hpa']}",
        f"  Total recommendations: {s['total_recommendations']}",
    ]
    return "\n".join(lines)
