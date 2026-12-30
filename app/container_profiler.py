"""
container_profiler.py  --  Container resource right-sizing recommendations.

Compares actual CPU/memory usage (from metrics-server) against configured
requests and limits to identify over-provisioned and under-provisioned
containers. Generates right-sizing recommendations that can save costs
without sacrificing reliability.
"""

import logging
import subprocess
import json
import re
from typing import Dict, List, Optional

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _parse_cpu(val: str) -> float:
    """Parse CPU quantity to millicores (float)."""
    val = val.strip()
    if not val or val == "0":
        return 0.0
    if val.endswith("m"):
        return float(val[:-1])
    if val.endswith("n"):
        return float(val[:-1]) / 1_000_000
    try:
        return float(val) * 1000  # cores to millicores
    except ValueError:
        return 0.0


def _parse_mem(val: str) -> float:
    """Parse memory quantity to Mi (float)."""
    val = val.strip()
    if not val or val == "0":
        return 0.0
    multipliers = {
        "Ki": 1 / 1024,
        "Mi": 1,
        "Gi": 1024,
        "Ti": 1024 * 1024,
        "k": 1 / 1048.576,
        "M": 1 / 1.048576,
        "G": 1024 / 1.048576,
    }
    for suffix, mult in multipliers.items():
        if val.endswith(suffix):
            try:
                return float(val[: -len(suffix)]) * mult
            except ValueError:
                return 0.0
    try:
        return float(val) / (1024 * 1024)  # bytes to Mi
    except ValueError:
        return 0.0


def _format_cpu(millicores: float) -> str:
    if millicores < 1:
        return "0m"
    if millicores >= 1000:
        return f"{millicores / 1000:.1f}"
    return f"{int(millicores)}m"


def _format_mem(mi: float) -> str:
    if mi < 1:
        return f"{int(mi * 1024)}Ki"
    if mi >= 1024:
        return f"{mi / 1024:.1f}Gi"
    return f"{int(mi)}Mi"


def get_pod_metrics(namespace: str = "") -> List[Dict]:
    """Retrieve actual CPU/memory usage from metrics-server."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl top pods {ns_flag} --containers --no-headers")
    if not raw:
        return []

    metrics = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 5:
            ns_part = parts[0] if not namespace else namespace
            offset = 0 if namespace else 0
            metrics.append(
                {
                    "namespace": parts[0],
                    "pod": parts[1],
                    "container": parts[2],
                    "cpu_usage": parts[3],
                    "memory_usage": parts[4],
                }
            )
        elif len(parts) >= 4:
            metrics.append(
                {
                    "namespace": namespace or "",
                    "pod": parts[0],
                    "container": parts[1],
                    "cpu_usage": parts[2],
                    "memory_usage": parts[3],
                }
            )

    return metrics


def get_pod_specs(namespace: str = "") -> Dict:
    """Retrieve pod container resource specs (requests/limits)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return {}

    specs = {}
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            pod_ns = meta.get("namespace", "")
            pod_name = meta.get("name", "")
            owner_kind = ""
            owners = meta.get("ownerReferences", [])
            if owners:
                owner_kind = owners[0].get("kind", "")

            for container in pod.get("spec", {}).get("containers", []):
                c_name = container.get("name", "")
                resources = container.get("resources", {})
                requests = resources.get("requests", {})
                limits = resources.get("limits", {})

                key = f"{pod_ns}/{pod_name}/{c_name}"
                specs[key] = {
                    "namespace": pod_ns,
                    "pod": pod_name,
                    "container": c_name,
                    "owner_kind": owner_kind,
                    "cpu_request": requests.get("cpu", ""),
                    "cpu_limit": limits.get("cpu", ""),
                    "memory_request": requests.get("memory", ""),
                    "memory_limit": limits.get("memory", ""),
                }
    except json.JSONDecodeError:
        pass

    return specs


def analyze_rightsizing(namespace: str = "") -> List[Dict]:
    """Compare usage vs requests/limits and generate recommendations."""
    metrics = get_pod_metrics(namespace)
    specs = get_pod_specs(namespace)

    recommendations = []

    for m in metrics:
        key = f"{m['namespace']}/{m['pod']}/{m['container']}"
        spec = specs.get(key)
        if not spec:
            continue

        cpu_used = _parse_cpu(m["cpu_usage"])
        mem_used = _parse_mem(m["memory_usage"])
        cpu_req = _parse_cpu(spec["cpu_request"])
        cpu_lim = _parse_cpu(spec["cpu_limit"])
        mem_req = _parse_mem(spec["memory_request"])
        mem_lim = _parse_mem(spec["memory_limit"])

        rec = {
            "namespace": m["namespace"],
            "pod": m["pod"],
            "container": m["container"],
            "owner_kind": spec.get("owner_kind", ""),
            "cpu_used": _format_cpu(cpu_used),
            "cpu_request": spec["cpu_request"] or "(none)",
            "cpu_limit": spec["cpu_limit"] or "(none)",
            "mem_used": _format_mem(mem_used),
            "mem_request": spec["memory_request"] or "(none)",
            "mem_limit": spec["memory_limit"] or "(none)",
            "issues": [],
        }

        # CPU analysis
        if cpu_req > 0:
            cpu_utilization = (cpu_used / cpu_req) * 100
            if cpu_utilization < 20 and cpu_req > 50:
                rec["issues"].append(
                    {
                        "type": "cpu_over_provisioned",
                        "severity": "LOW",
                        "message": f"CPU request {spec['cpu_request']} but using only {_format_cpu(cpu_used)} ({cpu_utilization:.0f}%)",
                        "suggestion": f"Reduce CPU request to {_format_cpu(max(cpu_used * 2, 10))}",
                    }
                )
            elif cpu_utilization > 90:
                rec["issues"].append(
                    {
                        "type": "cpu_under_provisioned",
                        "severity": "HIGH",
                        "message": f"CPU at {cpu_utilization:.0f}% of request — throttling likely",
                        "suggestion": f"Increase CPU request to {_format_cpu(cpu_used * 1.5)}",
                    }
                )
        elif cpu_used > 0:
            rec["issues"].append(
                {
                    "type": "no_cpu_request",
                    "severity": "MEDIUM",
                    "message": f"No CPU request set — using {_format_cpu(cpu_used)}",
                    "suggestion": f"Set CPU request to {_format_cpu(cpu_used * 1.3)}",
                }
            )

        # Memory analysis
        if mem_req > 0:
            mem_utilization = (mem_used / mem_req) * 100
            if mem_utilization < 30 and mem_req > 64:
                rec["issues"].append(
                    {
                        "type": "memory_over_provisioned",
                        "severity": "LOW",
                        "message": f"Memory request {spec['memory_request']} but using only {_format_mem(mem_used)} ({mem_utilization:.0f}%)",
                        "suggestion": f"Reduce memory request to {_format_mem(max(mem_used * 1.5, 32))}",
                    }
                )
            elif mem_utilization > 85:
                rec["issues"].append(
                    {
                        "type": "memory_under_provisioned",
                        "severity": "HIGH",
                        "message": f"Memory at {mem_utilization:.0f}% of request — OOM risk",
                        "suggestion": f"Increase memory request/limit to {_format_mem(mem_used * 1.4)}",
                    }
                )
        elif mem_used > 0:
            rec["issues"].append(
                {
                    "type": "no_memory_request",
                    "severity": "MEDIUM",
                    "message": f"No memory request set — using {_format_mem(mem_used)}",
                    "suggestion": f"Set memory request to {_format_mem(mem_used * 1.3)}",
                }
            )

        if rec["issues"]:
            recommendations.append(rec)

    recommendations.sort(key=lambda r: len(r["issues"]), reverse=True)
    return recommendations


def full_report(namespace: str = "") -> Dict:
    """Generate a container right-sizing report."""
    log.info("Generating container profiling report")

    recs = analyze_rightsizing(namespace)

    over_provisioned = sum(1 for r in recs for i in r["issues"] if "over_provisioned" in i["type"])
    under_provisioned = sum(1 for r in recs for i in r["issues"] if "under_provisioned" in i["type"])
    missing_requests = sum(1 for r in recs for i in r["issues"] if "no_" in i["type"])

    return {
        "total_containers_analyzed": len(recs),
        "over_provisioned": over_provisioned,
        "under_provisioned": under_provisioned,
        "missing_requests": missing_requests,
        "recommendations": recs,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable right-sizing summary."""
    lines = [
        f"**Container Right-Sizing Report** ({report.get('scope', 'cluster')})\n",
        f"Containers with issues: {report.get('total_containers_analyzed', 0)}",
        f"Over-provisioned: {report.get('over_provisioned', 0)}  |  "
        f"Under-provisioned: {report.get('under_provisioned', 0)}  |  "
        f"Missing requests: {report.get('missing_requests', 0)}\n",
    ]

    for rec in report.get("recommendations", [])[:15]:
        lines.append(f"**{rec['namespace']}/{rec['pod']}** (container: `{rec['container']}`)")
        for issue in rec["issues"]:
            lines.append(f"  - [{issue['severity']}] {issue['message']}")
            lines.append(f"    Suggestion: {issue['suggestion']}")
        lines.append("")

    if not report.get("recommendations"):
        lines.append("All containers appear properly sized based on current metrics.")

    return "\n".join(lines)
