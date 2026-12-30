"""
sidecar_analyzer.py  --  Sidecar container resource overhead analysis.

Identifies sidecar containers (istio-proxy, envoy, fluentd, datadog-agent,
etc.) and quantifies their resource overhead per namespace. Helps teams
understand the hidden cost of sidecars and optimize their resource requests.
"""

import logging
import subprocess
import json
from typing import Dict, List
from collections import defaultdict

log = logging.getLogger(__name__)

_KNOWN_SIDECARS = {
    "istio-proxy",
    "envoy",
    "envoy-sidecar",
    "fluentd",
    "fluent-bit",
    "filebeat",
    "promtail",
    "datadog-agent",
    "datadog",
    "dd-agent",
    "vault-agent",
    "vault-agent-init",
    "linkerd-proxy",
    "linkerd-init",
    "aws-xray-daemon",
    "otel-collector",
    "cloudsql-proxy",
    "cloud-sql-proxy",
}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _parse_cpu_mc(val: str) -> float:
    val = val.strip()
    if not val:
        return 0.0
    if val.endswith("m"):
        return float(val[:-1])
    if val.endswith("n"):
        return float(val[:-1]) / 1_000_000
    try:
        return float(val) * 1000
    except ValueError:
        return 0.0


def _parse_mem_mi(val: str) -> float:
    val = val.strip()
    if not val:
        return 0.0
    multipliers = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024}
    for suffix, mult in multipliers.items():
        if val.endswith(suffix):
            try:
                return float(val[: -len(suffix)]) * mult
            except ValueError:
                return 0.0
    try:
        return float(val) / (1024 * 1024)
    except ValueError:
        return 0.0


def _is_sidecar(container_name: str, image: str) -> bool:
    """Heuristic: is this container likely a sidecar?"""
    name_lower = container_name.lower()
    if name_lower in _KNOWN_SIDECARS:
        return True
    for known in _KNOWN_SIDECARS:
        if known in name_lower:
            return True
    # Check image name
    image_lower = image.lower()
    for known in _KNOWN_SIDECARS:
        if known.replace("-", "") in image_lower.replace("-", ""):
            return True
    return False


def scan_sidecars(namespace: str = "") -> List[Dict]:
    """Scan all pods for sidecar containers and their resource impact."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    sidecars = []
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            spec = pod.get("spec", {})
            containers = spec.get("containers", [])

            if len(containers) < 2:
                continue  # no sidecars possible with single container

            pod_ns = meta.get("namespace", "")
            pod_name = meta.get("name", "")

            for container in containers:
                c_name = container.get("name", "")
                image = container.get("image", "")

                if _is_sidecar(c_name, image):
                    resources = container.get("resources", {})
                    requests = resources.get("requests", {})
                    limits = resources.get("limits", {})

                    sidecars.append(
                        {
                            "namespace": pod_ns,
                            "pod": pod_name,
                            "container": c_name,
                            "image": image.split("/")[-1] if "/" in image else image,
                            "cpu_request_mc": _parse_cpu_mc(requests.get("cpu", "0")),
                            "memory_request_mi": _parse_mem_mi(requests.get("memory", "0")),
                            "cpu_limit_mc": _parse_cpu_mc(limits.get("cpu", "0")),
                            "memory_limit_mi": _parse_mem_mi(limits.get("memory", "0")),
                        }
                    )
    except json.JSONDecodeError:
        pass

    return sidecars


def aggregate_by_type(sidecars: List[Dict]) -> Dict:
    """Aggregate sidecar overhead by container type."""
    by_type = defaultdict(
        lambda: {
            "count": 0,
            "total_cpu_request_mc": 0.0,
            "total_memory_request_mi": 0.0,
            "namespaces": set(),
        }
    )

    for sc in sidecars:
        key = sc["container"]
        by_type[key]["count"] += 1
        by_type[key]["total_cpu_request_mc"] += sc["cpu_request_mc"]
        by_type[key]["total_memory_request_mi"] += sc["memory_request_mi"]
        by_type[key]["namespaces"].add(sc["namespace"])

    result = {}
    for name, data in by_type.items():
        result[name] = {
            "count": data["count"],
            "total_cpu_request_mc": round(data["total_cpu_request_mc"], 1),
            "total_memory_request_mi": round(data["total_memory_request_mi"], 1),
            "avg_cpu_mc": round(data["total_cpu_request_mc"] / data["count"], 1) if data["count"] else 0,
            "avg_memory_mi": round(data["total_memory_request_mi"] / data["count"], 1) if data["count"] else 0,
            "namespaces": sorted(data["namespaces"]),
        }

    return result


def aggregate_by_namespace(sidecars: List[Dict]) -> Dict:
    """Aggregate sidecar overhead by namespace."""
    by_ns = defaultdict(
        lambda: {
            "sidecar_count": 0,
            "total_cpu_mc": 0.0,
            "total_memory_mi": 0.0,
            "sidecar_types": set(),
        }
    )

    for sc in sidecars:
        ns = sc["namespace"]
        by_ns[ns]["sidecar_count"] += 1
        by_ns[ns]["total_cpu_mc"] += sc["cpu_request_mc"]
        by_ns[ns]["total_memory_mi"] += sc["memory_request_mi"]
        by_ns[ns]["sidecar_types"].add(sc["container"])

    result = {}
    for ns, data in by_ns.items():
        result[ns] = {
            "sidecar_count": data["sidecar_count"],
            "total_cpu_mc": round(data["total_cpu_mc"], 1),
            "total_memory_mi": round(data["total_memory_mi"], 1),
            "sidecar_types": sorted(data["sidecar_types"]),
        }

    return result


def full_report(namespace: str = "") -> Dict:
    """Generate a comprehensive sidecar overhead report."""
    log.info("Analyzing sidecar overhead%s", f" in {namespace}" if namespace else "")

    sidecars = scan_sidecars(namespace)
    by_type = aggregate_by_type(sidecars)
    by_namespace = aggregate_by_namespace(sidecars)

    total_cpu = sum(sc["cpu_request_mc"] for sc in sidecars)
    total_mem = sum(sc["memory_request_mi"] for sc in sidecars)

    return {
        "total_sidecars": len(sidecars),
        "total_cpu_overhead_mc": round(total_cpu, 1),
        "total_memory_overhead_mi": round(total_mem, 1),
        "by_type": by_type,
        "by_namespace": by_namespace,
        "scope": namespace or "cluster-wide",
    }


def build_summary(report: Dict) -> str:
    """Build a readable sidecar analysis summary."""
    lines = [
        f"**Sidecar Overhead Analysis** ({report.get('scope', 'cluster')})\n",
        f"Total Sidecars: {report.get('total_sidecars', 0)}  |  "
        f"CPU Overhead: {report.get('total_cpu_overhead_mc', 0)}m  |  "
        f"Memory Overhead: {report.get('total_memory_overhead_mi', 0):.0f}Mi\n",
    ]

    by_type = report.get("by_type", {})
    if by_type:
        lines.append("**By Sidecar Type:**")
        for name, data in sorted(by_type.items(), key=lambda x: x[1]["total_cpu_request_mc"], reverse=True):
            lines.append(
                f"- `{name}`: {data['count']} instances, "
                f"CPU: {data['total_cpu_request_mc']}m (avg {data['avg_cpu_mc']}m), "
                f"Memory: {data['total_memory_request_mi']:.0f}Mi (avg {data['avg_memory_mi']:.0f}Mi)"
            )
        lines.append("")

    by_ns = report.get("by_namespace", {})
    if by_ns:
        lines.append("**By Namespace:**")
        for ns, data in sorted(by_ns.items(), key=lambda x: x[1]["total_cpu_mc"], reverse=True)[:10]:
            lines.append(
                f"- {ns}: {data['sidecar_count']} sidecars, "
                f"CPU: {data['total_cpu_mc']}m, Memory: {data['total_memory_mi']:.0f}Mi "
                f"({', '.join(data['sidecar_types'])})"
            )

    if report.get("total_sidecars", 0) == 0:
        lines.append("No sidecar containers detected.")

    return "\n".join(lines)
