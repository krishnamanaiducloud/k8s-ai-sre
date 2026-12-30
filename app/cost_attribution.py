"""
cost_attribution.py  --  Per-team and per-label cost attribution with chargeback.

Calculates resource consumption costs per namespace, team label, or custom
label groupings. Generates chargeback reports that map infrastructure spend
to business units. Distinct from finops.py which focuses on optimization—
this module focuses on attribution, showback, and chargeback.
"""

import logging
import subprocess
import json
import os
from typing import Dict, List
from collections import defaultdict

log = logging.getLogger(__name__)

# Default cost rates (per hour, can be overridden via env)
_CPU_COST_PER_CORE_HOUR = float(os.environ.get("K8S_CPU_COST_HOUR", "0.048"))
_MEM_COST_PER_GB_HOUR = float(os.environ.get("K8S_MEM_COST_HOUR", "0.006"))
_STORAGE_COST_PER_GB_MONTH = float(os.environ.get("K8S_STORAGE_COST_MONTH", "0.10"))
_TEAM_LABEL = os.environ.get("K8S_TEAM_LABEL", "team")


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _parse_cpu(val: str) -> float:
    val = val.strip()
    if not val:
        return 0.0
    if val.endswith("m"):
        return float(val[:-1]) / 1000
    if val.endswith("n"):
        return float(val[:-1]) / 1_000_000_000
    try:
        return float(val)
    except ValueError:
        return 0.0


def _parse_mem_gb(val: str) -> float:
    val = val.strip()
    if not val:
        return 0.0
    multipliers = {"Ki": 1 / (1024 * 1024), "Mi": 1 / 1024, "Gi": 1, "Ti": 1024}
    for suffix, mult in multipliers.items():
        if val.endswith(suffix):
            try:
                return float(val[: -len(suffix)]) * mult
            except ValueError:
                return 0.0
    try:
        return float(val) / (1024**3)
    except ValueError:
        return 0.0


def get_namespace_resource_usage() -> Dict:
    """Calculate resource requests/usage aggregated by namespace."""
    raw = _run("kubectl get pods -A -o json")
    if not raw:
        return {}

    ns_usage = defaultdict(
        lambda: {
            "cpu_requests_cores": 0.0,
            "memory_requests_gb": 0.0,
            "pod_count": 0,
            "containers": 0,
        }
    )

    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            ns = meta.get("namespace", "default")
            spec = pod.get("spec", {})

            ns_usage[ns]["pod_count"] += 1

            for container in spec.get("containers", []):
                ns_usage[ns]["containers"] += 1
                resources = container.get("resources", {})
                requests = resources.get("requests", {})
                ns_usage[ns]["cpu_requests_cores"] += _parse_cpu(requests.get("cpu", "0"))
                ns_usage[ns]["memory_requests_gb"] += _parse_mem_gb(requests.get("memory", "0"))
    except json.JSONDecodeError:
        pass

    return dict(ns_usage)


def get_team_resource_usage() -> Dict:
    """Calculate resource requests aggregated by team label."""
    raw = _run("kubectl get pods -A -o json")
    if not raw:
        return {}

    team_usage = defaultdict(
        lambda: {
            "cpu_requests_cores": 0.0,
            "memory_requests_gb": 0.0,
            "pod_count": 0,
            "namespaces": set(),
        }
    )

    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            labels = meta.get("labels", {})
            ns = meta.get("namespace", "default")
            team = labels.get(_TEAM_LABEL, "unattributed")

            team_usage[team]["pod_count"] += 1
            team_usage[team]["namespaces"].add(ns)

            for container in pod.get("spec", {}).get("containers", []):
                requests = container.get("resources", {}).get("requests", {})
                team_usage[team]["cpu_requests_cores"] += _parse_cpu(requests.get("cpu", "0"))
                team_usage[team]["memory_requests_gb"] += _parse_mem_gb(requests.get("memory", "0"))
    except json.JSONDecodeError:
        pass

    # Convert sets to lists for JSON serialization
    result = {}
    for team, data in team_usage.items():
        result[team] = {**data, "namespaces": sorted(data["namespaces"])}
    return result


def get_pvc_storage_costs() -> Dict:
    """Calculate storage costs from PVC capacity by namespace."""
    raw = _run("kubectl get pvc -A -o json")
    if not raw:
        return {}

    ns_storage = defaultdict(lambda: {"total_gb": 0.0, "pvc_count": 0})

    try:
        data = json.loads(raw)
        for pvc in data.get("items", []):
            meta = pvc.get("metadata", {})
            ns = meta.get("namespace", "default")
            capacity = pvc.get("status", {}).get("capacity", {}).get("storage", "0")

            ns_storage[ns]["total_gb"] += _parse_mem_gb(capacity)
            ns_storage[ns]["pvc_count"] += 1
    except json.JSONDecodeError:
        pass

    return dict(ns_storage)


def calculate_costs(
    ns_usage: Dict,
    storage: Dict,
    hours: int = 720,  # default: 1 month
) -> List[Dict]:
    """Calculate monthly costs per namespace."""
    costs = []

    for ns, usage in ns_usage.items():
        cpu_cost = usage["cpu_requests_cores"] * _CPU_COST_PER_CORE_HOUR * hours
        mem_cost = usage["memory_requests_gb"] * _MEM_COST_PER_GB_HOUR * hours
        storage_gb = storage.get(ns, {}).get("total_gb", 0)
        storage_cost = storage_gb * _STORAGE_COST_PER_GB_MONTH

        total = cpu_cost + mem_cost + storage_cost

        costs.append(
            {
                "namespace": ns,
                "cpu_cores": round(usage["cpu_requests_cores"], 2),
                "memory_gb": round(usage["memory_requests_gb"], 2),
                "storage_gb": round(storage_gb, 2),
                "cpu_cost": round(cpu_cost, 2),
                "memory_cost": round(mem_cost, 2),
                "storage_cost": round(storage_cost, 2),
                "total_monthly_cost": round(total, 2),
                "pod_count": usage["pod_count"],
            }
        )

    costs.sort(key=lambda c: c["total_monthly_cost"], reverse=True)
    return costs


def full_report() -> Dict:
    """Generate a comprehensive cost attribution report."""
    log.info("Generating cost attribution report")

    ns_usage = get_namespace_resource_usage()
    team_usage = get_team_resource_usage()
    storage = get_pvc_storage_costs()
    ns_costs = calculate_costs(ns_usage, storage)

    total_monthly = sum(c["total_monthly_cost"] for c in ns_costs)
    total_cpu = sum(c["cpu_cores"] for c in ns_costs)
    total_mem = sum(c["memory_gb"] for c in ns_costs)

    unattributed_pct = 0
    for team, data in team_usage.items():
        if team == "unattributed":
            unattr_pods = data["pod_count"]
            total_pods = sum(d["pod_count"] for d in team_usage.values())
            unattributed_pct = round(unattr_pods / total_pods * 100, 1) if total_pods else 0

    return {
        "total_monthly_cost": round(total_monthly, 2),
        "total_cpu_cores": round(total_cpu, 2),
        "total_memory_gb": round(total_mem, 2),
        "namespace_costs": ns_costs,
        "team_usage": team_usage,
        "cost_rates": {
            "cpu_per_core_hour": _CPU_COST_PER_CORE_HOUR,
            "memory_per_gb_hour": _MEM_COST_PER_GB_HOUR,
            "storage_per_gb_month": _STORAGE_COST_PER_GB_MONTH,
        },
        "unattributed_pct": unattributed_pct,
    }


def build_summary(report: Dict) -> str:
    """Build a readable cost attribution summary."""
    lines = [
        "**Cost Attribution Report** (Monthly Estimate)\n",
        f"Total Estimated Cost: **${report.get('total_monthly_cost', 0):.2f}/month**",
        f"Total CPU: {report.get('total_cpu_cores', 0)} cores  |  "
        f"Memory: {report.get('total_memory_gb', 0):.1f} GB  |  "
        f"Unattributed: {report.get('unattributed_pct', 0)}%\n",
    ]

    ns_costs = report.get("namespace_costs", [])
    if ns_costs:
        lines.append("**Top Namespaces by Cost:**")
        for c in ns_costs[:15]:
            lines.append(
                f"- {c['namespace']}: **${c['total_monthly_cost']:.2f}** "
                f"({c['cpu_cores']} CPU, {c['memory_gb']:.1f}GB RAM, "
                f"{c['storage_gb']:.1f}GB storage, {c['pod_count']} pods)"
            )
        lines.append("")

    team_usage = report.get("team_usage", {})
    if team_usage:
        lines.append("**By Team:**")
        for team, data in sorted(team_usage.items(), key=lambda x: x[1]["cpu_requests_cores"], reverse=True):
            lines.append(
                f"- {team}: {data['cpu_requests_cores']:.1f} CPU cores, "
                f"{data['memory_requests_gb']:.1f}GB RAM, "
                f"{data['pod_count']} pods"
            )

    return "\n".join(lines)
