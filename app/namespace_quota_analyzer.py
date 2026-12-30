"""
namespace_quota_analyzer.py  --  Analyze ResourceQuota and LimitRange usage per namespace.

Helps teams understand quota utilization, headroom, and whether quotas are
properly configured to prevent resource exhaustion or noisy-neighbor effects.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def _parse_quantity(val: str) -> float:
    """Convert K8s resource quantity string to a float (cores for CPU, bytes for memory)."""
    val = val.strip()
    if not val:
        return 0.0
    try:
        if val.endswith("m"):
            return float(val[:-1]) / 1000.0
        elif val.endswith("Ki"):
            return float(val[:-2]) * 1024
        elif val.endswith("Mi"):
            return float(val[:-2]) * 1024 * 1024
        elif val.endswith("Gi"):
            return float(val[:-2]) * 1024 * 1024 * 1024
        elif val.endswith("Ti"):
            return float(val[:-2]) * 1024 * 1024 * 1024 * 1024
        elif val.endswith("k"):
            return float(val[:-1]) * 1000
        elif val.endswith("M"):
            return float(val[:-1]) * 1_000_000
        elif val.endswith("G"):
            return float(val[:-1]) * 1_000_000_000
        return float(val)
    except ValueError:
        return 0.0


def get_quotas() -> List[Dict]:
    """Retrieve all ResourceQuotas with usage data."""
    raw = _run("kubectl get resourcequotas -A -o json")
    if not raw:
        return []

    quotas = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})
            hard = status.get("hard", {})
            used = status.get("used", {})

            resources = {}
            for res_name in hard:
                hard_val = hard.get(res_name, "0")
                used_val = used.get(res_name, "0")
                hard_num = _parse_quantity(hard_val)
                used_num = _parse_quantity(used_val)
                pct = (used_num / hard_num * 100) if hard_num > 0 else 0

                resources[res_name] = {
                    "hard": hard_val,
                    "used": used_val,
                    "utilization_pct": round(pct, 1),
                    "at_risk": pct > 80,
                }

            quotas.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "resources": resources,
                }
            )
    except json.JSONDecodeError:
        pass

    return quotas


def get_limit_ranges() -> List[Dict]:
    """Retrieve all LimitRange configurations."""
    raw = _run("kubectl get limitranges -A -o json")
    if not raw:
        return []

    ranges = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            limits = []
            for limit in item.get("spec", {}).get("limits", []):
                limits.append(
                    {
                        "type": limit.get("type", ""),
                        "default": limit.get("default", {}),
                        "default_request": limit.get("defaultRequest", {}),
                        "max": limit.get("max", {}),
                        "min": limit.get("min", {}),
                    }
                )
            ranges.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "limits": limits,
                }
            )
    except json.JSONDecodeError:
        pass

    return ranges


def get_namespaces_without_quotas() -> List[str]:
    """Identify namespaces that have no ResourceQuota defined."""
    ns_raw = _run("kubectl get namespaces -o jsonpath='{.items[*].metadata.name}'")
    if not ns_raw:
        return []
    all_ns = set(ns_raw.strip("'").split())

    quota_ns = set()
    quotas = get_quotas()
    for q in quotas:
        quota_ns.add(q["namespace"])

    system_ns = {"kube-system", "kube-public", "kube-node-lease", "default"}
    unquoted = sorted(all_ns - quota_ns - system_ns)
    return unquoted


def full_analysis() -> Dict:
    """Run a comprehensive namespace quota analysis."""
    log.info("Analyzing namespace quotas and limit ranges")

    quotas = get_quotas()
    limit_ranges = get_limit_ranges()
    unquoted_ns = get_namespaces_without_quotas()

    at_risk = []
    for q in quotas:
        for res_name, res_data in q["resources"].items():
            if res_data.get("at_risk"):
                at_risk.append(
                    {
                        "namespace": q["namespace"],
                        "resource": res_name,
                        "utilization_pct": res_data["utilization_pct"],
                        "hard": res_data["hard"],
                        "used": res_data["used"],
                    }
                )

    return {
        "total_quotas": len(quotas),
        "total_limit_ranges": len(limit_ranges),
        "namespaces_without_quotas": unquoted_ns,
        "at_risk_resources": at_risk,
        "quotas": quotas,
        "limit_ranges": limit_ranges,
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable summary of quota analysis."""
    lines = [
        "**Namespace Quota Analysis**\n",
        f"ResourceQuotas: {analysis.get('total_quotas', 0)}  |  LimitRanges: {analysis.get('total_limit_ranges', 0)}\n",
    ]

    unquoted = analysis.get("namespaces_without_quotas", [])
    if unquoted:
        lines.append(f"**Namespaces without quotas ({len(unquoted)}):** {', '.join(unquoted[:15])}")
        if len(unquoted) > 15:
            lines.append(f"  ... and {len(unquoted) - 15} more")
        lines.append("")

    at_risk = analysis.get("at_risk_resources", [])
    if at_risk:
        lines.append(f"**Resources at risk (>80% utilization): {len(at_risk)}**")
        for r in at_risk:
            lines.append(f"- {r['namespace']}: {r['resource']} at {r['utilization_pct']}% ({r['used']}/{r['hard']})")
    else:
        lines.append("All quotas are within safe utilization levels.")

    return "\n".join(lines)
