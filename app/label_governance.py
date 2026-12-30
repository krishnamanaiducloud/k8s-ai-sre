"""
label_governance.py  --  Enforce labeling standards across Kubernetes resources.

Checks that resources follow organizational labeling conventions. Missing
labels make it impossible to attribute costs, enforce policies, or route
alerts. This module scores labeling compliance and identifies gaps.
"""

import logging
import subprocess
import json
import os
from typing import Dict, List
from collections import defaultdict

log = logging.getLogger(__name__)

# Required labels (configurable via env)
_REQUIRED_LABELS = os.environ.get("K8S_REQUIRED_LABELS", "app,team,env,version").split(",")

_RECOMMENDED_LABELS = os.environ.get(
    "K8S_RECOMMENDED_LABELS", "app.kubernetes.io/name,app.kubernetes.io/component,app.kubernetes.io/part-of"
).split(",")

_SKIP_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def check_deployments(namespace: str = "") -> List[Dict]:
    """Check Deployment label compliance."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get deployments {ns_flag} -o json")
    if not raw:
        return []

    return _check_resources(raw, "Deployment")


def check_services(namespace: str = "") -> List[Dict]:
    """Check Service label compliance."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get services {ns_flag} -o json")
    if not raw:
        return []

    return _check_resources(raw, "Service")


def check_pods(namespace: str = "") -> List[Dict]:
    """Check Pod label compliance (template labels from Deployments)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    return _check_resources(raw, "Pod")


def _check_resources(raw: str, kind: str) -> List[Dict]:
    """Generic label compliance checker for any resource kind."""
    results = []

    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")

            if ns in _SKIP_NAMESPACES:
                continue

            labels = meta.get("labels", {})
            missing_required = [label for label in _REQUIRED_LABELS if label.strip() and label.strip() not in labels]
            missing_recommended = [
                label for label in _RECOMMENDED_LABELS if label.strip() and label.strip() not in labels
            ]

            total_required = len([label for label in _REQUIRED_LABELS if label.strip()])
            present_required = total_required - len(missing_required)
            compliance_pct = round(present_required / total_required * 100) if total_required else 100

            results.append(
                {
                    "namespace": ns,
                    "name": name,
                    "kind": kind,
                    "total_labels": len(labels),
                    "missing_required": missing_required,
                    "missing_recommended": missing_recommended,
                    "compliance_pct": compliance_pct,
                    "compliant": len(missing_required) == 0,
                }
            )
    except json.JSONDecodeError:
        pass

    return results


def full_audit(namespace: str = "") -> Dict:
    """Run a comprehensive label governance audit."""
    log.info("Auditing label compliance%s", f" in {namespace}" if namespace else "")

    deployments = check_deployments(namespace)
    services = check_services(namespace)

    all_resources = deployments + services

    compliant = sum(1 for r in all_resources if r["compliant"])
    non_compliant = sum(1 for r in all_resources if not r["compliant"])
    avg_compliance = (
        round(sum(r["compliance_pct"] for r in all_resources) / len(all_resources), 1) if all_resources else 100
    )

    # Most commonly missing labels
    missing_counts = defaultdict(int)
    for r in all_resources:
        for label in r["missing_required"]:
            missing_counts[label] += 1

    by_namespace = defaultdict(lambda: {"total": 0, "compliant": 0})
    for r in all_resources:
        ns = r["namespace"]
        by_namespace[ns]["total"] += 1
        if r["compliant"]:
            by_namespace[ns]["compliant"] += 1

    ns_compliance = {}
    for ns, data in by_namespace.items():
        ns_compliance[ns] = round(data["compliant"] / data["total"] * 100) if data["total"] else 100

    return {
        "total_resources": len(all_resources),
        "compliant": compliant,
        "non_compliant": non_compliant,
        "average_compliance_pct": avg_compliance,
        "required_labels": _REQUIRED_LABELS,
        "most_missing_labels": dict(sorted(missing_counts.items(), key=lambda x: x[1], reverse=True)),
        "namespace_compliance": ns_compliance,
        "non_compliant_resources": [r for r in all_resources if not r["compliant"]],
        "scope": namespace or "cluster-wide",
    }


def build_summary(audit: Dict) -> str:
    """Build a readable label governance summary."""
    lines = [
        f"**Label Governance Audit** ({audit.get('scope', 'cluster')})\n",
        f"Resources Checked: {audit.get('total_resources', 0)}  |  "
        f"Compliant: {audit.get('compliant', 0)}  |  "
        f"Non-Compliant: {audit.get('non_compliant', 0)}  |  "
        f"Avg Compliance: **{audit.get('average_compliance_pct', 0)}%**\n",
        f"Required Labels: `{', '.join(audit.get('required_labels', []))}`\n",
    ]

    missing = audit.get("most_missing_labels", {})
    if missing:
        lines.append("**Most Commonly Missing Labels:**")
        for label, count in list(missing.items())[:10]:
            lines.append(f"- `{label}`: missing from {count} resources")
        lines.append("")

    ns_comp = audit.get("namespace_compliance", {})
    if ns_comp:
        lines.append("**By Namespace:**")
        for ns, pct in sorted(ns_comp.items(), key=lambda x: x[1]):
            lines.append(f"- {ns}: {pct}% compliant")
        lines.append("")

    non_comp = audit.get("non_compliant_resources", [])
    if non_comp:
        lines.append(f"**Non-Compliant Resources ({len(non_comp)}):**")
        for r in non_comp[:15]:
            lines.append(f"- {r['kind']} {r['namespace']}/{r['name']}: missing `{', '.join(r['missing_required'])}`")

    return "\n".join(lines)
