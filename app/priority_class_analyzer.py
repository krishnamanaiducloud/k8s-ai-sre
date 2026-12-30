"""
priority_class_analyzer.py  --  PriorityClass usage and preemption risk analysis.

Identifies workloads using high-priority classes that could preempt other
pods, missing PriorityClass assignments, and misconfigured priority values
that create scheduling hazards.
"""

import logging
import subprocess
import json
from typing import Dict, List
from collections import defaultdict

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_priority_classes() -> List[Dict]:
    """Retrieve all PriorityClasses."""
    raw = _run("kubectl get priorityclasses -o json")
    if not raw:
        return []

    classes = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            classes.append(
                {
                    "name": meta.get("name", ""),
                    "value": item.get("value", 0),
                    "global_default": item.get("globalDefault", False),
                    "preemption_policy": item.get("preemptionPolicy", "PreemptLowerPriority"),
                    "description": item.get("description", ""),
                }
            )
    except json.JSONDecodeError:
        pass

    classes.sort(key=lambda c: c["value"], reverse=True)
    return classes


def get_pod_priorities(namespace: str = "") -> List[Dict]:
    """Retrieve pod priority assignments."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return []

    pods = []
    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            meta = pod.get("metadata", {})
            spec = pod.get("spec", {})

            pods.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "priority_class": spec.get("priorityClassName", ""),
                    "priority_value": spec.get("priority", 0),
                }
            )
    except json.JSONDecodeError:
        pass

    return pods


def analyze_preemption_risk(namespace: str = "") -> List[Dict]:
    """Identify preemption risks and priority misconfigurations."""
    classes = get_priority_classes()
    pods = get_pod_priorities(namespace)
    findings = []

    class_map = {c["name"]: c for c in classes}

    # Check for pods without explicit priority class
    no_priority = [
        p
        for p in pods
        if not p["priority_class"] and p["namespace"] not in ("kube-system", "kube-public", "kube-node-lease")
    ]
    if len(no_priority) > 10:
        findings.append(
            {
                "severity": "MEDIUM",
                "check": "missing_priority_class",
                "message": f"{len(no_priority)} pods have no explicit PriorityClass — they use the default and may be preempted.",
                "affected_count": len(no_priority),
            }
        )

    # Check for very high priority in non-system namespaces
    for pod in pods:
        if pod["namespace"] in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        if pod["priority_value"] >= 1_000_000:
            pc = class_map.get(pod["priority_class"], {})
            if pc.get("preemption_policy") != "Never":
                findings.append(
                    {
                        "severity": "HIGH",
                        "check": "high_priority_preemptive",
                        "message": (
                            f"Pod {pod['namespace']}/{pod['name']} has priority {pod['priority_value']} "
                            f"(class: {pod['priority_class']}) with preemption enabled — "
                            f"can evict lower-priority workloads."
                        ),
                        "affected_count": 1,
                    }
                )

    # Check if no global default
    has_default = any(c["global_default"] for c in classes)
    if not has_default and classes:
        findings.append(
            {
                "severity": "LOW",
                "check": "no_global_default",
                "message": "No PriorityClass is marked as globalDefault — pods without explicit class get priority 0.",
                "affected_count": 0,
            }
        )

    # Check priority class value gaps (large gaps increase preemption risk)
    values = sorted(set(c["value"] for c in classes))
    for i in range(1, len(values)):
        gap = values[i] - values[i - 1]
        if gap > 500_000:
            findings.append(
                {
                    "severity": "LOW",
                    "check": "large_priority_gap",
                    "message": f"Large priority gap between values {values[i - 1]} and {values[i]} ({gap}). Fine-grained tiers recommended.",
                    "affected_count": 0,
                }
            )

    return findings


def full_analysis(namespace: str = "") -> Dict:
    """Run comprehensive PriorityClass analysis."""
    log.info("Analyzing PriorityClass usage%s", f" in {namespace}" if namespace else "")

    classes = get_priority_classes()
    pods = get_pod_priorities(namespace)
    findings = analyze_preemption_risk(namespace)

    # Usage distribution
    usage_dist = defaultdict(int)
    for pod in pods:
        usage_dist[pod["priority_class"] or "(none)"] += 1

    return {
        "total_priority_classes": len(classes),
        "priority_classes": classes,
        "total_pods": len(pods),
        "usage_distribution": dict(usage_dist),
        "findings": findings,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable PriorityClass analysis summary."""
    lines = [
        f"**PriorityClass Analysis** ({analysis.get('scope', 'cluster')})\n",
        f"PriorityClasses: {analysis.get('total_priority_classes', 0)}  |  "
        f"Pods Analyzed: {analysis.get('total_pods', 0)}\n",
    ]

    classes = analysis.get("priority_classes", [])
    if classes:
        lines.append("**Priority Classes (highest first):**")
        for c in classes[:15]:
            default_mark = " (global default)" if c["global_default"] else ""
            lines.append(f"- {c['name']}: value={c['value']}, preemption={c['preemption_policy']}{default_mark}")
        lines.append("")

    dist = analysis.get("usage_distribution", {})
    if dist:
        lines.append("**Usage Distribution:**")
        for cls, count in sorted(dist.items(), key=lambda x: x[1], reverse=True):
            lines.append(f"- {cls}: {count} pods")
        lines.append("")

    findings = analysis.get("findings", [])
    if findings:
        lines.append(f"**Issues ({len(findings)}):**")
        for f in findings:
            lines.append(f"- [{f['severity']}] {f['message']}")
    else:
        lines.append("No PriorityClass issues detected.")

    return "\n".join(lines)
