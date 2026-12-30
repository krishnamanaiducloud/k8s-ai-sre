"""
node_affinity_analyzer.py  --  Scheduling constraint analysis and optimization.

Analyzes node affinity, anti-affinity, taints/tolerations, and topology
spread constraints across workloads. Identifies pods that can only schedule
on a single node (SPOF) or overly restrictive constraints that reduce
scheduling flexibility.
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


def get_node_taints() -> List[Dict]:
    """Retrieve all node taints."""
    raw = _run("kubectl get nodes -o json")
    if not raw:
        return []

    nodes = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            taints = spec.get("taints", [])

            nodes.append(
                {
                    "name": meta.get("name", ""),
                    "labels": meta.get("labels", {}),
                    "taints": [
                        {"key": t.get("key", ""), "value": t.get("value", ""), "effect": t.get("effect", "")}
                        for t in taints
                    ],
                }
            )
    except json.JSONDecodeError:
        pass

    return nodes


def get_pod_scheduling_constraints(namespace: str = "") -> List[Dict]:
    """Retrieve scheduling constraints for all pods."""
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

            affinity = spec.get("affinity", {})
            node_aff = affinity.get("nodeAffinity", {})
            pod_aff = affinity.get("podAffinity", {})
            pod_anti = affinity.get("podAntiAffinity", {})

            tolerations = spec.get("tolerations", [])
            node_selector = spec.get("nodeSelector", {})
            topo_spread = spec.get("topologySpreadConstraints", [])
            node_name = spec.get("nodeName", "")

            has_constraints = bool(node_aff or pod_aff or pod_anti or node_selector or topo_spread)

            pods.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "node_name": node_name,
                    "node_selector": node_selector,
                    "has_node_affinity": bool(node_aff),
                    "has_pod_affinity": bool(pod_aff),
                    "has_pod_anti_affinity": bool(pod_anti),
                    "has_topology_spread": bool(topo_spread),
                    "toleration_count": len(tolerations),
                    "has_any_constraint": has_constraints,
                    "node_affinity_required": bool(node_aff.get("requiredDuringSchedulingIgnoredDuringExecution")),
                    "pod_anti_affinity_required": bool(pod_anti.get("requiredDuringSchedulingIgnoredDuringExecution")),
                }
            )
    except json.JSONDecodeError:
        pass

    return pods


def analyze_scheduling_risks(namespace: str = "") -> List[Dict]:
    """Identify scheduling constraint issues and risks."""
    pods = get_pod_scheduling_constraints(namespace)
    nodes = get_node_taints()
    findings = []

    # Check pods pinned to a single node
    node_pod_map = defaultdict(list)
    for pod in pods:
        if pod["node_name"]:
            node_pod_map[pod["node_name"]].append(pod)

    # Check for single-node affinity (SPOF)
    for pod in pods:
        ns = pod["namespace"]
        name = pod["name"]

        if pod.get("node_selector"):
            matching_nodes = 0
            for node in nodes:
                if all(node["labels"].get(k) == v for k, v in pod["node_selector"].items()):
                    matching_nodes += 1
            if matching_nodes <= 1:
                findings.append(
                    {
                        "severity": "HIGH",
                        "resource": f"{ns}/{name}",
                        "check": "single_node_selector",
                        "message": f"nodeSelector matches only {matching_nodes} node(s) — single point of failure.",
                        "advice": "Use preferredDuringScheduling or broaden the selector to match multiple nodes.",
                    }
                )

        if pod.get("node_affinity_required") and not pod.get("has_topology_spread"):
            findings.append(
                {
                    "severity": "MEDIUM",
                    "resource": f"{ns}/{name}",
                    "check": "hard_affinity_no_spread",
                    "message": "Hard node affinity without topology spread — replicas may land on the same node.",
                    "advice": "Add topologySpreadConstraints with maxSkew: 1 for better distribution.",
                }
            )

        if pod.get("pod_anti_affinity_required"):
            findings.append(
                {
                    "severity": "LOW",
                    "resource": f"{ns}/{name}",
                    "check": "hard_anti_affinity",
                    "message": "Hard pod anti-affinity — may prevent scheduling if cluster is small.",
                    "advice": "Consider preferredDuringScheduling for more flexible anti-affinity.",
                }
            )

    # Check for tainted nodes with no tolerating pods
    for node in nodes:
        for taint in node["taints"]:
            if taint["effect"] == "NoSchedule" and taint["key"] not in (
                "node-role.kubernetes.io/control-plane",
                "node-role.kubernetes.io/master",
                "node.kubernetes.io/not-ready",
                "node.kubernetes.io/unreachable",
            ):
                tolerating = sum(1 for pod in pods if pod["node_name"] == node["name"])
                if tolerating == 0:
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "resource": f"Node/{node['name']}",
                            "check": "unused_taint",
                            "message": f"Taint '{taint['key']}={taint['value']}:{taint['effect']}' — no pods scheduled.",
                            "advice": "Remove the taint if no workload needs it, or add tolerations to target pods.",
                        }
                    )

    return findings


def full_analysis(namespace: str = "") -> Dict:
    """Run comprehensive scheduling constraint analysis."""
    log.info("Analyzing scheduling constraints%s", f" in {namespace}" if namespace else "")

    pods = get_pod_scheduling_constraints(namespace)
    nodes = get_node_taints()
    findings = analyze_scheduling_risks(namespace)

    with_constraints = sum(1 for p in pods if p["has_any_constraint"])
    with_spread = sum(1 for p in pods if p["has_topology_spread"])
    total_taints = sum(len(n["taints"]) for n in nodes)

    return {
        "total_pods": len(pods),
        "pods_with_constraints": with_constraints,
        "pods_with_topology_spread": with_spread,
        "total_nodes": len(nodes),
        "total_taints": total_taints,
        "findings": findings,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable scheduling analysis summary."""
    lines = [
        f"**Scheduling Constraint Analysis** ({analysis.get('scope', 'cluster')})\n",
        f"Pods: {analysis.get('total_pods', 0)}  |  "
        f"With constraints: {analysis.get('pods_with_constraints', 0)}  |  "
        f"With topology spread: {analysis.get('pods_with_topology_spread', 0)}",
        f"Nodes: {analysis.get('total_nodes', 0)}  |  Taints: {analysis.get('total_taints', 0)}\n",
    ]

    findings = analysis.get("findings", [])
    if findings:
        lines.append(f"**Issues ({len(findings)}):**")
        for f in findings[:20]:
            lines.append(f"- [{f['severity']}] {f['resource']}: {f['message']}")
            lines.append(f"  {f['advice']}")
    else:
        lines.append("All scheduling constraints are properly configured.")

    return "\n".join(lines)
