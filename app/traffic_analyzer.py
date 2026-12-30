"""
traffic_analyzer.py  --  Ingress/egress traffic pattern analysis.

Analyzes Service traffic patterns using kubectl proxy data, NetworkPolicy
coverage, and optionally Prometheus metrics. Identifies services with no
inbound traffic (potential dead services) and high-egress workloads.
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


def get_service_endpoints(namespace: str = "") -> List[Dict]:
    """Analyze Services and their endpoint readiness as a proxy for traffic."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    svc_raw = _run(f"kubectl get services {ns_flag} -o json")
    ep_raw = _run(f"kubectl get endpoints {ns_flag} -o json")

    if not svc_raw:
        return []

    # Build endpoint map
    ep_map = {}
    try:
        ep_data = json.loads(ep_raw) if ep_raw else {"items": []}
        for ep in ep_data.get("items", []):
            meta = ep.get("metadata", {})
            key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
            subsets = ep.get("subsets", [])
            ready = sum(len(s.get("addresses", [])) for s in subsets)
            not_ready = sum(len(s.get("notReadyAddresses", [])) for s in subsets)
            ep_map[key] = {"ready": ready, "not_ready": not_ready}
    except json.JSONDecodeError:
        pass

    services = []
    try:
        svc_data = json.loads(svc_raw)
        for svc in svc_data.get("items", []):
            meta = svc.get("metadata", {})
            spec = svc.get("spec", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            key = f"{ns}/{name}"

            ep_info = ep_map.get(key, {"ready": 0, "not_ready": 0})
            ports = spec.get("ports", [])

            services.append(
                {
                    "namespace": ns,
                    "name": name,
                    "type": spec.get("type", "ClusterIP"),
                    "cluster_ip": spec.get("clusterIP", ""),
                    "ports": [
                        {"port": p.get("port"), "protocol": p.get("protocol", "TCP"), "name": p.get("name", "")}
                        for p in ports
                    ],
                    "selector": spec.get("selector", {}),
                    "ready_endpoints": ep_info["ready"],
                    "not_ready_endpoints": ep_info["not_ready"],
                    "has_external_ip": bool(spec.get("externalIPs") or spec.get("loadBalancerIP")),
                    "is_headless": spec.get("clusterIP") == "None",
                }
            )
    except json.JSONDecodeError:
        pass

    return services


def analyze_service_exposure(services: List[Dict]) -> Dict:
    """Classify services by their exposure level."""
    external = []
    internal = []
    headless = []
    no_endpoints = []

    for svc in services:
        ns = svc["namespace"]
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue

        if svc["is_headless"]:
            headless.append(svc)
        elif svc["type"] in ("LoadBalancer", "NodePort") or svc.get("has_external_ip"):
            external.append(svc)
        else:
            internal.append(svc)

        if svc["ready_endpoints"] == 0 and not svc["is_headless"]:
            no_endpoints.append(svc)

    return {
        "external_services": external,
        "internal_services": internal,
        "headless_services": headless,
        "services_without_endpoints": no_endpoints,
    }


def analyze_network_policies(namespace: str = "") -> Dict:
    """Check NetworkPolicy coverage for traffic control."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get networkpolicies {ns_flag} -o json")

    if not raw:
        return {"total_policies": 0, "namespaces_with_policies": [], "ingress_rules": 0, "egress_rules": 0}

    namespaces_with_np = set()
    ingress_rules = 0
    egress_rules = 0
    policies = []

    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            ns = meta.get("namespace", "")
            namespaces_with_np.add(ns)

            policy_types = spec.get("policyTypes", [])
            ing_count = len(spec.get("ingress", []))
            eg_count = len(spec.get("egress", []))
            ingress_rules += ing_count
            egress_rules += eg_count

            policies.append(
                {
                    "namespace": ns,
                    "name": meta.get("name", ""),
                    "pod_selector": spec.get("podSelector", {}),
                    "policy_types": policy_types,
                    "ingress_rules": ing_count,
                    "egress_rules": eg_count,
                }
            )
    except json.JSONDecodeError:
        pass

    return {
        "total_policies": len(policies),
        "namespaces_with_policies": sorted(namespaces_with_np),
        "ingress_rules": ingress_rules,
        "egress_rules": egress_rules,
        "policies": policies,
    }


def full_analysis(namespace: str = "") -> Dict:
    """Run comprehensive traffic analysis."""
    log.info("Analyzing traffic patterns%s", f" in {namespace}" if namespace else "")

    services = get_service_endpoints(namespace)
    exposure = analyze_service_exposure(services)
    netpol = analyze_network_policies(namespace)

    return {
        "total_services": len(services),
        "external_count": len(exposure["external_services"]),
        "internal_count": len(exposure["internal_services"]),
        "headless_count": len(exposure["headless_services"]),
        "services_without_endpoints": len(exposure["services_without_endpoints"]),
        "exposure": exposure,
        "network_policies": netpol,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable traffic analysis summary."""
    lines = [
        f"**Traffic Analysis** ({analysis.get('scope', 'cluster')})\n",
        f"Services: {analysis.get('total_services', 0)}  |  "
        f"External: {analysis.get('external_count', 0)}  |  "
        f"Internal: {analysis.get('internal_count', 0)}  |  "
        f"Headless: {analysis.get('headless_count', 0)}\n",
    ]

    no_ep = analysis.get("exposure", {}).get("services_without_endpoints", [])
    if no_ep:
        lines.append(f"**Services with No Endpoints ({len(no_ep)}):**")
        for svc in no_ep[:10]:
            lines.append(f"- {svc['namespace']}/{svc['name']} ({svc['type']})")
        lines.append("")

    ext = analysis.get("exposure", {}).get("external_services", [])
    if ext:
        lines.append(f"**Externally Exposed Services ({len(ext)}):**")
        for svc in ext[:15]:
            ports = ", ".join(str(p["port"]) for p in svc.get("ports", []))
            lines.append(f"- {svc['namespace']}/{svc['name']} ({svc['type']}) — ports: {ports}")
        lines.append("")

    netpol = analysis.get("network_policies", {})
    lines.append(
        f"NetworkPolicies: {netpol.get('total_policies', 0)}  |  "
        f"Ingress rules: {netpol.get('ingress_rules', 0)}  |  "
        f"Egress rules: {netpol.get('egress_rules', 0)}"
    )

    return "\n".join(lines)
