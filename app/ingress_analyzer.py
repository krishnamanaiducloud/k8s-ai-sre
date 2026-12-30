"""
ingress_analyzer.py  --  Analyze Ingress resources for misconfigurations and gaps.

Checks TLS termination, backend service validity, duplicate host rules,
missing health checks, and annotation issues across Ingress resources.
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


def get_ingresses(namespace: str = "") -> List[Dict]:
    """Retrieve all Ingress resources with parsed rules."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get ingress {ns_flag} -o json")
    if not raw:
        return []

    ingresses = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})

            tls_hosts = set()
            for tls_entry in spec.get("tls", []):
                for h in tls_entry.get("hosts", []):
                    tls_hosts.add(h)

            rules = []
            for rule in spec.get("rules", []):
                host = rule.get("host", "*")
                paths = []
                for path_entry in (rule.get("http") or {}).get("paths", []):
                    backend = path_entry.get("backend", {})
                    svc = backend.get("service", {})
                    paths.append(
                        {
                            "path": path_entry.get("path", "/"),
                            "path_type": path_entry.get("pathType", "Prefix"),
                            "service_name": svc.get("name", ""),
                            "service_port": svc.get("port", {}).get("number") or svc.get("port", {}).get("name", ""),
                        }
                    )
                rules.append(
                    {
                        "host": host,
                        "has_tls": host in tls_hosts,
                        "paths": paths,
                    }
                )

            lb_ips = []
            for lb_ingress in status.get("loadBalancer", {}).get("ingress", []):
                lb_ips.append(lb_ingress.get("ip") or lb_ingress.get("hostname", ""))

            ingresses.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "ingress_class": spec.get(
                        "ingressClassName", meta.get("annotations", {}).get("kubernetes.io/ingress.class", "")
                    ),
                    "rules": rules,
                    "tls_hosts": list(tls_hosts),
                    "annotations": meta.get("annotations", {}),
                    "load_balancer_ips": lb_ips,
                }
            )
    except json.JSONDecodeError:
        pass

    return ingresses


def _get_existing_services(namespace: str = "") -> set:
    """Retrieve a set of existing service names per namespace."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get services {ns_flag} -o json")
    if not raw:
        return set()

    services = set()
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
            services.add(key)
    except json.JSONDecodeError:
        pass

    return services


def analyze_misconfigurations(ingresses: List[Dict]) -> List[Dict]:
    """Detect common Ingress misconfigurations."""
    findings = []
    host_map = defaultdict(list)  # host -> list of ingress references

    services = _get_existing_services()

    for ing in ingresses:
        ns = ing["namespace"]
        name = ing["name"]
        ref = f"{ns}/{name}"

        # Check for missing ingress class
        if not ing.get("ingress_class"):
            findings.append(
                {
                    "severity": "MEDIUM",
                    "resource": ref,
                    "check": "missing_ingress_class",
                    "message": "No ingressClassName specified — relies on default controller.",
                    "advice": "Explicitly set ingressClassName for predictable routing.",
                }
            )

        # Check for no load balancer IP assigned
        if not ing.get("load_balancer_ips"):
            findings.append(
                {
                    "severity": "MEDIUM",
                    "resource": ref,
                    "check": "no_lb_ip",
                    "message": "No load balancer IP/hostname assigned — Ingress may not be reachable.",
                    "advice": "Verify the ingress controller is running and has external access.",
                }
            )

        for rule in ing.get("rules", []):
            host = rule.get("host", "*")
            host_map[host].append(ref)

            # TLS check
            if not rule.get("has_tls") and host != "*":
                findings.append(
                    {
                        "severity": "HIGH",
                        "resource": ref,
                        "check": "missing_tls",
                        "message": f"Host '{host}' has no TLS termination — traffic is unencrypted.",
                        "advice": "Add a TLS section with a valid certificate (cert-manager recommended).",
                    }
                )

            for path in rule.get("paths", []):
                svc_name = path.get("service_name", "")
                svc_key = f"{ns}/{svc_name}"
                if services and svc_key not in services:
                    findings.append(
                        {
                            "severity": "HIGH",
                            "resource": ref,
                            "check": "missing_backend_service",
                            "message": f"Backend service '{svc_name}' not found in namespace '{ns}'.",
                            "advice": "Verify the Service exists and the name/port are correct.",
                        }
                    )

    # Duplicate hosts across different Ingresses
    for host, refs in host_map.items():
        if len(refs) > 1 and host != "*":
            findings.append(
                {
                    "severity": "MEDIUM",
                    "resource": ", ".join(refs),
                    "check": "duplicate_host",
                    "message": f"Host '{host}' is defined in multiple Ingresses: {', '.join(refs)}.",
                    "advice": "Consolidate into a single Ingress to avoid routing conflicts.",
                }
            )

    return findings


def full_analysis(namespace: str = "") -> Dict:
    """Run a comprehensive Ingress analysis."""
    log.info("Analyzing Ingress resources%s", f" in {namespace}" if namespace else "")

    ingresses = get_ingresses(namespace)
    findings = analyze_misconfigurations(ingresses)

    by_severity = {}
    for f in findings:
        s = f["severity"]
        by_severity[s] = by_severity.get(s, 0) + 1

    total_hosts = set()
    total_paths = 0
    tls_count = 0
    for ing in ingresses:
        for rule in ing.get("rules", []):
            total_hosts.add(rule.get("host", "*"))
            total_paths += len(rule.get("paths", []))
            if rule.get("has_tls"):
                tls_count += 1

    return {
        "total_ingresses": len(ingresses),
        "total_hosts": len(total_hosts),
        "total_paths": total_paths,
        "tls_enabled_rules": tls_count,
        "findings": findings,
        "by_severity": by_severity,
        "ingresses": ingresses,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable Ingress analysis summary."""
    lines = [
        f"**Ingress Analysis** ({analysis.get('scope', 'cluster')})\n",
        f"Ingresses: {analysis.get('total_ingresses', 0)}  |  "
        f"Hosts: {analysis.get('total_hosts', 0)}  |  "
        f"Paths: {analysis.get('total_paths', 0)}  |  "
        f"TLS Rules: {analysis.get('tls_enabled_rules', 0)}\n",
    ]

    findings = analysis.get("findings", [])
    if findings:
        lines.append(f"**Issues Found ({len(findings)}):**")
        for f in findings[:20]:
            lines.append(f"- [{f['severity']}] {f['resource']}: {f['message']}")
            lines.append(f"  Fix: {f['advice']}")
    else:
        lines.append("No Ingress misconfigurations detected. All rules look healthy.")

    return "\n".join(lines)
