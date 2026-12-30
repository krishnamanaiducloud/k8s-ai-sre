"""
dns_diagnostics.py  --  CoreDNS health and cluster DNS resolution diagnostics.

Checks CoreDNS pod health, resource usage, error rates in logs,
and verifies basic DNS resolution within the cluster. DNS failures
are a top-5 cause of application connectivity issues in Kubernetes.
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


def get_coredns_pods() -> List[Dict]:
    """Retrieve CoreDNS pod health and resource usage."""
    raw = _run("kubectl get pods -n kube-system -l k8s-app=kube-dns -o json")
    if not raw:
        return []

    pods = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})

            container_statuses = status.get("containerStatuses", [])
            restarts = sum(cs.get("restartCount", 0) for cs in container_statuses)
            ready_count = sum(1 for cs in container_statuses if cs.get("ready"))
            total_count = len(container_statuses)

            pods.append(
                {
                    "name": meta.get("name", ""),
                    "phase": status.get("phase", ""),
                    "node": status.get("hostIP", ""),
                    "ready": f"{ready_count}/{total_count}",
                    "restarts": restarts,
                    "is_healthy": status.get("phase") == "Running" and ready_count == total_count,
                }
            )
    except json.JSONDecodeError:
        pass

    return pods


def get_coredns_config() -> str:
    """Retrieve the active CoreDNS Corefile configuration."""
    raw = _run("kubectl get configmap coredns -n kube-system -o jsonpath='{.data.Corefile}'")
    return raw.strip("'") if raw else ""


def get_dns_service() -> Dict:
    """Get the kube-dns Service details."""
    raw = _run("kubectl get service kube-dns -n kube-system -o json")
    if not raw:
        return {}

    try:
        data = json.loads(raw)
        spec = data.get("spec", {})
        return {
            "cluster_ip": spec.get("clusterIP", ""),
            "ports": [
                {"name": p.get("name", ""), "port": p.get("port"), "protocol": p.get("protocol", "")}
                for p in spec.get("ports", [])
            ],
            "type": spec.get("type", ""),
        }
    except json.JSONDecodeError:
        return {}


def check_dns_resolution() -> Dict:
    """Test basic DNS resolution from within the cluster using a debug pod."""
    test_domains = [
        ("kubernetes.default.svc.cluster.local", "internal"),
        ("kube-dns.kube-system.svc.cluster.local", "internal"),
    ]

    results = []
    for domain, domain_type in test_domains:
        output = _run(
            f"kubectl run dns-test-{domain_type[:3]} --rm -i --restart=Never "
            f"--image=busybox:1.36 --timeout=15s -- nslookup {domain} 2>&1",
            timeout=20,
        )
        resolved = bool(output and "Address" in output and "NXDOMAIN" not in output)
        results.append(
            {
                "domain": domain,
                "type": domain_type,
                "resolved": resolved,
                "output": output[:300] if output else "no response",
            }
        )

    return {
        "tests": results,
        "all_passed": all(r["resolved"] for r in results),
    }


def analyze_coredns_logs(lines: int = 100) -> Dict:
    """Analyze recent CoreDNS logs for errors and performance issues."""
    raw = _run(f"kubectl logs -n kube-system -l k8s-app=kube-dns --tail={lines} --all-containers 2>/dev/null")
    if not raw:
        return {"error_count": 0, "warning_count": 0, "lines_analyzed": 0, "issues": []}

    log_lines = raw.splitlines()
    error_count = 0
    warning_count = 0
    servfail_count = 0
    timeout_count = 0
    issues = []

    for line in log_lines:
        lower = line.lower()
        if "error" in lower or "err" in lower:
            error_count += 1
        if "warning" in lower or "warn" in lower:
            warning_count += 1
        if "servfail" in lower:
            servfail_count += 1
        if "timeout" in lower or "i/o timeout" in lower:
            timeout_count += 1

    if servfail_count > 5:
        issues.append(
            {
                "type": "high_servfail",
                "count": servfail_count,
                "message": f"{servfail_count} SERVFAIL responses in recent logs — upstream DNS may be unreachable.",
            }
        )
    if timeout_count > 3:
        issues.append(
            {
                "type": "dns_timeouts",
                "count": timeout_count,
                "message": f"{timeout_count} DNS timeouts detected — check upstream forwarders and network.",
            }
        )
    if error_count > 10:
        issues.append(
            {
                "type": "high_error_rate",
                "count": error_count,
                "message": f"{error_count} errors in last {lines} log lines — CoreDNS may be under pressure.",
            }
        )

    return {
        "lines_analyzed": len(log_lines),
        "error_count": error_count,
        "warning_count": warning_count,
        "servfail_count": servfail_count,
        "timeout_count": timeout_count,
        "issues": issues,
    }


def get_dns_endpoints() -> Dict:
    """Check the kube-dns Endpoints to verify backends are registered."""
    raw = _run("kubectl get endpoints kube-dns -n kube-system -o json")
    if not raw:
        return {"ready_addresses": 0, "not_ready_addresses": 0}

    try:
        data = json.loads(raw)
        subsets = data.get("subsets", [])
        ready = sum(len(s.get("addresses", [])) for s in subsets)
        not_ready = sum(len(s.get("notReadyAddresses", [])) for s in subsets)
        return {"ready_addresses": ready, "not_ready_addresses": not_ready}
    except json.JSONDecodeError:
        return {"ready_addresses": 0, "not_ready_addresses": 0}


def full_diagnostics() -> Dict:
    """Run a comprehensive DNS health check."""
    log.info("Running cluster DNS diagnostics")

    pods = get_coredns_pods()
    service = get_dns_service()
    endpoints = get_dns_endpoints()
    log_analysis = analyze_coredns_logs()
    corefile = get_coredns_config()

    healthy_pods = sum(1 for p in pods if p.get("is_healthy"))
    total_restarts = sum(p.get("restarts", 0) for p in pods)

    overall_health = "HEALTHY"
    if healthy_pods == 0:
        overall_health = "CRITICAL"
    elif healthy_pods < len(pods):
        overall_health = "DEGRADED"
    elif log_analysis.get("issues"):
        overall_health = "WARNING"

    return {
        "overall_health": overall_health,
        "coredns_pods": pods,
        "healthy_pods": healthy_pods,
        "total_pods": len(pods),
        "total_restarts": total_restarts,
        "service": service,
        "endpoints": endpoints,
        "log_analysis": log_analysis,
        "corefile_length": len(corefile),
        "has_custom_corefile": "import" in corefile or "file" in corefile,
    }


def build_summary(report: Dict) -> str:
    """Build a human-readable DNS diagnostics summary."""
    lines = [
        f"**DNS Diagnostics: {report.get('overall_health', 'UNKNOWN')}**\n",
        f"CoreDNS Pods: {report.get('healthy_pods', 0)}/{report.get('total_pods', 0)} healthy  |  "
        f"Restarts: {report.get('total_restarts', 0)}\n",
    ]

    svc = report.get("service", {})
    if svc:
        lines.append(f"kube-dns Service: {svc.get('cluster_ip', 'N/A')}")

    ep = report.get("endpoints", {})
    lines.append(f"Endpoints: {ep.get('ready_addresses', 0)} ready, {ep.get('not_ready_addresses', 0)} not ready\n")

    log_data = report.get("log_analysis", {})
    if log_data.get("issues"):
        lines.append("**DNS Issues Detected:**")
        for issue in log_data["issues"]:
            lines.append(f"- {issue['message']}")
    else:
        lines.append("No DNS errors or warnings detected in recent logs.")

    return "\n".join(lines)
