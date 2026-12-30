"""
endpoint_health.py  --  Service endpoint readiness and stale endpoint detection.

Monitors Kubernetes Service endpoints to detect services with no ready
backends, partially ready endpoint slices, and services whose selectors
don't match any running pods. These issues cause silent request failures.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    """Shell out and return stdout. Swallows errors (returns empty string)."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except subprocess.TimeoutExpired:
        log.debug("timeout after %ds: %s", timeout, cmd[:80])
        return ""
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_endpoint_status(namespace: str = "") -> List[Dict]:
    """Retrieve all Service endpoints with readiness status."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    svc_raw = _run(f"kubectl get services {ns_flag} -o json")
    ep_raw = _run(f"kubectl get endpoints {ns_flag} -o json")

    if not svc_raw:
        return []

    ep_map = {}
    try:
        ep_data = json.loads(ep_raw) if ep_raw else {"items": []}
        for ep in ep_data.get("items", []):
            meta = ep.get("metadata", {})
            key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
            subsets = ep.get("subsets", [])
            ready_addrs = []
            not_ready_addrs = []
            for s in subsets:
                ready_addrs.extend(s.get("addresses", []))
                not_ready_addrs.extend(s.get("notReadyAddresses", []))
            ep_map[key] = {
                "ready_count": len(ready_addrs),
                "not_ready_count": len(not_ready_addrs),
                "ready_ips": [a.get("ip", "") for a in ready_addrs[:10]],
                "not_ready_ips": [a.get("ip", "") for a in not_ready_addrs[:10]],
            }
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

            if ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            if spec.get("clusterIP") == "None":
                continue  # headless service

            ep_info = ep_map.get(key, {"ready_count": 0, "not_ready_count": 0})
            selector = spec.get("selector", {})

            health = "healthy"
            if ep_info["ready_count"] == 0:
                health = "no_endpoints"
            elif ep_info["not_ready_count"] > 0:
                health = "partially_ready"

            services.append(
                {
                    "namespace": ns,
                    "name": name,
                    "type": spec.get("type", "ClusterIP"),
                    "selector": selector,
                    "ready_endpoints": ep_info["ready_count"],
                    "not_ready_endpoints": ep_info["not_ready_count"],
                    "health": health,
                    "ports": [
                        {
                            "port": p.get("port"),
                            "target_port": p.get("targetPort"),
                            "protocol": p.get("protocol", "TCP"),
                        }
                        for p in spec.get("ports", [])
                    ],
                }
            )
    except json.JSONDecodeError:
        pass

    return services


def find_selector_mismatches(namespace: str = "") -> List[Dict]:
    """Find Services whose selectors don't match any running pods."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    svc_raw = _run(f"kubectl get services {ns_flag} -o json")
    pod_raw = _run(f"kubectl get pods {ns_flag} -o json")

    if not svc_raw or not pod_raw:
        return []

    # Build pod label index
    pod_labels_by_ns = {}
    try:
        pod_data = json.loads(pod_raw)
        for pod in pod_data.get("items", []):
            meta = pod.get("metadata", {})
            ns = meta.get("namespace", "")
            labels = meta.get("labels", {})
            if ns not in pod_labels_by_ns:
                pod_labels_by_ns[ns] = []
            pod_labels_by_ns[ns].append(labels)
    except json.JSONDecodeError:
        pass

    mismatches = []
    try:
        svc_data = json.loads(svc_raw)
        for svc in svc_data.get("items", []):
            meta = svc.get("metadata", {})
            spec = svc.get("spec", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            selector = spec.get("selector", {})

            if not selector or ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue

            ns_pods = pod_labels_by_ns.get(ns, [])
            matching = sum(1 for labels in ns_pods if all(labels.get(k) == v for k, v in selector.items()))

            if matching == 0:
                mismatches.append(
                    {
                        "namespace": ns,
                        "name": name,
                        "selector": selector,
                        "issue": "No running pods match the Service selector.",
                    }
                )
    except json.JSONDecodeError:
        pass

    return mismatches


def full_analysis(namespace: str = "") -> Dict:
    """Run comprehensive endpoint health analysis."""
    log.info("Analyzing endpoint health%s", f" in {namespace}" if namespace else "")

    services = get_endpoint_status(namespace)
    mismatches = find_selector_mismatches(namespace)

    no_ep = [s for s in services if s["health"] == "no_endpoints"]
    partial = [s for s in services if s["health"] == "partially_ready"]
    healthy = [s for s in services if s["health"] == "healthy"]

    return {
        "total_services": len(services),
        "healthy": len(healthy),
        "no_endpoints": len(no_ep),
        "partially_ready": len(partial),
        "selector_mismatches": mismatches,
        "services_no_endpoints": no_ep,
        "services_partially_ready": partial,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable endpoint health summary."""
    lines = [
        f"**Endpoint Health** ({analysis.get('scope', 'cluster')})\n",
        f"Services: {analysis.get('total_services', 0)}  |  "
        f"Healthy: {analysis.get('healthy', 0)}  |  "
        f"No Endpoints: {analysis.get('no_endpoints', 0)}  |  "
        f"Partially Ready: {analysis.get('partially_ready', 0)}\n",
    ]

    no_ep = analysis.get("services_no_endpoints", [])
    if no_ep:
        lines.append(f"**Services with No Ready Endpoints ({len(no_ep)}):**")
        for s in no_ep[:15]:
            lines.append(f"- {s['namespace']}/{s['name']} ({s['type']}) — selector: {s['selector']}")
        lines.append("")

    partial = analysis.get("services_partially_ready", [])
    if partial:
        lines.append(f"**Partially Ready ({len(partial)}):**")
        for s in partial[:10]:
            lines.append(
                f"- {s['namespace']}/{s['name']}: {s['ready_endpoints']} ready, {s['not_ready_endpoints']} not ready"
            )
        lines.append("")

    mismatches = analysis.get("selector_mismatches", [])
    if mismatches:
        lines.append(f"**Selector Mismatches ({len(mismatches)}):**")
        for m in mismatches[:10]:
            lines.append(f"- {m['namespace']}/{m['name']}: {m['issue']}")

    if not no_ep and not partial and not mismatches:
        lines.append("All service endpoints are healthy and fully ready.")

    return "\n".join(lines)
