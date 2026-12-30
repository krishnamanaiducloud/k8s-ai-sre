"""
Network Policy & Lateral Movement Agent for K8s AI SRE platform.

Capabilities:
  - Identify pods with no NetworkPolicy covering them (open east-west traffic).
  - Map pod-to-pod allowed communication topology (namespace-aware).
  - Flag unexpected ingress/egress rules or missing deny-all defaults.
  - Cross-reference with CVE exposure surface from trivy_scanner.
  - Risk-score namespaces and pods for lateral-movement potential.

Environment variables:
  NETPOL_ENABLED        true/false  (default: true)
  NETPOL_IGNORED_NS     comma-sep   (default: kube-system,kube-public,kube-node-lease)
"""

import json
import logging
import os
import subprocess
import threading

import kubectl_tool as _kubectl_tool
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("NETPOL_ENABLED", "true").lower() != "false"
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("NETPOL_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None


# kubectlhelpers


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=timeout)


# DataGatherers


def _get_network_policies() -> List[Dict]:
    data = _kubectl_json(["get", "networkpolicies", "-A", "-o", "json"])
    return data.get("items", []) if data else []


def _get_pods() -> List[Dict]:
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        return []
    return [
        p
        for p in data.get("items", [])
        if p.get("metadata", {}).get("namespace", "") not in _IGNORED_NS
        and p.get("status", {}).get("phase", "") == "Running"
    ]


def _get_namespaces() -> List[Dict]:
    data = _kubectl_json(["get", "namespaces", "-o", "json"])
    if not data:
        return []
    return [ns for ns in data.get("items", []) if ns.get("metadata", {}).get("name", "") not in _IGNORED_NS]


def _get_services() -> List[Dict]:
    data = _kubectl_json(["get", "services", "-A", "-o", "json"])
    if not data:
        return []
    return [s for s in data.get("items", []) if s.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


# LabelMatching


def _labels_match(selector: Dict, labels: Dict) -> bool:
    """Check if a label selector matches a set of labels.
    selector is matchLabels-style {key: value} dict."""
    if not selector:
        return True  # empty selector matches all
    for k, v in selector.items():
        if labels.get(k) != v:
            return False
    return True


def _pod_selector_matches(pod_selector: Dict, pod_labels: Dict) -> bool:
    """Check if a NetworkPolicy podSelector matches a pod."""
    match_labels = pod_selector.get("matchLabels", {})
    if not match_labels and not pod_selector.get("matchExpressions"):
        return True  # empty selector = all pods in namespace
    return _labels_match(match_labels, pod_labels)


# NetworkPolicy Analysis


def _analyze_policy(policy: Dict) -> Dict:
    """Parse a NetworkPolicy into a structured analysis."""
    meta = policy.get("metadata", {})
    spec = policy.get("spec", {})
    name = meta.get("name", "")
    ns = meta.get("namespace", "")

    pod_selector = spec.get("podSelector", {})
    policy_types = spec.get("policyTypes", [])
    ingress_rules = spec.get("ingress", [])
    egress_rules = spec.get("egress", [])

    # Determine what this policy does
    is_deny_all_ingress = "Ingress" in policy_types and len(ingress_rules) == 0
    is_deny_all_egress = "Egress" in policy_types and len(egress_rules) == 0
    is_allow_all_ingress = "Ingress" in policy_types and ingress_rules == [{}]
    is_allow_all_egress = "Egress" in policy_types and egress_rules == [{}]
    selects_all_pods = not pod_selector.get("matchLabels") and not pod_selector.get("matchExpressions")

    # Flag issues
    flags = []
    if is_allow_all_ingress:
        flags.append("allows ALL ingress traffic")
    if is_allow_all_egress:
        flags.append("allows ALL egress traffic")

    # Check for overly permissive rules
    for i, rule in enumerate(ingress_rules):
        _from = rule.get("from", [])
        if not _from and rule != {}:
            flags.append(f"ingress rule {i}: no 'from' selector (allows all sources)")
        for peer in _from:
            if peer.get("namespaceSelector") == {} and not peer.get("podSelector"):
                flags.append(f"ingress rule {i}: namespaceSelector {{}} allows all namespaces")
            ip_block = peer.get("ipBlock", {})
            cidr = ip_block.get("cidr", "")
            if cidr == "0.0.0.0/0":
                flags.append(f"ingress rule {i}: ipBlock 0.0.0.0/0 (world-open)")

    for i, rule in enumerate(egress_rules):
        _to = rule.get("to", [])
        if not _to and rule != {}:
            flags.append(f"egress rule {i}: no 'to' selector (allows all destinations)")
        for peer in _to:
            if peer.get("namespaceSelector") == {} and not peer.get("podSelector"):
                flags.append(f"egress rule {i}: namespaceSelector {{}} allows all namespaces")
            ip_block = peer.get("ipBlock", {})
            cidr = ip_block.get("cidr", "")
            if cidr == "0.0.0.0/0":
                flags.append(f"egress rule {i}: ipBlock 0.0.0.0/0 (world-open egress)")

    return {
        "name": name,
        "namespace": ns,
        "pod_selector": pod_selector,
        "policy_types": policy_types,
        "ingress_rule_count": len(ingress_rules),
        "egress_rule_count": len(egress_rules),
        "is_deny_all_ingress": is_deny_all_ingress,
        "is_deny_all_egress": is_deny_all_egress,
        "is_allow_all_ingress": is_allow_all_ingress,
        "is_allow_all_egress": is_allow_all_egress,
        "selects_all_pods": selects_all_pods,
        "flags": flags,
        "has_issues": len(flags) > 0,
    }


# PodCoverage Analysis


def _compute_pod_coverage(
    pods: List[Dict], policies: List[Dict], analyzed: List[Dict]
) -> Tuple[List[Dict], List[Dict]]:
    """Determine which pods are covered by NetworkPolicies and which are exposed."""
    covered = []
    uncovered = []

    # Group policies by namespace
    ns_policies: Dict[str, List[Dict]] = defaultdict(list)
    for pol, ana in zip(policies, analyzed):
        ns = pol.get("metadata", {}).get("namespace", "")
        ns_policies[ns].append((pol, ana))

    for pod in pods:
        pod_meta = pod.get("metadata", {})
        pod_ns = pod_meta.get("namespace", "")
        pod_name = pod_meta.get("name", "")
        pod_labels = pod_meta.get("labels", {})
        pod_images = [c.get("image", "") for c in pod.get("spec", {}).get("containers", [])]

        # Check if any policy in this namespace selects this pod
        matching_policies = []
        has_ingress_policy = False
        has_egress_policy = False

        for pol, ana in ns_policies.get(pod_ns, []):
            sel = pol.get("spec", {}).get("podSelector", {})
            if _pod_selector_matches(sel, pod_labels):
                matching_policies.append(ana["name"])
                ptypes = pol.get("spec", {}).get("policyTypes", [])
                if "Ingress" in ptypes:
                    has_ingress_policy = True
                if "Egress" in ptypes:
                    has_egress_policy = True

        pod_info = {
            "namespace": pod_ns,
            "name": pod_name,
            "labels": pod_labels,
            "images": pod_images,
            "matching_policies": matching_policies,
            "has_ingress_policy": has_ingress_policy,
            "has_egress_policy": has_egress_policy,
        }

        if not matching_policies:
            pod_info["exposure"] = "fully_open"
            pod_info["risk"] = "high"
            pod_info["reason"] = "No NetworkPolicy covers this pod — all east-west traffic allowed"
            uncovered.append(pod_info)
        elif not has_ingress_policy:
            pod_info["exposure"] = "ingress_open"
            pod_info["risk"] = "medium"
            pod_info["reason"] = "No ingress policy — any pod can reach this workload"
            uncovered.append(pod_info)
        elif not has_egress_policy:
            pod_info["exposure"] = "egress_open"
            pod_info["risk"] = "low"
            pod_info["reason"] = "No egress policy — pod can initiate connections anywhere"
            covered.append(pod_info)
        else:
            pod_info["exposure"] = "controlled"
            pod_info["risk"] = "none"
            pod_info["reason"] = "Both ingress and egress policies applied"
            covered.append(pod_info)

    return covered, uncovered


# NamespaceDeny-All Defaults


def _check_deny_all_defaults(namespaces: List[Dict], analyzed: List[Dict]) -> List[Dict]:
    """Check which namespaces are missing deny-all default policies."""
    # Group analyzed policies by namespace
    ns_has_deny_ingress: Dict[str, bool] = defaultdict(lambda: False)
    ns_has_deny_egress: Dict[str, bool] = defaultdict(lambda: False)

    for ana in analyzed:
        ns = ana["namespace"]
        if ana["is_deny_all_ingress"] and ana["selects_all_pods"]:
            ns_has_deny_ingress[ns] = True
        if ana["is_deny_all_egress"] and ana["selects_all_pods"]:
            ns_has_deny_egress[ns] = True

    results = []
    for ns_obj in namespaces:
        ns_name = ns_obj.get("metadata", {}).get("name", "")
        has_deny_in = ns_has_deny_ingress[ns_name]
        has_deny_eg = ns_has_deny_egress[ns_name]

        if has_deny_in and has_deny_eg:
            status = "secured"
        elif has_deny_in:
            status = "missing_egress_deny"
        elif has_deny_eg:
            status = "missing_ingress_deny"
        else:
            status = "no_default_deny"

        issues = []
        if not has_deny_in:
            issues.append("Missing default deny-all ingress policy")
        if not has_deny_eg:
            issues.append("Missing default deny-all egress policy")

        results.append(
            {
                "namespace": ns_name,
                "has_deny_all_ingress": has_deny_in,
                "has_deny_all_egress": has_deny_eg,
                "status": status,
                "issues": issues,
            }
        )

    results.sort(
        key=lambda x: (
            0 if x["status"] == "no_default_deny" else 1 if x["status"].startswith("missing") else 2,
            x["namespace"],
        )
    )
    return results


# CommunicationTopology


def _build_topology(pods: List[Dict], policies: List[Dict], services: List[Dict]) -> Dict:
    """Build a pod/namespace communication topology based on NetworkPolicies."""
    # Nodes: each namespace as a group, pods within
    ns_pods: Dict[str, List[Dict]] = defaultdict(list)
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        name = pod.get("metadata", {}).get("name", "")
        labels = pod.get("metadata", {}).get("labels", {})
        images = [c.get("image", "") for c in pod.get("spec", {}).get("containers", [])]
        ns_pods[ns].append({"name": name, "labels": labels, "images": images})

    # Edges: from policy ingress/egress rules
    edges = []
    for pol in policies:
        pol_ns = pol.get("metadata", {}).get("namespace", "")
        pol_name = pol.get("metadata", {}).get("name", "")
        spec = pol.get("spec", {})
        pod_selector = spec.get("podSelector", {})
        ptypes = spec.get("policyTypes", [])

        # Target pods (selected by this policy)
        target_label = _selector_label(pod_selector)

        # Ingress edges: who can reach the selected pods
        for rule in spec.get("ingress", []):
            for peer in rule.get("from", []):
                src = _peer_label(peer, pol_ns)
                ports = _ports_label(rule.get("ports", []))
                edges.append(
                    {
                        "from": src,
                        "to": f"{pol_ns}/{target_label}",
                        "direction": "ingress",
                        "ports": ports,
                        "policy": f"{pol_ns}/{pol_name}",
                    }
                )

        # Egress edges: where selected pods can go
        for rule in spec.get("egress", []):
            for peer in rule.get("to", []):
                dst = _peer_label(peer, pol_ns)
                ports = _ports_label(rule.get("ports", []))
                edges.append(
                    {
                        "from": f"{pol_ns}/{target_label}",
                        "to": dst,
                        "direction": "egress",
                        "ports": ports,
                        "policy": f"{pol_ns}/{pol_name}",
                    }
                )

    # Build namespace nodes for visualization
    nodes = []
    for ns, pod_list in sorted(ns_pods.items()):
        nodes.append(
            {
                "id": ns,
                "type": "namespace",
                "pod_count": len(pod_list),
                "pods": [p["name"] for p in pod_list[:20]],
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "namespace_count": len(ns_pods),
        "pod_count": sum(len(v) for v in ns_pods.values()),
        "edge_count": len(edges),
    }


def _selector_label(selector: Dict) -> str:
    """Human-readable label for a podSelector."""
    ml = selector.get("matchLabels", {})
    if not ml and not selector.get("matchExpressions"):
        return "*"
    return ",".join(f"{k}={v}" for k, v in sorted(ml.items()))


def _peer_label(peer: Dict, default_ns: str) -> str:
    """Human-readable label for an ingress/egress peer."""
    parts = []
    ns_sel = peer.get("namespaceSelector")
    pod_sel = peer.get("podSelector")
    ip_block = peer.get("ipBlock")

    if ip_block:
        cidr = ip_block.get("cidr", "?")
        excepts = ip_block.get("except", [])
        label = f"CIDR:{cidr}"
        if excepts:
            label += f" except {','.join(excepts)}"
        return label

    if ns_sel is not None:
        ns_ml = ns_sel.get("matchLabels", {})
        if not ns_ml:
            parts.append("*ns*")
        else:
            parts.append("ns:" + ",".join(f"{k}={v}" for k, v in sorted(ns_ml.items())))
    else:
        parts.append(default_ns)

    if pod_sel is not None:
        pod_ml = pod_sel.get("matchLabels", {})
        if not pod_ml:
            parts.append("*pods*")
        else:
            parts.append(",".join(f"{k}={v}" for k, v in sorted(pod_ml.items())))

    return "/".join(parts) if parts else "?"


def _ports_label(ports: List[Dict]) -> str:
    """Human-readable ports label."""
    if not ports:
        return "all"
    parts = []
    for p in ports:
        proto = p.get("protocol", "TCP")
        port = p.get("port", "?")
        parts.append(f"{proto}/{port}")
    return ",".join(parts)


# CVECross-Reference


def _cross_reference_cves(uncovered_pods: List[Dict]) -> List[Dict]:
    """Cross-reference exposed pods with CVE data from trivy_scanner.
    Returns pods with high CVE exposure AND no network policy protection."""
    try:
        import trivy_scanner

        if not trivy_scanner.is_available():
            return []
    except ImportError:
        return []

    at_risk = []
    # Scan a subset of unique images from uncovered pods
    scanned_images: Dict[str, Dict] = {}
    images_to_scan: Set[str] = set()

    for pod in uncovered_pods:
        for img in pod.get("images", []):
            if img and img not in scanned_images:
                images_to_scan.add(img)

    # Limit to 10 images to avoid long scan times
    for img in sorted(images_to_scan)[:10]:
        try:
            result = trivy_scanner.scan_image(img, limit=5)
            scanned_images[img] = result
        except Exception:
            scanned_images[img] = {"error": "scan failed"}

    # Build cross-reference
    for pod in uncovered_pods:
        pod_cves = []
        total_critical = 0
        total_high = 0

        for img in pod.get("images", []):
            scan = scanned_images.get(img, {})
            if scan.get("error"):
                continue
            for row in trivy_scanner.findings(scan):
                total_critical += int(row["severity"] == "CRITICAL")
                total_high += int(row["severity"] == "HIGH")
                pod_cves.append(row)

        if total_critical > 0 or total_high > 0:
            at_risk.append(
                {
                    "namespace": pod["namespace"],
                    "name": pod["name"],
                    "exposure": pod["exposure"],
                    "network_risk": pod["risk"],
                    "images": pod["images"],
                    "cve_critical": total_critical,
                    "cve_high": total_high,
                    "cve_total": len(pod_cves),
                    "top_cves": pod_cves[:10],
                    "combined_risk": "critical" if total_critical > 0 else "high",
                    "reason": (
                        f"Pod has no network policy AND {total_critical} critical + "
                        f"{total_high} high CVEs — prime lateral movement target"
                    ),
                }
            )

    at_risk.sort(key=lambda x: (-x["cve_critical"], -x["cve_high"]))
    return at_risk


# MainAnalysis


def run_analysis(include_cve_crossref: bool = True, *, persist: bool = True) -> Dict:
    """Full network policy analysis: coverage, topology, flags, CVE cross-ref."""
    global _last_analysis

    now = datetime.now(timezone.utc).isoformat()

    # Gather data
    raw_policies = _get_network_policies()
    pods = _get_pods()
    namespaces = _get_namespaces()
    services = _get_services()

    # Analyze each policy
    analyzed_policies = [_analyze_policy(p) for p in raw_policies]

    # Pod coverage
    covered, uncovered = _compute_pod_coverage(pods, raw_policies, analyzed_policies)

    # Namespace deny-all checks
    ns_defaults = _check_deny_all_defaults(namespaces, analyzed_policies)

    # Topology
    topology = _build_topology(pods, raw_policies, services)

    # Flagged policies (with issues)
    flagged = [a for a in analyzed_policies if a["has_issues"]]

    # CVE cross-reference (only for uncovered pods)
    cve_crossref = []
    if include_cve_crossref and uncovered:
        cve_crossref = _cross_reference_cves(uncovered)

    # Stats
    ns_without_deny = [n for n in ns_defaults if n["status"] == "no_default_deny"]
    ns_partial = [n for n in ns_defaults if n["status"].startswith("missing")]

    analysis = {
        "ts": now,
        "total_policies": len(raw_policies),
        "total_pods": len(pods),
        "total_namespaces": len(namespaces),
        "total_services": len(services),
        "covered_pods": len(covered),
        "uncovered_pods": len(uncovered),
        "coverage_pct": round(len(covered) / max(len(pods), 1) * 100),
        "flagged_policy_count": len(flagged),
        "ns_without_deny_all": len(ns_without_deny),
        "ns_partial_deny": len(ns_partial),
        "cve_at_risk_count": len(cve_crossref),
        "policies": analyzed_policies,
        "covered": covered[:100],
        "uncovered": uncovered[:100],
        "namespace_defaults": ns_defaults,
        "flagged_policies": flagged,
        "topology": topology,
        "cve_crossref": cve_crossref,
        "inventory_only": not include_cve_crossref,
    }

    if persist:
        with _lock:
            _last_analysis = analysis

    log.info(
        "netpol: analysis complete — %d policies, %d/%d pods covered, "
        "%d flagged, %d ns without deny-all, %d CVE-at-risk",
        len(raw_policies),
        len(covered),
        len(pods),
        len(flagged),
        len(ns_without_deny),
        len(cve_crossref),
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    """Concise summary without full pod/policy lists."""
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "total_policies": a["total_policies"],
        "total_pods": a["total_pods"],
        "total_namespaces": a["total_namespaces"],
        "covered_pods": a["covered_pods"],
        "uncovered_pods": a["uncovered_pods"],
        "coverage_pct": a["coverage_pct"],
        "flagged_policy_count": a["flagged_policy_count"],
        "ns_without_deny_all": a["ns_without_deny_all"],
        "ns_partial_deny": a["ns_partial_deny"],
        "cve_at_risk_count": a["cve_at_risk_count"],
    }


def get_uncovered_pods() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("uncovered", [])


def get_flagged_policies() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("flagged_policies", [])


def get_topology() -> Dict:
    if not _last_analysis:
        return {"nodes": [], "edges": [], "namespace_count": 0, "pod_count": 0, "edge_count": 0}
    return _last_analysis.get("topology", {})


def get_cve_crossref() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("cve_crossref", [])


# LLMSummary


def build_llm_summary() -> str:
    """Build LLM-injectable network policy posture narrative."""
    a = _last_analysis
    if not a:
        return "NETWORK POLICY: No analysis data available. Run a network policy analysis first."

    lines = [
        f"NETWORK POLICY & LATERAL MOVEMENT ANALYSIS — {a['ts'][:16]}",
        "",
        "COVERAGE:",
        f"  NetworkPolicies: {a['total_policies']}",
        f"  Pods: {a['total_pods']} ({a['covered_pods']} covered, {a['uncovered_pods']} exposed)",
        f"  Coverage: {a['coverage_pct']}%",
        f"  Flagged policies (overly permissive): {a['flagged_policy_count']}",
        "",
        "NAMESPACE DEFAULTS:",
        f"  Namespaces without deny-all: {a['ns_without_deny_all']}",
        f"  Namespaces with partial deny: {a['ns_partial_deny']}",
    ]

    # Uncovered pods
    uncovered = a.get("uncovered", [])
    if uncovered:
        lines.append(f"\nEXPOSED PODS ({len(uncovered)}):")
        for p in uncovered[:15]:
            lines.append(f"  [{p['risk'].upper()}] {p['namespace']}/{p['name']}  exposure={p['exposure']}")
            lines.append(f"    → {p['reason']}")

    # Flagged policies
    flagged = a.get("flagged_policies", [])
    if flagged:
        lines.append(f"\nFLAGGED POLICIES ({len(flagged)}):")
        for f in flagged[:10]:
            lines.append(f"  {f['namespace']}/{f['name']}:")
            for flag in f["flags"][:3]:
                lines.append(f"    ⚠ {flag}")

    # Namespace defaults
    ns_defaults = a.get("namespace_defaults", [])
    bad_ns = [n for n in ns_defaults if n["status"] != "secured"]
    if bad_ns:
        lines.append(f"\nNAMESPACES MISSING DENY-ALL ({len(bad_ns)}):")
        for n in bad_ns[:10]:
            lines.append(f"  {n['namespace']}: {', '.join(n['issues'])}")

    # CVE cross-reference
    cve = a.get("cve_crossref", [])
    if cve:
        lines.append(f"\nCVE-EXPOSED PODS WITHOUT NETWORK POLICY ({len(cve)}):")
        for c in cve[:10]:
            lines.append(
                f"  [{c['combined_risk'].upper()}] {c['namespace']}/{c['name']}"
                f"  — {c['cve_critical']} critical + {c['cve_high']} high CVEs"
            )
            lines.append(f"    → {c['reason']}")

    # Topology summary
    topo = a.get("topology", {})
    if topo:
        lines.append("\nTOPOLOGY:")
        lines.append(f"  Namespaces: {topo.get('namespace_count', 0)}")
        lines.append(f"  Communication edges: {topo.get('edge_count', 0)}")

    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
