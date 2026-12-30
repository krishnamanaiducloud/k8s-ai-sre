"""
Multi-Cluster Federation Agent for K8s AI SRE platform.

Aggregate health, vuln, compliance, and cost signals across clusters.
Rank clusters by risk score (weighted scoring).
Enable cross-cluster queries: "show me all clusters running image X".
"""

import json
import logging
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("MULTI_CLUSTER_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_analysis: Optional[Dict] = None

# Weights for risk scoring
_RISK_WEIGHTS = {
    "critical_vulns": 10,
    "high_vulns": 5,
    "compliance_failures": 8,
    "unhealthy_pods_pct": 3,
    "oom_incidents": 6,
    "crashloop_incidents": 4,
    "shadow_deployments": 3,
    "failed_applies": 7,
    "no_network_policy_pct": 2,
    "unsigned_images_pct": 4,
    "eol_images": 6,
    "hpa_at_max": 2,
    "quota_critical": 5,
}


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    try:
        r = subprocess.run(["kubectl"] + args, capture_output=True, timeout=timeout, encoding="utf-8", errors="replace")
        if r.returncode != 0:
            log.warning(
                "mc kubectl %s failed (rc=%d): %s", " ".join(args[:3]), r.returncode, (r.stderr or "").strip()[:200]
            )
            return None
        if r.stdout and r.stdout.strip():
            return json.loads(r.stdout)
    except FileNotFoundError:
        log.error("mc: kubectl not found in PATH")
    except subprocess.TimeoutExpired:
        log.error("mc: kubectl timed out for %s", " ".join(args[:3]))
    except Exception as exc:
        log.error("mc: kubectl error for %s: %s", " ".join(args[:3]), exc)
    return None


def _get_cluster_contexts() -> List[str]:
    """Get all kubectl contexts."""
    try:
        r = subprocess.run(
            ["kubectl", "config", "get-contexts", "-o", "name"],
            capture_output=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
        if r.returncode == 0:
            return [c.strip() for c in (r.stdout or "").strip().splitlines() if c.strip()]
    except Exception as exc:
        log.warning("mc: get-contexts failed: %s", exc)
    return []


def _get_current_context() -> str:
    try:
        r = subprocess.run(
            ["kubectl", "config", "current-context"],
            capture_output=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
        return (r.stdout or "").strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _collect_cluster_signals(context: str) -> Dict:
    """Collect health, vuln, compliance signals for one cluster context."""
    signals = {
        "context": context,
        "reachable": False,
        "node_count": 0,
        "pod_total": 0,
        "pod_running": 0,
        "pod_failed": 0,
        "namespaces": 0,
        "critical_vulns": 0,
        "high_vulns": 0,
        "compliance_failures": 0,
        "crashloops": 0,
        "oomkilled": 0,
        "shadow_deployments": 0,
        "failed_applies": 0,
        "unsigned_images": 0,
        "eol_images": 0,
        "hpa_at_max": 0,
        "quota_critical": 0,
        "images": [],
    }

    # Skip --context for current context / in-cluster to avoid kind/tunnel issues
    current = _get_current_context()
    ctx_args = _context_args(context, current)

    # Nodes
    data = _kubectl_json(["get", "nodes", "-o", "json"] + ctx_args)
    if not data:
        return signals
    signals["reachable"] = True
    signals["node_count"] = len(data.get("items", []))

    # Pods
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"] + ctx_args)
    if data:
        pods = data.get("items", [])
        signals["pod_total"] = len(pods)
        for pod in pods:
            phase = pod.get("status", {}).get("phase", "")
            if phase == "Running":
                signals["pod_running"] += 1
            elif phase == "Failed":
                signals["pod_failed"] += 1

            # Collect images
            for cs in pod.get("status", {}).get("containerStatuses", []):
                img = cs.get("image", "")
                if img and img not in signals["images"]:
                    signals["images"].append(img)

                # Crashloops
                if cs.get("state", {}).get("waiting", {}).get("reason") == "CrashLoopBackOff":
                    signals["crashloops"] += 1
                # OOM
                for st in [cs.get("state", {}), cs.get("lastState", {})]:
                    term = st.get("terminated", {})
                    if term.get("reason") == "OOMKilled" or term.get("exitCode") == 137:
                        signals["oomkilled"] += 1
                        break

    # Namespaces
    data = _kubectl_json(["get", "namespaces", "-o", "json"] + ctx_args)
    if data:
        signals["namespaces"] = len(data.get("items", []))

    # HPAs at max
    data = _kubectl_json(["get", "hpa", "-A", "-o", "json"] + ctx_args)
    if data:
        for hpa in data.get("items", []):
            status = hpa.get("status", {})
            spec = hpa.get("spec", {})
            if status.get("currentReplicas", 0) >= spec.get("maxReplicas", 999):
                signals["hpa_at_max"] += 1

    # Quota critical
    data = _kubectl_json(["get", "resourcequotas", "-A", "-o", "json"] + ctx_args)
    if data:
        for q in data.get("items", []):
            hard = q.get("status", {}).get("hard", {})
            used = q.get("status", {}).get("used", {})
            for key in hard:
                try:
                    h = float(hard[key]) if hard[key].replace(".", "").isdigit() else 0
                    u = float(used.get(key, "0")) if used.get(key, "0").replace(".", "").isdigit() else 0
                    if h > 0 and u / h >= 0.9:
                        signals["quota_critical"] += 1
                        break
                except (ValueError, ZeroDivisionError):
                    continue

    # Leverage existing module caches if current context or in-cluster
    if context == current or context == "in-cluster" or not context:
        _enrich_from_local_modules(signals)

    return signals


def _enrich_from_local_modules(signals: Dict) -> None:
    """Enrich signals from in-process module caches for the current context."""
    try:
        import incident_runbook

        ir = incident_runbook.get_summary()
        if ir.get("scanned"):
            signals["crashloops"] = max(signals["crashloops"], ir.get("crashloop_count", 0))
            signals["oomkilled"] = max(signals["oomkilled"], ir.get("oomkilled_count", 0))
    except Exception:
        pass

    try:
        import supply_chain

        sc = supply_chain.get_summary()
        if sc.get("scanned"):
            signals["unsigned_images"] = sc.get("unsigned_count", 0)
            signals["eol_images"] = sc.get("eol_count", 0)
    except Exception:
        pass

    try:
        import gitops_reconcile

        gr = gitops_reconcile.get_summary()
        if gr.get("scanned"):
            signals["shadow_deployments"] = gr.get("shadow_count", 0)
            signals["failed_applies"] = gr.get("failed_count", 0)
    except Exception:
        pass

    try:
        import compliance as _comp

        cs = _comp.get_summary() if hasattr(_comp, "get_summary") else {}
        if cs:
            signals["compliance_failures"] = cs.get("total_failures", 0)
    except Exception:
        pass


def _compute_risk_score(signals: Dict) -> Tuple[float, str, Dict]:
    """Compute weighted risk score for a cluster."""
    if not signals.get("reachable"):
        return 100.0, "critical", {"unreachable": 100}

    components = {}
    total = 0.0
    max_possible = 0.0

    pod_total = max(signals["pod_total"], 1)
    unhealthy_pct = (pod_total - signals["pod_running"]) / pod_total * 100

    score_inputs = {
        "critical_vulns": min(signals.get("critical_vulns", 0), 50),
        "high_vulns": min(signals.get("high_vulns", 0), 100),
        "compliance_failures": min(signals.get("compliance_failures", 0), 50),
        "unhealthy_pods_pct": min(unhealthy_pct, 100),
        "oom_incidents": min(signals.get("oomkilled", 0), 20),
        "crashloop_incidents": min(signals.get("crashloops", 0), 20),
        "shadow_deployments": min(signals.get("shadow_deployments", 0), 20),
        "failed_applies": min(signals.get("failed_applies", 0), 20),
        "unsigned_images_pct": 0,
        "eol_images": min(signals.get("eol_images", 0), 20),
        "hpa_at_max": min(signals.get("hpa_at_max", 0), 10),
        "quota_critical": min(signals.get("quota_critical", 0), 10),
    }

    for key, value in score_inputs.items():
        weight = _RISK_WEIGHTS.get(key, 1)
        contribution = value * weight
        components[key] = round(contribution, 1)
        total += contribution
        max_possible += weight * 50  # normalize cap

    # Normalize to 0-100
    score = min(total / max(max_possible, 1) * 100, 100)
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"

    return round(score, 1), level, components


def _search_image_across_clusters(clusters: List[Dict], image_query: str) -> List[Dict]:
    """Search for a specific image across all clusters."""
    results = []
    query_lower = image_query.lower()
    for cluster in clusters:
        for img in cluster.get("signals", {}).get("images", []):
            if query_lower in img.lower():
                results.append(
                    {
                        "cluster": cluster["context"],
                        "image": img,
                        "risk_score": cluster.get("risk_score", 0),
                    }
                )
    return results


# ── Main Analysis ────────────────────────────────────────────────────────────


def run_analysis(contexts: Optional[List[str]] = None) -> Dict:
    global _last_analysis
    now = datetime.now(timezone.utc).isoformat()

    if not contexts:
        contexts = _federated_contexts()
    if not contexts:
        # Single cluster mode — try current context or in-cluster
        current = _get_current_context()
        if current:
            contexts = [current]
        else:
            # Running inside a pod with ServiceAccount — no kubeconfig contexts
            # Use empty string as sentinel for "current/in-cluster"
            contexts = ["in-cluster"]

    clusters = []
    for ctx in contexts:
        signals = _collect_cluster_signals(ctx)
        score, level, components = _compute_risk_score(signals)
        clusters.append(
            {
                "context": ctx,
                "reachable": signals["reachable"],
                "signals": signals,
                "risk_score": score,
                "risk_level": level,
                "risk_components": components,
            }
        )

    clusters.sort(key=lambda x: -x["risk_score"])

    # Aggregates
    total_nodes = sum(c["signals"]["node_count"] for c in clusters)
    total_pods = sum(c["signals"]["pod_total"] for c in clusters)
    reachable = len([c for c in clusters if c["reachable"]])
    avg_risk = sum(c["risk_score"] for c in clusters) / max(len(clusters), 1)

    analysis = {
        "ts": now,
        "cluster_count": len(clusters),
        "reachable": reachable,
        "total_nodes": total_nodes,
        "total_pods": total_pods,
        "avg_risk_score": round(avg_risk, 1),
        "clusters": clusters,
    }

    with _lock:
        _last_analysis = analysis
    log.info("multi_cluster: %d clusters, avg risk=%.1f", len(clusters), avg_risk)
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "cluster_count": a["cluster_count"],
        "reachable": a["reachable"],
        "total_nodes": a["total_nodes"],
        "total_pods": a["total_pods"],
        "avg_risk_score": a["avg_risk_score"],
        "clusters": [
            {
                "context": c["context"],
                "reachable": c["reachable"],
                "risk_score": c["risk_score"],
                "risk_level": c["risk_level"],
                "nodes": c["signals"]["node_count"],
                "pods": c["signals"]["pod_total"],
            }
            for c in a["clusters"]
        ],
    }


def search_image(query: str) -> List[Dict]:
    if not _last_analysis:
        return []
    return _search_image_across_clusters(_last_analysis["clusters"], query)


def build_llm_summary() -> str:
    a = _last_analysis
    if not a:
        return "MULTI-CLUSTER: No data. Run analysis first."
    lines = [
        f"MULTI-CLUSTER FEDERATION — {a['ts'][:16]}",
        f"Clusters: {a['cluster_count']} ({a['reachable']} reachable)",
        f"Total nodes: {a['total_nodes']}, pods: {a['total_pods']}",
        f"Avg risk score: {a['avg_risk_score']}/100",
        "",
    ]
    for c in a["clusters"]:
        s = c["signals"]
        lines.append(
            f"  [{c['risk_level'].upper()}] {c['context']}: score={c['risk_score']} "
            f"nodes={s['node_count']} pods={s['pod_total']} "
            f"crashloops={s['crashloops']} oom={s['oomkilled']} "
            f"shadows={s['shadow_deployments']} failed_applies={s['failed_applies']}"
        )
    return "\n".join(lines)


_last_tenant_analysis: Optional[Dict] = None


def _collect_tenant_config(context: str) -> Dict:
    """Collect tenant isolation config for a single cluster context."""
    current = _get_current_context()
    ctx_args = _context_args(context, current)
    tenant = {
        "context": context,
        "reachable": False,
        "namespaces": [],
        "resource_quotas": [],
        "limit_ranges": [],
        "network_policies": [],
        "rbac_summary": {
            "cluster_roles": 0,
            "roles": 0,
            "cluster_role_bindings": 0,
            "role_bindings": 0,
        },
        "isolation_score": 0,
        "isolation_issues": [],
        "crds": [],
        "total_user_ns": 0,
        "total_system_ns": 0,
        "crd_count": 0,
        "ns_quota_coverage": 0,
        "ns_limits_coverage": 0,
        "ns_netpol_coverage": 0,
    }

    # Namespaces with labels/annotations (tenant boundary)
    data = _kubectl_json(["get", "namespaces", "-o", "json"] + ctx_args)
    if not data:
        return tenant
    tenant["reachable"] = True

    ns_items = data.get("items", [])
    for ns in ns_items:
        meta = ns.get("metadata", {})
        name = meta.get("name", "")
        labels = meta.get("labels", {})
        annotations = meta.get("annotations", {})
        phase = ns.get("status", {}).get("phase", "Active")
        tenant["namespaces"].append(
            {
                "name": name,
                "labels": labels,
                "annotations": {k: v for k, v in list(annotations.items())[:10]},
                "phase": phase,
                "is_system": name.startswith("kube-") or name in ("default", "local-path-storage"),
            }
        )

    user_ns = [n for n in tenant["namespaces"] if not n["is_system"]]

    # Resource Quotas per namespace
    data = _kubectl_json(["get", "resourcequotas", "-A", "-o", "json"] + ctx_args)
    ns_with_quota = set()
    if data:
        for q in data.get("items", []):
            ns = q.get("metadata", {}).get("namespace", "")
            name = q.get("metadata", {}).get("name", "")
            hard = q.get("status", {}).get("hard", {})
            used = q.get("status", {}).get("used", {})
            ns_with_quota.add(ns)
            utilization = {}
            for k in hard:
                try:
                    h = _parse_resource_value(hard[k])
                    u = _parse_resource_value(used.get(k, "0"))
                    utilization[k] = round(u / h * 100, 1) if h > 0 else 0
                except (ValueError, ZeroDivisionError):
                    pass
            tenant["resource_quotas"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "hard": hard,
                    "used": used,
                    "utilization": utilization,
                }
            )

    # LimitRanges
    data = _kubectl_json(["get", "limitranges", "-A", "-o", "json"] + ctx_args)
    ns_with_limits = set()
    if data:
        for lr in data.get("items", []):
            ns = lr.get("metadata", {}).get("namespace", "")
            name = lr.get("metadata", {}).get("name", "")
            ns_with_limits.add(ns)
            limits = []
            for item in lr.get("spec", {}).get("limits", []):
                limits.append(
                    {
                        "type": item.get("type", ""),
                        "default": item.get("default", {}),
                        "defaultRequest": item.get("defaultRequest", {}),
                        "max": item.get("max", {}),
                        "min": item.get("min", {}),
                    }
                )
            tenant["limit_ranges"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "limits": limits,
                }
            )

    # Network Policies
    data = _kubectl_json(["get", "networkpolicies", "-A", "-o", "json"] + ctx_args)
    ns_with_netpol = set()
    if data:
        for np_item in data.get("items", []):
            ns = np_item.get("metadata", {}).get("namespace", "")
            name = np_item.get("metadata", {}).get("name", "")
            ns_with_netpol.add(ns)
            spec = np_item.get("spec", {})
            policy_types = spec.get("policyTypes", [])
            tenant["network_policies"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "policy_types": policy_types,
                    "pod_selector": spec.get("podSelector", {}),
                    "ingress_rules": len(spec.get("ingress", [])),
                    "egress_rules": len(spec.get("egress", [])),
                }
            )

    # RBAC counts
    for resource, key in [
        ("clusterroles", "cluster_roles"),
        ("roles", "roles"),
        ("clusterrolebindings", "cluster_role_bindings"),
        ("rolebindings", "role_bindings"),
    ]:
        args_list = ["get", resource, "-o", "json"]
        if resource in ("roles", "rolebindings"):
            args_list.insert(2, "-A")
        data = _kubectl_json(args_list + ctx_args)
        if data:
            tenant["rbac_summary"][key] = len(data.get("items", []))

    # CRDs
    data = _kubectl_json(["get", "crds", "-o", "json"] + ctx_args)
    if data:
        for crd in data.get("items", []):
            meta = crd.get("metadata", {})
            spec = crd.get("spec", {})
            tenant["crds"].append(
                {
                    "name": meta.get("name", ""),
                    "group": spec.get("group", ""),
                    "scope": spec.get("scope", ""),
                    "kind": spec.get("names", {}).get("kind", ""),
                    "versions": [v.get("name", "") for v in spec.get("versions", [])],
                }
            )

    # Isolation scoring
    score = 0
    issues = []
    total_user_ns = len(user_ns)

    if total_user_ns > 0:
        # Quota coverage
        ns_without_quota = [n["name"] for n in user_ns if n["name"] not in ns_with_quota]
        quota_coverage = (total_user_ns - len(ns_without_quota)) / total_user_ns * 100
        if quota_coverage >= 80:
            score += 25
        elif quota_coverage >= 50:
            score += 15
        else:
            issues.append(
                f"{len(ns_without_quota)} namespace(s) missing ResourceQuota: {', '.join(ns_without_quota[:5])}"
            )

        # LimitRange coverage
        ns_without_limits = [n["name"] for n in user_ns if n["name"] not in ns_with_limits]
        limits_coverage = (total_user_ns - len(ns_without_limits)) / total_user_ns * 100
        if limits_coverage >= 80:
            score += 15
        elif limits_coverage >= 50:
            score += 8
        else:
            issues.append(
                f"{len(ns_without_limits)} namespace(s) missing LimitRange: {', '.join(ns_without_limits[:5])}"
            )

        # NetworkPolicy coverage
        ns_without_netpol = [n["name"] for n in user_ns if n["name"] not in ns_with_netpol]
        netpol_coverage = (total_user_ns - len(ns_without_netpol)) / total_user_ns * 100
        if netpol_coverage >= 80:
            score += 30
        elif netpol_coverage >= 50:
            score += 15
        else:
            issues.append(
                f"{len(ns_without_netpol)} namespace(s) missing NetworkPolicy: {', '.join(ns_without_netpol[:5])}"
            )

        # RBAC presence
        if tenant["rbac_summary"]["role_bindings"] >= total_user_ns:
            score += 15
        elif tenant["rbac_summary"]["role_bindings"] > 0:
            score += 8
        else:
            issues.append("No RoleBindings found — namespaces may share permissions")

        # Namespace labels (tenant identification)
        labeled = sum(
            1
            for n in user_ns
            if any(
                k in (n.get("labels", {}) or {})
                for k in (
                    "tenant",
                    "team",
                    "environment",
                    "app.kubernetes.io/part-of",
                    "app.kubernetes.io/managed-by",
                    "owner",
                )
            )
        )
        if labeled >= total_user_ns * 0.8:
            score += 15
        elif labeled > 0:
            score += 5
        else:
            issues.append("Namespaces lack tenant/team labels for ownership tracking")
    else:
        issues.append("No user namespaces found — only system namespaces present")

    tenant["isolation_score"] = min(score, 100)
    tenant["isolation_issues"] = issues
    tenant["ns_quota_coverage"] = (
        round((total_user_ns - len(ns_without_quota)) / max(total_user_ns, 1) * 100, 1) if total_user_ns > 0 else 0
    )
    tenant["ns_netpol_coverage"] = (
        round((total_user_ns - len(ns_without_netpol)) / max(total_user_ns, 1) * 100, 1) if total_user_ns > 0 else 0
    )
    tenant["ns_limits_coverage"] = (
        round((total_user_ns - len(ns_without_limits)) / max(total_user_ns, 1) * 100, 1) if total_user_ns > 0 else 0
    )
    tenant["total_user_ns"] = total_user_ns
    tenant["total_system_ns"] = len(tenant["namespaces"]) - total_user_ns
    tenant["crd_count"] = len(tenant["crds"])

    return tenant


def _parse_resource_value(val: str) -> float:
    """Parse k8s resource quantity like '500m', '2Gi', '100' to a float."""
    if not val:
        return 0.0
    val = str(val).strip()
    if val.endswith("m"):
        return float(val[:-1]) / 1000
    if val.endswith("Ki"):
        return float(val[:-2]) * 1024
    if val.endswith("Mi"):
        return float(val[:-2]) * 1024 * 1024
    if val.endswith("Gi"):
        return float(val[:-2]) * 1024 * 1024 * 1024
    if val.endswith("Ti"):
        return float(val[:-2]) * 1024 * 1024 * 1024 * 1024
    try:
        return float(val)
    except ValueError:
        return 0.0


def run_tenant_analysis(contexts: Optional[List[str]] = None) -> Dict:
    """Analyze tenant isolation across all clusters."""
    global _last_tenant_analysis
    now = datetime.now(timezone.utc).isoformat()

    if not contexts:
        contexts = _federated_contexts()
    if not contexts:
        current = _get_current_context()
        if current:
            contexts = [current]
        else:
            contexts = ["in-cluster"]

    clusters = []
    for ctx in contexts:
        tenant_cfg = _collect_tenant_config(ctx)
        clusters.append(tenant_cfg)

    avg_isolation = sum(c["isolation_score"] for c in clusters) / max(len(clusters), 1)
    total_ns = sum(len(c["namespaces"]) for c in clusters)
    total_user_ns = sum(c["total_user_ns"] for c in clusters)
    total_crds = sum(c["crd_count"] for c in clusters)

    analysis = {
        "ts": now,
        "cluster_count": len(clusters),
        "total_namespaces": total_ns,
        "total_user_namespaces": total_user_ns,
        "total_crds": total_crds,
        "avg_isolation_score": round(avg_isolation, 1),
        "clusters": clusters,
    }

    with _lock:
        _last_tenant_analysis = analysis
    log.info("multi_cluster tenant: %d clusters, avg isolation=%d%%", len(clusters), avg_isolation)
    return analysis


def get_tenant_summary() -> Dict:
    if not _last_tenant_analysis:
        return {"scanned": False}
    a = _last_tenant_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "cluster_count": a["cluster_count"],
        "total_namespaces": a["total_namespaces"],
        "total_user_namespaces": a["total_user_namespaces"],
        "total_crds": a["total_crds"],
        "avg_isolation_score": a["avg_isolation_score"],
        "clusters": [
            {
                "context": c["context"],
                "reachable": c["reachable"],
                "isolation_score": c["isolation_score"],
                "isolation_issues": c["isolation_issues"],
                "total_user_ns": c["total_user_ns"],
                "ns_quota_coverage": c.get("ns_quota_coverage", 0),
                "ns_netpol_coverage": c.get("ns_netpol_coverage", 0),
                "ns_limits_coverage": c.get("ns_limits_coverage", 0),
                "crd_count": c["crd_count"],
                "rbac_summary": c["rbac_summary"],
            }
            for c in a["clusters"]
        ],
    }


def get_tenant_detail(context: str) -> Optional[Dict]:
    if not _last_tenant_analysis:
        return None
    for c in _last_tenant_analysis["clusters"]:
        if c["context"] == context:
            return c
    return None


def is_enabled() -> bool:
    return _ENABLED


# Agent metadata survives restarts. Health snapshots stay in memory only.
_agent_lock = threading.Lock()
_agent_file = Path(os.getenv("REMOTE_AGENTS_DATA", "/data/remote_agents.json"))
_stale_seconds = int(os.getenv("REMOTE_AGENT_STALE_SEC", "180"))
_remote_signals: Dict[str, Dict] = {}


def _load_agents() -> Dict[str, Dict]:
    try:
        agents = json.loads(_agent_file.read_text(encoding="utf-8"))
        if isinstance(agents, dict) and all(isinstance(v, dict) for v in agents.values()):
            return agents
        log.warning("Invalid remote agent registry format")
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        log.warning("Cannot read remote agent registry: %s", exc)
    return {}


_remote_agents = _load_agents()


def _save_registry(path: Path, data) -> None:
    """Write a complete private snapshot while holding the registry lock."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
            try:
                json.dump(data, stream)
                stream.close()
                os.replace(stream.name, path)
            finally:
                Path(stream.name).unlink(missing_ok=True)
    except OSError as exc:
        log.warning("Registry is in memory only: %s", exc)


def verify_agent_token(token: str) -> bool:
    expected = os.getenv("REMOTE_AGENT_TOKEN", "")
    if expected:
        return secrets.compare_digest(token.encode(), expected.encode())
    return (os.getenv("INSECURE_DEMO_MODE", "false").lower() == "true"
            and os.getenv("AUTH_ENABLED", "false").lower() == "false")


def generate_agent_token() -> str:
    return secrets.token_urlsafe(32)


def _receive_agent(payload: Dict, action: str) -> Dict:
    agent_id = payload.get("agent_id") if isinstance(payload, dict) else None
    if not isinstance(agent_id, str) or not agent_id.strip() or len(agent_id) > 256:
        return {"error": "A valid agent_id is required"}
    fields = ("cluster_name", "cluster_context", "tenant", "environment", "region", "api_server", "version")
    if any(not isinstance(payload.get(name, ""), str) for name in fields):
        return {"error": "Invalid agent metadata"}
    if action == "push":
        for name in ("signals", "nodes", "hpa", "pvcs", "events"):
            if not isinstance(payload.get(name, []), list):
                return {"error": f"{name} must be a list"}
        if not all(isinstance(item, dict) for item in payload.get("signals", [])):
            return {"error": "Invalid signal"}
    now = datetime.now(timezone.utc).isoformat()
    with _agent_lock:
        # A restarted receiver may see a heartbeat or push before registration.
        if action == "register" or agent_id not in _remote_agents:
            _remote_agents[agent_id] = {
                **{key: payload.get(key, "") for key in fields},
                "agent_id": agent_id, "registered_at": now, "last_heartbeat": now,
                "collect_interval": payload.get("collect_interval", 60), "status": "active",
            }
            _save_registry(_agent_file, _remote_agents)
        agent = _remote_agents[agent_id]
        agent["last_heartbeat"] = now
        if action == "push":
            count = len(payload.get("signals", []))
            agent.update(last_push=now, last_signal_count=count)
            _remote_signals[agent_id] = dict(payload, signal_count=count)
            return {"accepted": True, "agent_id": agent_id, "signal_count": count}
        return {"registered" if action == "register" else "ok": True, "agent_id": agent_id}


def register_remote_agent(payload: Dict) -> Dict:
    return _receive_agent(payload, "register")


def receive_heartbeat(payload: Dict) -> Dict:
    return _receive_agent(payload, "heartbeat")


def receive_agent_signals(payload: Dict) -> Dict:
    return _receive_agent(payload, "push")


def get_remote_agents() -> List[Dict]:
    result = []
    now = datetime.now(timezone.utc)
    with _agent_lock:
        for key, agent in _remote_agents.items():
            try:
                timestamp = datetime.fromisoformat(agent.get("last_heartbeat", ""))
                stale = (now - timestamp).total_seconds() > _stale_seconds
            except (ValueError, TypeError):
                stale = True
            result.append(dict(agent, stale=stale, status="stale" if stale else "active",
                               has_signals=key in _remote_signals))
    return result


def get_remote_agent_signals(agent_id: str) -> Optional[Dict]:
    with _agent_lock:
        return _remote_signals.get(agent_id)


def get_all_remote_signals() -> List[Dict]:
    with _agent_lock:
        return [dict(signal, source_agent=key, source_cluster=data.get("cluster_name", ""))
                for key, data in _remote_signals.items() for signal in data.get("signals", [])]


def get_all_remote_cluster_health() -> List[Dict]:
    fields = ("cluster_name", "tenant", "environment", "region", "collected_at")
    with _agent_lock:
        return [{
            **{name: data.get(name, "") for name in fields},
            "agent_id": key, "reachable": True, "node_count": len(data.get("nodes", [])),
            "pods_summary": data.get("pods_summary", {}), "signal_count": data["signal_count"],
            "hpa_count": len(data.get("hpa", [])), "pvc_count": len(data.get("pvcs", [])),
            "events_count": len(data.get("events", [])),
        } for key, data in _remote_signals.items() if data.get("reachable")]


def remove_remote_agent(agent_id: str) -> Dict:
    with _agent_lock:
        if agent_id not in _remote_agents:
            return {"error": "Agent not found"}
        del _remote_agents[agent_id]
        _remote_signals.pop(agent_id, None)
        _save_registry(_agent_file, _remote_agents)
    return {"removed": True, "agent_id": agent_id}


def generate_remote_agent_manifest(*, cluster_name, central_url, agent_token, tenant,
                                   environment, region, namespace, image, collect_interval) -> str:
    """Serialize user values as YAML data, never as additional YAML documents."""
    import yaml

    source = Path(__file__).with_name("k8s-remote-agent.yaml")
    docs = [doc for doc in yaml.safe_load_all(source.read_text(encoding="utf-8")) if doc]
    for doc in docs:
        kind = doc["kind"]
        if "namespace" in doc["metadata"]:
            doc["metadata"]["namespace"] = namespace
        if kind == "Namespace":
            doc["metadata"]["name"] = namespace
        elif kind == "ClusterRoleBinding":
            doc["subjects"][0]["namespace"] = namespace
        elif kind == "ConfigMap":
            doc["data"].update(CENTRAL_AGENT_URL=central_url, CLUSTER_NAME=cluster_name,
                               CLUSTER_TENANT=tenant, CLUSTER_ENVIRONMENT=environment,
                               CLUSTER_REGION=region, COLLECT_INTERVAL=str(collect_interval))
        elif kind == "Secret":
            doc["stringData"]["AGENT_TOKEN"] = agent_token
        elif kind == "Deployment" and image:
            doc["spec"]["template"]["spec"]["containers"][0]["image"] = image
    return yaml.safe_dump_all(docs, sort_keys=False)

_cluster_file = Path(os.getenv("MULTI_CLUSTER_DATA", "/data/multi_clusters.json"))
_cluster_lock = threading.Lock()


def _load_clusters() -> List[Dict]:
    try:
        clusters = json.loads(_cluster_file.read_text(encoding="utf-8"))
        if isinstance(clusters, list):
            return [c for c in clusters if isinstance(c, dict) and isinstance(c.get("context"), str)]
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        log.warning("Cannot read cluster registry: %s", exc)
    return []


_registered_clusters = _load_clusters()


def list_registered_clusters() -> List[Dict]:
    with _cluster_lock:
        return [dict(c) for c in _registered_clusters]


def register_cluster(name, context, kubeconfig_path="", api_server="", tenant="", environment="", region="", tags=None,
                     *, _imported=None):
    """Register a context already trusted by this deployment."""
    if not isinstance(context, str) or not context or context.startswith("-"):
        return {"error": "A valid kubectl context is required"}
    if kubeconfig_path or (_imported is None and context != "in-cluster" and context not in _get_cluster_contexts()):
        return {"error": "Mount this context in the agent kubeconfig before registration"}
    if not all(isinstance(s, str) for s in (name, tenant, environment, region, api_server)):
        return {"error": "Invalid cluster metadata"}
    args = [] if context == "in-cluster" else ["--context", context]
    if _imported:
        args += ["--kubeconfig", str(_imported)]
    reachable = bool(_kubectl_json(["get", "nodes", "-o", "json"] + args, timeout=15))
    with _cluster_lock:
        if any(c["context"] == context for c in _registered_clusters):
            return {"error": "Context is already registered"}
        cluster = dict(context=context, name=name or context, tenant=tenant, region=region,
                       environment=environment, api_server=api_server, tags=tags or {},
                       reachable=reachable, registered_at=datetime.now(timezone.utc).isoformat())
        if _imported:
            cluster["config_id"] = _imported.name
        _registered_clusters.append(cluster)
        _save_registry(_cluster_file, _registered_clusters)
        return {"registered": True, "cluster": dict(cluster)}


def update_cluster(context: str, updates: Dict) -> Dict:
    with _cluster_lock:
        for item in _registered_clusters:
            if item["context"] == context:
                for name in ("name", "region", "tenant", "environment", "tags"):
                    if isinstance(updates.get(name), dict if name == "tags" else str):
                        item[name] = updates[name]
                _save_registry(_cluster_file, _registered_clusters)
                return {"updated": True, "cluster": dict(item)}
    return {"error": "Context not registered"}


def remove_cluster(context: str) -> Dict:
    with _cluster_lock:
        for item in _registered_clusters:
            if item["context"] == context:
                config = _imported_file(item)
                if config:
                    config.unlink(missing_ok=True)
                _registered_clusters.remove(item)
                _save_registry(_cluster_file, _registered_clusters)
                return {"removed": True, "context": context}
    return {"error": "Context not registered"}



def get_clusters_by_tenant(tenant: str) -> List[Dict]:
    """Return clusters tagged to a specific tenant."""
    return [c for c in list_registered_clusters() if c.get("tenant", "").lower() == tenant.lower()]


def get_all_tenants() -> List[Dict]:
    """Return all unique tenants with their cluster counts."""
    tenants: Dict[str, List[str]] = {}
    for c in list_registered_clusters():
        t = c.get("tenant") or "(untagged)"
        tenants.setdefault(t, []).append(c["context"])
    # Also include in-cluster / auto-discovered contexts
    for ctx in _get_cluster_contexts():
        matched = False
        for c in list_registered_clusters():
            if c["context"] == ctx:
                matched = True
                break
        if not matched:
            tenants.setdefault("(untagged)", []).append(ctx)
    return [{"tenant": t, "clusters": cs, "count": len(cs)} for t, cs in sorted(tenants.items())]


def get_available_contexts() -> List[Dict]:
    """Return all kubectl contexts with registration status."""
    contexts = _federated_contexts()
    current = _get_current_context()
    result = []
    for ctx in contexts:
        reg = None
        for c in list_registered_clusters():
            if c["context"] == ctx:
                reg = c
                break
        result.append({
            "context": ctx,
            "current": ctx == current,
            "registered": reg is not None,
            "tenant": reg.get("tenant", "") if reg else "",
            "environment": reg.get("environment", "") if reg else "",
            "name": reg.get("name", ctx) if reg else ctx,
        })

    # Also include remote agents that are not in kubectl contexts
    for agent in get_remote_agents():
        agent_id = agent["agent_id"]
        ctx_name = agent.get("cluster_context") or agent.get("cluster_name", "")
        if ctx_name and not any(r["context"] == ctx_name for r in result):
            result.append({
                "context": ctx_name,
                "current": False,
                "registered": True,
                "tenant": agent.get("tenant", ""),
                "environment": agent.get("environment", ""),
                "name": agent.get("cluster_name", ctx_name),
                "source": "remote_agent",
                "agent_id": agent_id,
            })
    return result


# =========================================================================
# Tenant Onboarding Workflow
# =========================================================================

def validate_cluster_onboarding(context: str) -> Dict:
    """
    Validate that a cluster meets onboarding prerequisites.

    Checks:
      1. Context is reachable (kubectl get nodes)
      2. Node count & readiness
      3. Namespace isolation (resource quotas, limit ranges, network policies)
      4. RBAC readiness (roles, bindings)
      5. Registration status
    """
    current = _get_current_context()
    ctx_args = _context_args(context, current)

    checks: List[Dict] = []

    # 1. Reachability
    reachable = False
    node_count = 0
    nodes_ready = 0
    data = _kubectl_json(["get", "nodes", "-o", "json"] + ctx_args, timeout=15)
    if data:
        reachable = True
        items = data.get("items", [])
        node_count = len(items)
        for n in items:
            for cond in n.get("status", {}).get("conditions", []):
                if cond.get("type") == "Ready" and cond.get("status") == "True":
                    nodes_ready += 1
    checks.append({
        "step": "cluster_reachable",
        "passed": reachable,
        "detail": f"{node_count} nodes ({nodes_ready} ready)" if reachable else "Cluster not reachable via kubectl",
    })

    if not reachable:
        return {
            "context": context,
            "ready": False,
            "checks": checks,
            "score": 0,
            "recommendation": "Fix cluster connectivity first. Ensure kubeconfig and context are correct.",
        }

    # 2. Namespace isolation
    ns_data = _kubectl_json(["get", "namespaces", "-o", "json"] + ctx_args)
    ns_items = ns_data.get("items", []) if ns_data else []
    user_ns = [n for n in ns_items if not n.get("metadata", {}).get("name", "").startswith("kube-")
               and n.get("metadata", {}).get("name") not in ("default", "local-path-storage")]
    total_user_ns = len(user_ns)
    checks.append({
        "step": "namespaces",
        "passed": total_user_ns > 0,
        "detail": f"{total_user_ns} user namespaces, {len(ns_items) - total_user_ns} system namespaces",
    })

    # 3. Resource Quotas
    quota_data = _kubectl_json(["get", "resourcequotas", "-A", "-o", "json"] + ctx_args)
    quota_ns = set()
    if quota_data:
        for q in quota_data.get("items", []):
            quota_ns.add(q.get("metadata", {}).get("namespace", ""))
    ns_with_quota = sum(1 for n in user_ns if n.get("metadata", {}).get("name") in quota_ns)
    checks.append({
        "step": "resource_quotas",
        "passed": ns_with_quota >= total_user_ns * 0.5,
        "detail": f"{ns_with_quota}/{total_user_ns} user namespaces have ResourceQuotas",
    })

    # 4. Network Policies
    netpol_data = _kubectl_json(["get", "networkpolicies", "-A", "-o", "json"] + ctx_args)
    netpol_ns = set()
    if netpol_data:
        for np_item in netpol_data.get("items", []):
            netpol_ns.add(np_item.get("metadata", {}).get("namespace", ""))
    ns_with_netpol = sum(1 for n in user_ns if n.get("metadata", {}).get("name") in netpol_ns)
    checks.append({
        "step": "network_policies",
        "passed": ns_with_netpol >= total_user_ns * 0.5,
        "detail": f"{ns_with_netpol}/{total_user_ns} user namespaces have NetworkPolicies",
    })

    # 5. RBAC
    rbac_data = _kubectl_json(["get", "rolebindings", "-A", "-o", "json"] + ctx_args)
    rb_count = len(rbac_data.get("items", [])) if rbac_data else 0
    checks.append({
        "step": "rbac_bindings",
        "passed": rb_count > 0,
        "detail": f"{rb_count} RoleBindings found",
    })

    # 6. Registration status
    registered = any(c["context"] == context for c in list_registered_clusters())
    checks.append({
        "step": "registered",
        "passed": registered,
        "detail": "Cluster is registered in federation" if registered else "Not yet registered — use POST /api/multi-cluster/register",
    })

    # 7. Tenant label
    has_tenant = False
    if registered:
        for c in list_registered_clusters():
            if c["context"] == context and c.get("tenant"):
                has_tenant = True
                break
    checks.append({
        "step": "tenant_tagged",
        "passed": has_tenant,
        "detail": "Tenant label assigned" if has_tenant else "No tenant label — update with PUT /api/multi-cluster/update",
    })

    passed = sum(1 for c in checks if c["passed"])
    score = round(passed / max(len(checks), 1) * 100)

    recommendation = ""
    if score < 50:
        recommendation = "Cluster needs significant preparation before onboarding. Fix reachability, add quotas, and register."
    elif score < 80:
        recommendation = "Cluster is partially ready. Add missing quotas, network policies, or register the cluster."
    else:
        recommendation = "Cluster is ready for production tenant onboarding."

    return {
        "context": context,
        "ready": score >= 70,
        "checks": checks,
        "score": score,
        "passed": passed,
        "total": len(checks),
        "recommendation": recommendation,
    }


CLOUD_PROVIDERS = [
    {
        "id": "eks",
        "name": "AWS EKS",
        "icon": "cloud",
        "color": "#FF9900",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "aws eks update-kubeconfig --region <REGION> --name <CLUSTER_NAME>",
        "context_format": "arn:aws:eks:<region>:<account>:cluster/<name>",
        "api_server_format": "https://<id>.gr7.<region>.eks.amazonaws.com",
        "auth_method": "exec (aws-iam-authenticator)",
        "fields": ["aws_region", "aws_account_id", "cluster_name"],
        "doc_url": "https://docs.aws.amazon.com/eks/latest/userguide/create-kubeconfig.html",
        "notes": "Uses AWS IAM via the `aws` CLI exec plugin. The agent pod needs AWS credentials (IRSA or instance profile) for agentless mode.",
    },
    {
        "id": "gke",
        "name": "Google GKE",
        "icon": "cloud",
        "color": "#4285F4",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "gcloud container clusters get-credentials <CLUSTER_NAME> --region <REGION> --project <PROJECT_ID>",
        "context_format": "gke_<project>_<region>_<name>",
        "api_server_format": "https://<endpoint-ip>",
        "auth_method": "exec (gcloud / gke-gcloud-auth-plugin)",
        "fields": ["gcp_project_id", "gcp_region", "cluster_name"],
        "doc_url": "https://cloud.google.com/kubernetes-engine/docs/how-to/cluster-access-for-kubectl",
        "notes": "Uses Google IAM via `gke-gcloud-auth-plugin`. The agent needs gcloud SDK or workload identity for agentless mode.",
    },
    {
        "id": "aks",
        "name": "Azure AKS",
        "icon": "cloud",
        "color": "#0089D6",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "az aks get-credentials --resource-group <RG> --name <CLUSTER_NAME> [--admin]",
        "context_format": "<aks-cluster-name>",
        "api_server_format": "https://<cluster>-<hash>.hcp.<region>.azmk8s.io:443",
        "auth_method": "exec (kubelogin / Azure AD)",
        "fields": ["azure_subscription_id", "azure_resource_group", "cluster_name"],
        "doc_url": "https://learn.microsoft.com/en-us/azure/aks/control-kubeconfig-access",
        "notes": "Uses Azure AD via `kubelogin`. Pod identity or managed identity recommended for agentless mode.",
    },
    {
        "id": "openshift",
        "name": "Red Hat OpenShift",
        "icon": "circle",
        "color": "#EE0000",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "oc login --token=<TOKEN> --server=<API_URL>",
        "context_format": "<user>/<server-host>:<port>/<user>",
        "api_server_format": "https://api.<cluster>.example.com:6443",
        "auth_method": "Bearer token (ServiceAccount or OAuth)",
        "fields": ["api_server", "bearer_token"],
        "doc_url": "https://docs.openshift.com/container-platform/latest/cli_reference/openshift_cli/getting-started-cli.html",
        "notes": "Use `oc create token` on a ServiceAccount with cluster-reader role to obtain a long-lived token.",
    },
    {
        "id": "rancher",
        "name": "Rancher RKE/RKE2",
        "icon": "cog",
        "color": "#0075A8",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "rancher kubectl config view --raw  (or download from Rancher UI → Cluster → Kubeconfig)",
        "context_format": "<cluster-name>-<user>",
        "api_server_format": "https://<rancher-host>/k8s/clusters/<cluster-id>",
        "auth_method": "Bearer token via Rancher proxy",
        "fields": ["api_server", "bearer_token"],
        "doc_url": "https://ranchermanager.docs.rancher.com/how-to-guides/new-user-guides/kubernetes-clusters-in-rancher-setup/",
        "notes": "Rancher proxies all cluster API calls. Generate a token from User → API Keys.",
    },
    {
        "id": "doks",
        "name": "DigitalOcean DOKS",
        "icon": "droplet",
        "color": "#0080FF",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "doctl kubernetes cluster kubeconfig save <CLUSTER_NAME>",
        "context_format": "do-<region>-<name>",
        "api_server_format": "https://<id>.k8s.ondigitalocean.com",
        "auth_method": "Bearer token (do-CLI exec)",
        "fields": ["do_region", "cluster_name"],
        "doc_url": "https://docs.digitalocean.com/products/kubernetes/how-to/connect-to-cluster/",
        "notes": "Uses `doctl` CLI exec plugin or pre-generated bearer token.",
    },
    {
        "id": "ibm",
        "name": "IBM Cloud IKS",
        "icon": "server",
        "color": "#0F62FE",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "ibmcloud ks cluster config --cluster <CLUSTER_NAME>",
        "context_format": "<cluster-name>/<account>",
        "api_server_format": "https://<region>.containers.cloud.ibm.com:<port>",
        "auth_method": "Bearer token (ibmcloud CLI)",
        "fields": ["cluster_name", "ibm_region"],
        "doc_url": "https://cloud.ibm.com/docs/containers?topic=containers-access_cluster",
        "notes": "Uses IBM Cloud CLI. Service IDs with API keys recommended for automation.",
    },
    {
        "id": "oke",
        "name": "Oracle OKE",
        "icon": "circle",
        "color": "#F80000",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "oci ce cluster create-kubeconfig --cluster-id <OCID> --region <REGION>",
        "context_format": "context-<ocid-suffix>",
        "api_server_format": "https://<endpoint>.oraclecloud.com:6443",
        "auth_method": "exec (oci CLI)",
        "fields": ["oracle_region", "cluster_ocid"],
        "doc_url": "https://docs.oracle.com/en-us/iaas/Content/ContEng/Tasks/contengdownloadkubeconfigfile.htm",
        "notes": "Uses OCI CLI exec plugin.",
    },
    {
        "id": "kubeadm",
        "name": "On-prem / kubeadm",
        "icon": "server",
        "color": "#326CE5",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "scp root@<master>:/etc/kubernetes/admin.conf ~/.kube/config",
        "context_format": "kubernetes-admin@kubernetes",
        "api_server_format": "https://<master-ip>:6443",
        "auth_method": "Client certificate or Bearer token (ServiceAccount)",
        "fields": ["api_server", "bearer_token", "ca_cert_b64"],
        "doc_url": "https://kubernetes.io/docs/tasks/access-application-cluster/configure-access-multiple-clusters/",
        "notes": "Standard kubeadm-installed cluster. Use a ServiceAccount with cluster-reader for token-based auth.",
    },
    {
        "id": "k3s",
        "name": "K3s / Lightweight",
        "icon": "feather",
        "color": "#FFC61C",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "scp root@<host>:/etc/rancher/k3s/k3s.yaml ~/.kube/config",
        "context_format": "default",
        "api_server_format": "https://<host>:6443",
        "auth_method": "Client certificate or Bearer token",
        "fields": ["api_server", "bearer_token"],
        "doc_url": "https://docs.k3s.io/cluster-access",
        "notes": "Lightweight Kubernetes for edge/IoT. Replace `127.0.0.1` in the kubeconfig with the actual host IP.",
    },
    {
        "id": "vanilla",
        "name": "Custom / Vanilla",
        "icon": "package",
        "color": "#64748B",
        "supports": ["agentless", "agent"],
        "kubeconfig_cmd": "(any kubectl-compatible kubeconfig)",
        "context_format": "<context-name>",
        "api_server_format": "https://<host>:<port>",
        "auth_method": "Any (kubeconfig, token, certificate)",
        "fields": ["api_server", "bearer_token", "ca_cert_b64"],
        "doc_url": "https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/",
        "notes": "For any Kubernetes distribution: kops, microk8s, k0s, Talos, Charmed Kubernetes, etc.",
    },
]


def get_cloud_providers() -> List[Dict]:
    """Return the catalog of supported cloud providers and their connection metadata."""
    return CLOUD_PROVIDERS


def _imported_file(cluster):
    import re
    directory = os.getenv("MULTI_CLUSTER_KUBECONFIG_DIR")
    name = cluster.get("config_id", "")
    if directory and re.fullmatch(r"[0-9a-f]{32}\.json", name):
        return Path(directory) / name
    return None


def _context_args(context, current):
    for cluster in list_registered_clusters():
        if cluster["context"] == context and cluster.get("config_id"):
            path = _imported_file(cluster)
            return ["--context", context, "--kubeconfig", str(path or os.devnull)]
    return [] if not context or context in (current, "in-cluster") else ["--context", context]


def _federated_contexts():
    contexts = _get_cluster_contexts()
    for cluster in list_registered_clusters():
        if cluster["context"] not in contexts:
            contexts.append(cluster["context"])
    return contexts


def register_cluster_from_api(name, api_server, bearer_token, ca_cert_b64="", insecure_skip_tls_verify=False,
                              provider="vanilla", tenant="", environment="", region="", tags=None, *,
                              context=None, mode="agentless-api"):
    """Only accept static tokens for explicitly trusted HTTPS API endpoints."""
    from urllib.parse import urlsplit
    import base64

    directory = os.getenv("MULTI_CLUSTER_KUBECONFIG_DIR")
    trusted = os.getenv("MULTI_CLUSTER_ALLOWED_SERVERS", "").split(",")
    if not directory or not api_server or api_server not in [url.strip() for url in trusted]:
        return {"error": "Configure MULTI_CLUSTER_KUBECONFIG_DIR and MULTI_CLUSTER_ALLOWED_SERVERS or use a mounted context"}
    if insecure_skip_tls_verify or not isinstance(bearer_token, str) or not bearer_token.strip():
        return {"error": "A bearer token and TLS verification are required"}
    try:
        url = urlsplit(api_server)
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            return {"error": "Expected an HTTPS Kubernetes API endpoint"}
        if ca_cert_b64:
            base64.b64decode(ca_cert_b64, validate=True)
    except (ValueError, TypeError):
        return {"error": "Invalid API server or certificate"}
    context = context or name
    if not isinstance(context, str) or not context or context == "in-cluster" or context in _get_cluster_contexts():
        return {"error": "Choose a distinct cluster context"}
    if not isinstance(tags or {}, dict):
        return {"error": "Expected an object for tags"}
    cluster = {"server": api_server}
    if ca_cert_b64:
        cluster["certificate-authority-data"] = ca_cert_b64
    config = {"apiVersion": "v1", "kind": "Config", "current-context": context,
              "clusters": [{"name": context, "cluster": cluster}],
              "contexts": [{"name": context, "context": {"cluster": context, "user": "agent"}}],
              "users": [{"name": "agent", "user": {"token": bearer_token}}]}
    path = Path(directory) / (secrets.token_hex(16) + ".json")
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        return {"error": "Private kubeconfig storage unavailable"}
    committed = False
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(config, stream)
        result = register_cluster(name, context, api_server=api_server, tenant=tenant, environment=environment,
                                  region=region, tags=dict(tags or {}, provider=provider, connection_mode=mode),
                                  _imported=path)
        committed = result.get("registered", False)
        return result
    finally:
        if not committed:
            path.unlink(missing_ok=True)


def register_cluster_from_kubeconfig(name, kubeconfig_yaml, **metadata):
    """Reconstruct a static-token config. Never load executable plugins or client-provided file paths."""
    import yaml
    if not isinstance(kubeconfig_yaml, str) or len(kubeconfig_yaml) > 262144:
        return {"error": "Invalid kubeconfig size"}
    try:
        doc = yaml.safe_load(kubeconfig_yaml)
        context = doc.get("current-context") or doc["contexts"][0]["name"]
        config = next(c["context"] for c in doc["contexts"] if c["name"] == context)
        cluster = next(c["cluster"] for c in doc["clusters"] if c["name"] == config["cluster"])
        user = next(u["user"] for u in doc["users"] if u["name"] == config["user"])
        if set(user) != {"token"} or set(cluster) - {"server", "certificate-authority-data"}:
            return {"error": "Use a static token with inline CA data or a trusted mounted context"}
        return register_cluster_from_api(name, cluster["server"], user["token"],
                                         ca_cert_b64=cluster.get("certificate-authority-data", ""),
                                         context=context, mode="agentless-kubeconfig", **metadata)
    except (TypeError, KeyError, IndexError, AttributeError, StopIteration, RecursionError, yaml.YAMLError):
        return {"error": "Invalid kubeconfig or missing static token"}
