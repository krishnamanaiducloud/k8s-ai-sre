"""
tenant_isolation.py  --  Multi-tenant namespace isolation scoring.

Evaluates how well namespaces are isolated from each other by checking
ResourceQuotas, LimitRanges, NetworkPolicies, RBAC restrictions, and
PodSecurityStandards. Produces a per-namespace isolation score that
helps platform teams identify tenants at risk of noisy-neighbor effects.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)

_SKIP_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "default"}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_namespaces() -> List[Dict]:
    """Retrieve all namespaces with labels."""
    raw = _run("kubectl get namespaces -o json")
    if not raw:
        return []

    namespaces = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            name = meta.get("name", "")
            if name in _SKIP_NAMESPACES:
                continue
            labels = meta.get("labels", {})
            pss_level = labels.get("pod-security.kubernetes.io/enforce", "")

            namespaces.append(
                {
                    "name": name,
                    "labels": labels,
                    "pss_enforce": pss_level,
                }
            )
    except json.JSONDecodeError:
        pass

    return namespaces


def _has_resource_quotas(namespace: str) -> bool:
    raw = _run(f"kubectl get resourcequotas -n {namespace} -o json")
    if not raw:
        return False
    try:
        data = json.loads(raw)
        return len(data.get("items", [])) > 0
    except json.JSONDecodeError:
        return False


def _has_limit_ranges(namespace: str) -> bool:
    raw = _run(f"kubectl get limitranges -n {namespace} -o json")
    if not raw:
        return False
    try:
        data = json.loads(raw)
        return len(data.get("items", [])) > 0
    except json.JSONDecodeError:
        return False


def _has_network_policies(namespace: str) -> Dict:
    raw = _run(f"kubectl get networkpolicies -n {namespace} -o json")
    if not raw:
        return {"has_any": False, "ingress_policies": 0, "egress_policies": 0}
    try:
        data = json.loads(raw)
        items = data.get("items", [])
        ingress = sum(1 for i in items if "Ingress" in i.get("spec", {}).get("policyTypes", []))
        egress = sum(1 for i in items if "Egress" in i.get("spec", {}).get("policyTypes", []))
        return {"has_any": len(items) > 0, "ingress_policies": ingress, "egress_policies": egress}
    except json.JSONDecodeError:
        return {"has_any": False, "ingress_policies": 0, "egress_policies": 0}


def _has_role_bindings(namespace: str) -> int:
    raw = _run(f"kubectl get rolebindings -n {namespace} -o json")
    if not raw:
        return 0
    try:
        data = json.loads(raw)
        return len(data.get("items", []))
    except json.JSONDecodeError:
        return 0


def score_namespace(ns: Dict) -> Dict:
    """Score a namespace's isolation level (0-100)."""
    name = ns["name"]
    score = 0
    checks = []

    # ResourceQuota (0-20)
    has_quota = _has_resource_quotas(name)
    if has_quota:
        score += 20
        checks.append({"check": "resource_quota", "passed": True, "points": 20})
    else:
        checks.append(
            {
                "check": "resource_quota",
                "passed": False,
                "points": 0,
                "advice": "Add ResourceQuota to prevent resource hogging.",
            }
        )

    # LimitRange (0-15)
    has_limits = _has_limit_ranges(name)
    if has_limits:
        score += 15
        checks.append({"check": "limit_range", "passed": True, "points": 15})
    else:
        checks.append(
            {
                "check": "limit_range",
                "passed": False,
                "points": 0,
                "advice": "Add LimitRange to enforce default resource requests/limits.",
            }
        )

    # NetworkPolicy (0-25)
    netpol = _has_network_policies(name)
    if netpol["has_any"]:
        np_score = 10
        if netpol["ingress_policies"] > 0:
            np_score += 8
        if netpol["egress_policies"] > 0:
            np_score += 7
        score += np_score
        checks.append({"check": "network_policy", "passed": True, "points": np_score})
    else:
        checks.append(
            {
                "check": "network_policy",
                "passed": False,
                "points": 0,
                "advice": "Add NetworkPolicies to restrict cross-namespace traffic.",
            }
        )

    # Pod Security Standards (0-20)
    pss = ns.get("pss_enforce", "")
    if pss == "restricted":
        score += 20
        checks.append({"check": "pod_security", "passed": True, "points": 20})
    elif pss == "baseline":
        score += 12
        checks.append({"check": "pod_security", "passed": True, "points": 12})
    elif pss:
        score += 5
        checks.append({"check": "pod_security", "passed": True, "points": 5})
    else:
        checks.append(
            {
                "check": "pod_security",
                "passed": False,
                "points": 0,
                "advice": "Label the namespace with pod-security.kubernetes.io/enforce.",
            }
        )

    # RBAC Bindings (0-20)
    rb_count = _has_role_bindings(name)
    if rb_count > 0:
        score += 20
        checks.append({"check": "rbac_bindings", "passed": True, "points": 20})
    else:
        checks.append(
            {
                "check": "rbac_bindings",
                "passed": False,
                "points": 0,
                "advice": "Create RoleBindings to control who can access this namespace.",
            }
        )

    grade = "A" if score >= 80 else "B" if score >= 60 else "C" if score >= 40 else "D" if score >= 20 else "F"

    return {
        "namespace": name,
        "isolation_score": score,
        "grade": grade,
        "checks": checks,
        "has_quota": has_quota,
        "has_limit_range": has_limits,
        "has_network_policy": netpol["has_any"],
        "pss_level": pss or "(none)",
        "rbac_bindings": rb_count,
    }


def full_audit() -> Dict:
    """Run a comprehensive tenant isolation audit."""
    log.info("Auditing tenant isolation across namespaces")

    namespaces = get_namespaces()
    scores = []

    for ns in namespaces:
        ns_score = score_namespace(ns)
        scores.append(ns_score)

    scores.sort(key=lambda s: s["isolation_score"])

    avg_score = round(sum(s["isolation_score"] for s in scores) / len(scores), 1) if scores else 0

    grade_dist = {}
    for s in scores:
        g = s["grade"]
        grade_dist[g] = grade_dist.get(g, 0) + 1

    return {
        "total_namespaces": len(scores),
        "average_isolation_score": avg_score,
        "grade_distribution": grade_dist,
        "namespace_scores": scores,
    }


def build_summary(audit: Dict) -> str:
    """Build a readable tenant isolation summary."""
    lines = [
        "**Tenant Isolation Audit**\n",
        f"Namespaces: {audit.get('total_namespaces', 0)}  |  "
        f"Average Score: **{audit.get('average_isolation_score', 0)}/100**\n",
    ]

    dist = audit.get("grade_distribution", {})
    if dist:
        lines.append("Grades: " + "  ".join(f"{g}: {c}" for g, c in sorted(dist.items())))
        lines.append("")

    scores = audit.get("namespace_scores", [])
    weak = [s for s in scores if s["isolation_score"] < 60]
    if weak:
        lines.append(f"**Weakly Isolated Namespaces ({len(weak)}):**")
        for s in weak[:15]:
            missing = [c["check"] for c in s["checks"] if not c["passed"]]
            lines.append(
                f"- {s['namespace']}: Score {s['isolation_score']}/100 (Grade {s['grade']}) — "
                f"missing: {', '.join(missing)}"
            )
        lines.append("")

    strong = [s for s in scores if s["isolation_score"] >= 80]
    if strong:
        lines.append(f"**Well-Isolated Namespaces (Grade A): {len(strong)}**")

    return "\n".join(lines)
