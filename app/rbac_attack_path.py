"""
RBAC Attack Path Analyzer — Privilege escalation detection & risk scoring.

Capabilities:
- Map ClusterRoles/Roles → RoleBindings → ServiceAccounts/Users
- Detect dangerous permission combos (secrets access, pod exec, escalate)
- Find over-permissioned service accounts
- Compute lateral movement risk paths
- Score RBAC risk per namespace
"""

import json
import logging
import os
import subprocess
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_ENABLED = os.environ.get("RBAC_ATTACK_PATH_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_analysis: Optional[Dict] = None

# Dangerous permission patterns
_DANGEROUS_PERMISSIONS = {
    "cluster-admin": {
        "severity": "critical",
        "description": "Full cluster admin access — can do anything",
    },
    "secrets-read": {
        "severity": "critical",
        "description": "Can read secrets (tokens, creds, TLS keys)",
        "match": lambda r: _matches_resource_verb(r, ["secrets"], ["get", "list", "watch"]),
    },
    "secrets-write": {
        "severity": "critical",
        "description": "Can create/modify secrets",
        "match": lambda r: _matches_resource_verb(r, ["secrets"], ["create", "update", "patch"]),
    },
    "pod-exec": {
        "severity": "high",
        "description": "Can exec into pods (container escape risk)",
        "match": lambda r: _matches_subresource(r, "pods", "exec"),
    },
    "pod-create": {
        "severity": "high",
        "description": "Can create pods (mount secrets, run as root)",
        "match": lambda r: _matches_resource_verb(r, ["pods"], ["create"]),
    },
    "escalate": {
        "severity": "critical",
        "description": "Can escalate own RBAC permissions",
        "match": lambda r: "escalate" in r.get("verbs", []),
    },
    "bind": {
        "severity": "critical",
        "description": "Can bind roles to subjects (privilege escalation)",
        "match": lambda r: "bind" in r.get("verbs", []),
    },
    "impersonate": {
        "severity": "critical",
        "description": "Can impersonate users/groups/serviceaccounts",
        "match": lambda r: "impersonate" in r.get("verbs", []),
    },
    "wildcard-resources": {
        "severity": "high",
        "description": "Wildcard (*) access to all resources",
        "match": lambda r: "*" in r.get("resources", []),
    },
    "wildcard-verbs": {
        "severity": "high",
        "description": "Wildcard (*) verbs — all operations allowed",
        "match": lambda r: "*" in r.get("verbs", []),
    },
    "node-proxy": {
        "severity": "high",
        "description": "Can proxy to nodes (kubelet API access)",
        "match": lambda r: _matches_subresource(r, "nodes", "proxy"),
    },
    "persistent-volume-create": {
        "severity": "medium",
        "description": "Can create PVs (potential host path mount)",
        "match": lambda r: _matches_resource_verb(r, ["persistentvolumes"], ["create"]),
    },
}


def _matches_resource_verb(rule: Dict, resources: List[str], verbs: List[str]) -> bool:
    rule_resources = rule.get("resources", [])
    rule_verbs = rule.get("verbs", [])
    has_resource = "*" in rule_resources or any(r in rule_resources for r in resources)
    has_verb = "*" in rule_verbs or any(v in rule_verbs for v in verbs)
    return has_resource and has_verb


def _matches_subresource(rule: Dict, resource: str, subresource: str) -> bool:
    for r in rule.get("resources", []):
        if r == f"{resource}/{subresource}" or r == "*":
            return True
    return False


def _kubectl(cmd: str, timeout: int = 15, max_output: Optional[int] = None) -> str:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=timeout, max_output=max_output)
            if not raw or raw.startswith("COMMAND:"):
                return f"ERROR: {raw}"
            return raw
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else f"ERROR: {r.stderr.strip()}"
    except Exception as e:
        return f"ERROR: {e}"


def _kubectl_json(cmd: str, timeout: int = 15) -> Optional[Dict]:
    # max_output=0 → no truncation, so large JSON outputs (e.g. cluster-wide
    # bindings on large clusters) are not cut mid-document and rejected by
    # json.loads(). Without this the attack-path graph silently loses edges.
    raw = _kubectl(cmd, timeout, max_output=0)
    if raw.startswith("ERROR:"):
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


# Analysis


def analyze_attack_paths() -> Dict:
    """Full RBAC attack path analysis."""
    if not _ENABLED:
        return {"error": "RBAC attack path analyzer is disabled."}

    now = datetime.now(timezone.utc).isoformat()

    # Gather all roles and bindings
    cluster_roles = _kubectl_json("kubectl get clusterroles -o json") or {"items": []}
    roles = _kubectl_json("kubectl get roles -A -o json") or {"items": []}
    cluster_bindings = _kubectl_json("kubectl get clusterrolebindings -o json") or {"items": []}
    role_bindings = _kubectl_json("kubectl get rolebindings -A -o json") or {"items": []}
    service_accounts = _kubectl_json("kubectl get serviceaccounts -A -o json") or {"items": []}

    # Build role → rules map
    role_map = {}
    for cr in cluster_roles.get("items", []):
        name = cr["metadata"]["name"]
        role_map[f"ClusterRole/{name}"] = cr.get("rules", [])
    for r in roles.get("items", []):
        ns = r["metadata"].get("namespace", "")
        name = r["metadata"]["name"]
        role_map[f"Role/{ns}/{name}"] = r.get("rules", [])

    # Build subject → roles map
    subject_roles = {}  # "kind/ns/name" -> [role_refs]
    for cb in cluster_bindings.get("items", []):
        role_ref = cb.get("roleRef", {})
        role_key = f"ClusterRole/{role_ref.get('name', '')}"
        for s in cb.get("subjects", []):
            sub_key = f"{s.get('kind', '')}/{s.get('namespace', '')}/{s.get('name', '')}"
            subject_roles.setdefault(sub_key, []).append(
                {
                    "binding": cb["metadata"]["name"],
                    "role": role_key,
                    "scope": "cluster",
                }
            )

    for rb in role_bindings.get("items", []):
        rb_ns = rb["metadata"].get("namespace", "")
        role_ref = rb.get("roleRef", {})
        kind = role_ref.get("kind", "ClusterRole")
        if kind == "ClusterRole":
            role_key = f"ClusterRole/{role_ref.get('name', '')}"
        else:
            role_key = f"Role/{rb_ns}/{role_ref.get('name', '')}"
        for s in rb.get("subjects", []):
            sub_key = f"{s.get('kind', '')}/{s.get('namespace', rb_ns)}/{s.get('name', '')}"
            subject_roles.setdefault(sub_key, []).append(
                {
                    "binding": rb["metadata"]["name"],
                    "role": role_key,
                    "scope": f"namespace:{rb_ns}",
                }
            )

    # Analyze each subject for dangerous permissions
    findings = []
    high_risk_subjects = []

    for sub_key, roles_list in subject_roles.items():
        parts = sub_key.split("/", 2)
        sub_kind, sub_ns, sub_name = (parts + ["", "", ""])[:3]

        # Skip system accounts
        if sub_name.startswith("system:") and sub_kind != "ServiceAccount":
            continue

        subject_dangers = []
        for role_entry in roles_list:
            role_key = role_entry["role"]
            rules = role_map.get(role_key, [])

            # Check cluster-admin
            if role_key == "ClusterRole/cluster-admin":
                subject_dangers.append(
                    {
                        "permission": "cluster-admin",
                        "severity": "critical",
                        "role": role_key,
                        "binding": role_entry["binding"],
                        "description": _DANGEROUS_PERMISSIONS["cluster-admin"]["description"],
                    }
                )
                continue

            # Check each rule against dangerous patterns
            for rule in rules:
                for perm_name, perm_def in _DANGEROUS_PERMISSIONS.items():
                    if perm_name == "cluster-admin":
                        continue
                    matcher = perm_def.get("match")
                    if matcher and matcher(rule):
                        subject_dangers.append(
                            {
                                "permission": perm_name,
                                "severity": perm_def["severity"],
                                "role": role_key,
                                "binding": role_entry["binding"],
                                "description": perm_def["description"],
                            }
                        )

        if subject_dangers:
            # Deduplicate
            seen = set()
            unique_dangers = []
            for d in subject_dangers:
                key = f"{d['permission']}:{d['role']}"
                if key not in seen:
                    seen.add(key)
                    unique_dangers.append(d)

            max_sev = "low"
            for d in unique_dangers:
                if d["severity"] == "critical":
                    max_sev = "critical"
                    break
                elif d["severity"] == "high" and max_sev != "critical":
                    max_sev = "high"
                elif d["severity"] == "medium" and max_sev not in ("critical", "high"):
                    max_sev = "medium"

            finding = {
                "subject_kind": sub_kind,
                "subject_namespace": sub_ns,
                "subject_name": sub_name,
                "max_severity": max_sev,
                "dangerous_permissions": unique_dangers,
                "total_roles": len(roles_list),
            }
            findings.append(finding)

            if max_sev in ("critical", "high"):
                high_risk_subjects.append(finding)

    # Build attack paths (chains of escalation)
    attack_paths = _build_attack_paths(findings, role_map)

    # Score by namespace
    ns_scores = _score_by_namespace(findings)

    result = {
        "ts": now,
        "scanned": True,
        "total_subjects": len(subject_roles),
        "subjects_with_dangerous_perms": len(findings),
        "high_risk_subjects": len(high_risk_subjects),
        "findings": sorted(
            findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["max_severity"], 4)
        ),
        "attack_paths": attack_paths[:20],
        "namespace_scores": ns_scores,
        "total_cluster_roles": len(cluster_roles.get("items", [])),
        "total_roles": len(roles.get("items", [])),
        "total_service_accounts": len(service_accounts.get("items", [])),
    }

    with _lock:
        global _last_analysis
        _last_analysis = result

    return result


def _build_attack_paths(findings: List[Dict], role_map: Dict) -> List[Dict]:
    """Identify escalation chains."""
    paths = []

    for f in findings:
        perms = {d["permission"] for d in f["dangerous_permissions"]}

        # Pod create + secrets read = can mount any secret
        if "pod-create" in perms and "secrets-read" in perms:
            paths.append(
                {
                    "severity": "critical",
                    "subject": f"{f['subject_kind']}/{f['subject_namespace']}/{f['subject_name']}",
                    "path": "pod-create → mount-secret → credential-theft",
                    "description": "Can create pods that mount any secret, enabling credential theft.",
                }
            )

        # Pod exec + secrets read
        if "pod-exec" in perms and "secrets-read" in perms:
            paths.append(
                {
                    "severity": "critical",
                    "subject": f"{f['subject_kind']}/{f['subject_namespace']}/{f['subject_name']}",
                    "path": "pod-exec → read-secret-env → lateral-movement",
                    "description": "Can exec into pods and read secrets from environment/mounted volumes.",
                }
            )

        # Escalate or bind
        if "escalate" in perms or "bind" in perms:
            paths.append(
                {
                    "severity": "critical",
                    "subject": f"{f['subject_kind']}/{f['subject_namespace']}/{f['subject_name']}",
                    "path": f"{'escalate' if 'escalate' in perms else 'bind'} → self-promote → cluster-admin",
                    "description": "Can escalate own permissions to cluster-admin.",
                }
            )

        # Impersonate
        if "impersonate" in perms:
            paths.append(
                {
                    "severity": "critical",
                    "subject": f"{f['subject_kind']}/{f['subject_namespace']}/{f['subject_name']}",
                    "path": "impersonate → assume-identity → privilege-escalation",
                    "description": "Can impersonate other users/service accounts.",
                }
            )

    return sorted(paths, key=lambda x: {"critical": 0, "high": 1, "medium": 2}.get(x["severity"], 3))


def _score_by_namespace(findings: List[Dict]) -> List[Dict]:
    """Score RBAC risk per namespace."""
    ns_data = {}
    for f in findings:
        ns = f["subject_namespace"] or "cluster-wide"
        if ns not in ns_data:
            ns_data[ns] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "subjects": 0}
        ns_data[ns]["subjects"] += 1
        ns_data[ns][f["max_severity"]] += 1

    scores = []
    for ns, data in ns_data.items():
        risk_score = data["critical"] * 25 + data["high"] * 10 + data["medium"] * 3 + data["low"] * 1
        risk_score = min(100, risk_score)
        level = (
            "critical" if risk_score >= 75 else "high" if risk_score >= 50 else "medium" if risk_score >= 25 else "low"
        )
        scores.append(
            {
                "namespace": ns,
                "risk_score": risk_score,
                "risk_level": level,
                **data,
            }
        )

    return sorted(scores, key=lambda x: -x["risk_score"])


# Summary/ Report


def get_summary() -> Dict:
    with _lock:
        if _last_analysis:
            return {
                "scanned": True,
                "ts": _last_analysis["ts"],
                "total_subjects": _last_analysis["total_subjects"],
                "subjects_with_dangerous_perms": _last_analysis["subjects_with_dangerous_perms"],
                "high_risk_subjects": _last_analysis["high_risk_subjects"],
                "attack_paths": len(_last_analysis["attack_paths"]),
                "total_cluster_roles": _last_analysis["total_cluster_roles"],
                "total_service_accounts": _last_analysis["total_service_accounts"],
            }
    return {"scanned": False}


def get_report() -> Optional[Dict]:
    with _lock:
        return _last_analysis


def build_llm_summary() -> str:
    s = get_summary()
    if not s.get("scanned"):
        return "RBAC ATTACK PATH: No analysis performed yet."
    lines = [
        "RBAC ATTACK PATH ANALYSIS:",
        f"  Total subjects: {s['total_subjects']}",
        f"  Subjects with dangerous perms: {s['subjects_with_dangerous_perms']}",
        f"  High-risk subjects: {s['high_risk_subjects']}",
        f"  Attack paths detected: {s['attack_paths']}",
        f"  ClusterRoles: {s['total_cluster_roles']}, ServiceAccounts: {s['total_service_accounts']}",
    ]
    return "\n".join(lines)
