"""Service account auditor — unused accounts, token exposure, privilege analysis.

Detects service accounts that are unused (no pods reference them),
identifies accounts with cluster-admin privileges, and flags accounts
with automounted tokens in non-system namespaces.
"""

import json
import logging
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease"}


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=25, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    sas = _kube_json("get serviceaccounts --all-namespaces -o json")
    pods = _kube_json("get pods --all-namespaces -o json")
    crbs = _kube_json("get clusterrolebindings -o json")
    rbs = _kube_json("get rolebindings --all-namespaces -o json")

    if not sas:
        return {"service_accounts": [], "summary": {}}

    # Track which SAs are actually used by pods
    used_sas: Set[str] = set()
    if pods:
        for pod in pods.get("items", []):
            ns = pod.get("metadata", {}).get("namespace", "")
            sa = pod.get("spec", {}).get("serviceAccountName", "default")
            used_sas.add(f"{ns}/{sa}")

    # Track SA -> roles via ClusterRoleBindings
    sa_roles: Dict[str, List[str]] = defaultdict(list)
    high_priv_sas: List[Dict] = []
    if crbs:
        for crb in crbs.get("items", []):
            role_ref = crb.get("roleRef", {}).get("name", "")
            for subj in crb.get("subjects", []):
                if subj.get("kind") == "ServiceAccount":
                    key = f"{subj.get('namespace', '')}/{subj.get('name', '')}"
                    sa_roles[key].append(f"ClusterRole/{role_ref}")
                    if role_ref in ("cluster-admin", "admin", "edit"):
                        high_priv_sas.append(
                            {
                                "namespace": subj.get("namespace", ""),
                                "service_account": subj.get("name", ""),
                                "role": role_ref,
                                "binding": crb.get("metadata", {}).get("name", ""),
                                "scope": "cluster",
                            }
                        )

    if rbs:
        for rb in rbs.get("items", []):
            rb_ns = rb.get("metadata", {}).get("namespace", "")
            role_ref = rb.get("roleRef", {}).get("name", "")
            for subj in rb.get("subjects", []):
                if subj.get("kind") == "ServiceAccount":
                    key = f"{subj.get('namespace', rb_ns)}/{subj.get('name', '')}"
                    sa_roles[key].append(f"Role/{role_ref}")

    # Build results
    results = []
    unused = []
    automount_risk = []

    for sa in sas.get("items", []):
        meta = sa.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        key = f"{ns}/{name}"
        created = meta.get("creationTimestamp", "")
        automount = sa.get("automountServiceAccountToken")
        secrets = sa.get("secrets", [])

        is_used = key in used_sas
        roles = sa_roles.get(key, [])
        is_default = name == "default"

        entry = {
            "namespace": ns,
            "name": name,
            "used_by_pods": is_used,
            "roles": roles[:10],
            "role_count": len(roles),
            "automount_token": automount if automount is not None else True,
            "secret_count": len(secrets),
            "is_default": is_default,
            "created": created,
        }
        results.append(entry)

        if not is_used and not is_default and ns not in _SYSTEM_NS:
            unused.append(entry)

        if (automount is None or automount) and ns not in _SYSTEM_NS and not is_default:
            automount_risk.append(
                {
                    "namespace": ns,
                    "service_account": name,
                    "issue": "automountServiceAccountToken not explicitly disabled",
                    "suggestion": "Set automountServiceAccountToken: false if not needed",
                }
            )

    result = {
        "service_accounts": results[:200],
        "unused": unused,
        "high_privilege": high_priv_sas,
        "automount_risk": automount_risk[:50],
        "summary": {
            "total_service_accounts": len(results),
            "used_by_pods": sum(1 for r in results if r["used_by_pods"]),
            "unused": len(unused),
            "high_privilege": len(high_priv_sas),
            "automount_risk": len(automount_risk),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_unused() -> List[Dict]:
    with _lock:
        return _last.get("unused", []) if _last else []


def get_high_privilege() -> List[Dict]:
    with _lock:
        return _last.get("high_privilege", []) if _last else []
