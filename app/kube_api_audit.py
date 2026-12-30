"""Kubernetes API audit log analyzer.

Scans apiserver audit events for suspicious patterns: privilege escalation
attempts, secret access spikes, unusual service account usage, etc.
"""

import json
import logging
import os
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

_SUSPICIOUS_VERBS = {"create", "update", "patch", "delete", "escalate", "bind", "impersonate"}
_SENSITIVE_RESOURCES = {
    "secrets",
    "clusterroles",
    "clusterrolebindings",
    "roles",
    "rolebindings",
    "serviceaccounts",
    "tokenreviews",
    "certificatesigningrequests",
}


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    """Analyze RBAC events and recent audit-relevant activity."""
    # Since direct audit log access varies by cluster, we analyze
    # events + RBAC bindings as a proxy
    events = _kube_json("get events --all-namespaces --field-selector reason=Forbidden -o json")
    sa_tokens = _kube_json("get serviceaccounts --all-namespaces -o json")
    crb = _kube_json("get clusterrolebindings -o json")

    findings = []
    forbidden_by_user = Counter()
    forbidden_by_resource = Counter()

    # Analyze forbidden events (access denied = possible probing)
    if events:
        for ev in events.get("items", []):
            msg = ev.get("message", "")
            ns = ev.get("metadata", {}).get("namespace", "")
            count = ev.get("count", 1)
            obj = ev.get("involvedObject", {})
            forbidden_by_resource[obj.get("kind", "unknown")] += count
            if count > 5:
                findings.append(
                    {
                        "type": "repeated_forbidden",
                        "severity": "MEDIUM",
                        "namespace": ns,
                        "resource": f"{obj.get('kind', '')}/{obj.get('name', '')}",
                        "count": count,
                        "message": msg[:200],
                    }
                )

    # Check for overprivileged cluster role bindings
    high_priv_bindings = []
    if crb:
        for binding in crb.get("items", []):
            role_ref = binding.get("roleRef", {})
            if role_ref.get("name") in ("cluster-admin", "admin"):
                subjects = binding.get("subjects", [])
                for subj in subjects:
                    if subj.get("kind") == "ServiceAccount":
                        high_priv_bindings.append(
                            {
                                "binding": binding.get("metadata", {}).get("name", ""),
                                "role": role_ref.get("name", ""),
                                "subject_kind": subj.get("kind", ""),
                                "subject_name": subj.get("name", ""),
                                "subject_namespace": subj.get("namespace", ""),
                            }
                        )

    # Service accounts with auto-mounted tokens (security risk in 1.24+)
    sa_with_automount = []
    if sa_tokens:
        for sa in sa_tokens.get("items", []):
            meta = sa.get("metadata", {})
            if sa.get("automountServiceAccountToken", True):
                secrets = sa.get("secrets", [])
                if secrets:
                    sa_with_automount.append(
                        {
                            "namespace": meta.get("namespace", ""),
                            "name": meta.get("name", ""),
                            "secret_count": len(secrets),
                        }
                    )

    if high_priv_bindings:
        findings.append(
            {
                "type": "cluster_admin_bindings",
                "severity": "HIGH",
                "count": len(high_priv_bindings),
                "details": high_priv_bindings[:10],
            }
        )

    result = {
        "findings": findings,
        "forbidden_by_resource": dict(forbidden_by_resource.most_common(10)),
        "high_privilege_bindings": high_priv_bindings,
        "sa_automount_risk": sa_with_automount[:50],
        "summary": {
            "findings_count": len(findings),
            "high_priv_bindings": len(high_priv_bindings),
            "sa_automount_count": len(sa_with_automount),
            "forbidden_events": sum(forbidden_by_resource.values()),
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


def get_findings() -> List[Dict]:
    with _lock:
        return _last.get("findings", []) if _last else []
