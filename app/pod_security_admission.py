"""Pod Security Admission (PSA/PSS) compliance scanner.

Checks namespace labels for enforce/audit/warn PSS levels and
evaluates pods against baseline/restricted profiles.
"""

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

_PSA_LABELS = {
    "pod-security.kubernetes.io/enforce",
    "pod-security.kubernetes.io/audit",
    "pod-security.kubernetes.io/warn",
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


def _check_pod_restricted(pod: Dict) -> List[str]:
    """Check a pod spec against restricted profile rules."""
    violations = []
    spec = pod.get("spec", {})
    sec = spec.get("securityContext", {})

    if not sec.get("runAsNonRoot"):
        violations.append("runAsNonRoot not set")
    if not sec.get("seccompProfile"):
        violations.append("no seccompProfile")

    for c in spec.get("containers", []) + spec.get("initContainers", []):
        csec = c.get("securityContext", {})
        name = c.get("name", "?")
        if csec.get("privileged"):
            violations.append(f"{name}: privileged=true")
        if csec.get("allowPrivilegeEscalation", True):
            violations.append(f"{name}: allowPrivilegeEscalation not false")
        caps = csec.get("capabilities", {})
        if not caps.get("drop") or "ALL" not in [str(c).upper() for c in caps.get("drop", [])]:
            violations.append(f"{name}: capabilities.drop ALL missing")
        if caps.get("add"):
            for cap in caps["add"]:
                if cap.upper() not in ("NET_BIND_SERVICE",):
                    violations.append(f"{name}: disallowed capability {cap}")

    return violations


def analyze() -> Dict:
    namespaces = _kube_json("get namespaces -o json")
    pods = _kube_json("get pods --all-namespaces -o json")

    ns_compliance = []
    pod_violations = []

    if namespaces:
        for ns in namespaces.get("items", []):
            name = ns.get("metadata", {}).get("name", "")
            labels = ns.get("metadata", {}).get("labels", {})
            psa = {}
            for label in _PSA_LABELS:
                if label in labels:
                    mode = label.split("/")[-1]
                    psa[mode] = labels[label]

            ns_compliance.append(
                {
                    "namespace": name,
                    "psa_labels": psa,
                    "has_enforce": "enforce" in psa,
                    "enforce_level": psa.get("enforce", "none"),
                }
            )

    if pods:
        for pod in pods.get("items", []):
            violations = _check_pod_restricted(pod)
            if violations:
                meta = pod.get("metadata", {})
                pod_violations.append(
                    {
                        "namespace": meta.get("namespace", ""),
                        "pod": meta.get("name", ""),
                        "violations": violations[:10],
                        "violation_count": len(violations),
                    }
                )

    ns_without = [n for n in ns_compliance if not n["has_enforce"]]

    result = {
        "namespace_compliance": ns_compliance,
        "pod_violations": pod_violations[:100],
        "namespaces_without_psa": [n["namespace"] for n in ns_without],
        "summary": {
            "total_namespaces": len(ns_compliance),
            "with_enforce": sum(1 for n in ns_compliance if n["has_enforce"]),
            "without_enforce": len(ns_without),
            "violating_pods": len(pod_violations),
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
