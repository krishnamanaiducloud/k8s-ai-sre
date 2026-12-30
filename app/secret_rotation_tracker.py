"""Secret rotation tracker — detect unrotated and expiring secrets.

Audits secret age, flags secrets exceeding rotation policy thresholds,
detects expiring TLS certificates stored in secrets, and identifies
secrets with no ownerReferences (orphaned).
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
_ROTATION_THRESHOLD_DAYS = 90
_CERT_EXPIRY_WARN_DAYS = 30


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
    secrets = _kube_json("get secrets --all-namespaces -o json")
    if not secrets:
        return {"secrets": [], "summary": {}}

    now = datetime.now(timezone.utc)
    system_ns = {"kube-system", "kube-public", "kube-node-lease"}

    results = []
    overdue = []
    expiring_certs = []
    orphaned = []

    for secret in secrets.get("items", []):
        meta = secret.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        stype = secret.get("type", "Opaque")
        created = meta.get("creationTimestamp", "")
        annotations = meta.get("annotations", {})
        owners = meta.get("ownerReferences", [])
        data_keys = list(secret.get("data", {}).keys()) if secret.get("data") else []

        # Skip service account tokens and system NS
        if stype == "kubernetes.io/service-account-token":
            continue
        if ns in system_ns:
            continue

        # Calculate age
        age_days = None
        if created:
            try:
                ct = datetime.fromisoformat(created.replace("Z", "+00:00"))
                age_days = (now - ct).days
            except (ValueError, TypeError):
                pass

        # Check rotation status
        needs_rotation = False
        if age_days is not None and age_days > _ROTATION_THRESHOLD_DAYS:
            needs_rotation = True

        # Check cert expiry from cert-manager annotations
        cert_expiry = None
        cert_expiry_days = None
        not_after = annotations.get("cert-manager.io/certificate-expiry") or annotations.get("cert-manager.io/expiry")
        if not_after:
            try:
                expiry_dt = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                cert_expiry = not_after
                cert_expiry_days = (expiry_dt - now).days
            except (ValueError, TypeError):
                pass

        is_orphaned = len(owners) == 0 and stype == "Opaque"

        entry = {
            "namespace": ns,
            "name": name,
            "type": stype,
            "age_days": age_days,
            "needs_rotation": needs_rotation,
            "data_keys": data_keys[:10],
            "cert_expiry": cert_expiry,
            "cert_expiry_days": cert_expiry_days,
            "has_owner": len(owners) > 0,
        }
        results.append(entry)

        if needs_rotation:
            overdue.append(entry)
        if cert_expiry_days is not None and cert_expiry_days < _CERT_EXPIRY_WARN_DAYS:
            expiring_certs.append(entry)
        if is_orphaned:
            orphaned.append(entry)

    result = {
        "secrets": results[:200],
        "overdue_rotation": overdue,
        "expiring_certificates": expiring_certs,
        "orphaned_secrets": orphaned[:50],
        "summary": {
            "total_secrets": len(results),
            "overdue_rotation": len(overdue),
            "expiring_certs": len(expiring_certs),
            "orphaned": len(orphaned),
            "rotation_threshold_days": _ROTATION_THRESHOLD_DAYS,
            "cert_warn_threshold_days": _CERT_EXPIRY_WARN_DAYS,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_overdue() -> List[Dict]:
    with _lock:
        return _last.get("overdue_rotation", []) if _last else []


def get_expiring_certs() -> List[Dict]:
    with _lock:
        return _last.get("expiring_certificates", []) if _last else []
