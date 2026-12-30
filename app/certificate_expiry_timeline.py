"""Certificate expiry timeline — countdown visualization.

Scans TLS secrets and cert-manager certificates to produce a
timeline showing upcoming expirations with countdown gauges.
"""

import json
import logging
import threading
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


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
    secrets = _kube_json("get secrets --all-namespaces -o json")
    certs = _kube_json("get certificates.cert-manager.io --all-namespaces -o json")

    now = datetime.now(timezone.utc)
    cert_entries = []

    # From cert-manager Certificate resources
    if certs:
        for cert in certs.get("items", []):
            meta = cert.get("metadata", {})
            status = cert.get("status", {})
            spec = cert.get("spec", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")

            not_after = status.get("notAfter", "")
            renewal_time = status.get("renewalTime", "")
            ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions", []))

            days_left = None
            if not_after:
                try:
                    exp_dt = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                    days_left = (exp_dt - now).days
                except (ValueError, TypeError):
                    pass

            cert_entries.append(
                {
                    "source": "cert-manager",
                    "namespace": ns,
                    "name": name,
                    "dns_names": spec.get("dnsNames", []),
                    "issuer": spec.get("issuerRef", {}).get("name", ""),
                    "not_after": not_after,
                    "days_left": days_left,
                    "ready": ready,
                    "renewal_time": renewal_time,
                    "severity": _severity(days_left),
                    "color": _color(days_left),
                }
            )

    # From TLS secrets with cert annotations
    if secrets:
        for secret in secrets.get("items", []):
            if secret.get("type") != "kubernetes.io/tls":
                continue
            meta = secret.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            annotations = meta.get("annotations", {})

            # Skip if already covered by cert-manager
            if any(c["name"] == name and c["namespace"] == ns and c["source"] == "cert-manager" for c in cert_entries):
                continue

            expiry_str = annotations.get("cert-manager.io/certificate-expiry") or annotations.get(
                "cert-manager.io/expiry", ""
            )
            days_left = None
            if expiry_str:
                try:
                    exp_dt = datetime.fromisoformat(expiry_str.replace("Z", "+00:00"))
                    days_left = (exp_dt - now).days
                except (ValueError, TypeError):
                    pass

            if days_left is not None:
                cert_entries.append(
                    {
                        "source": "tls-secret",
                        "namespace": ns,
                        "name": name,
                        "dns_names": [],
                        "not_after": expiry_str,
                        "days_left": days_left,
                        "severity": _severity(days_left),
                        "color": _color(days_left),
                    }
                )

    cert_entries.sort(key=lambda c: c.get("days_left") if c.get("days_left") is not None else 9999)

    # Timeline chart data
    timeline_data = []
    for cert in cert_entries:
        if cert["days_left"] is not None:
            timeline_data.append(
                {
                    "label": f"{cert['namespace']}/{cert['name']}",
                    "days_left": cert["days_left"],
                    "color": cert["color"],
                    "expiry_date": cert.get("not_after", ""),
                }
            )

    result = {
        "certificates": cert_entries,
        "timeline": timeline_data[:50],
        "chart_config": {
            "chart_type": "horizontal_bar",
            "x_axis": "days_left",
            "threshold_lines": [
                {"value": 7, "color": "#ef4444", "label": "Critical (7d)"},
                {"value": 30, "color": "#f59e0b", "label": "Warning (30d)"},
            ],
        },
        "summary": {
            "total_certificates": len(cert_entries),
            "expiring_7d": sum(1 for c in cert_entries if c.get("days_left") is not None and c["days_left"] <= 7),
            "expiring_30d": sum(1 for c in cert_entries if c.get("days_left") is not None and c["days_left"] <= 30),
            "expired": sum(1 for c in cert_entries if c.get("days_left") is not None and c["days_left"] < 0),
            "healthy": sum(1 for c in cert_entries if c.get("days_left") is not None and c["days_left"] > 30),
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _severity(days_left: Optional[int]) -> str:
    if days_left is None:
        return "unknown"
    if days_left < 0:
        return "expired"
    if days_left <= 7:
        return "critical"
    if days_left <= 30:
        return "warning"
    return "healthy"


def _color(days_left: Optional[int]) -> str:
    if days_left is None:
        return "#9ca3af"
    if days_left < 0:
        return "#7f1d1d"
    if days_left <= 7:
        return "#ef4444"
    if days_left <= 30:
        return "#f59e0b"
    return "#22c55e"


def get_timeline() -> List[Dict]:
    with _lock:
        return _last.get("timeline", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
