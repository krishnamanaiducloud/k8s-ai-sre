"""
TLS certificate inventory for Kubernetes secrets and cert-manager resources.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import kubectl_tool

try:
    from cryptography import x509
except Exception:  # pragma: no cover - optional dependency in lightweight dev envs
    x509 = None  # type: ignore[assignment]


def _items(data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    return data.get("items", []) if isinstance(data.get("items"), list) else [data]


def _cert_dt(cert: x509.Certificate, attr: str) -> datetime:
    utc_attr = f"{attr}_utc"
    value = getattr(cert, utc_attr, None)
    if value is None:
        value = getattr(cert, attr)
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
    return value


def _parse_cert(pem_or_der: bytes) -> Tuple[Optional[x509.Certificate], str]:
    if x509 is None:
        return None, "cryptography package is not installed"
    try:
        if pem_or_der.lstrip().startswith(b"-----BEGIN"):
            return x509.load_pem_x509_certificate(pem_or_der), ""
        return x509.load_der_x509_certificate(pem_or_der), ""
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def _secret_refs_from_ingresses() -> Dict[Tuple[str, str], List[str]]:
    refs: Dict[Tuple[str, str], List[str]] = {}
    data = kubectl_tool.run_json(["get", "ingresses", "-A"], timeout=20)
    for item in _items(data):
        meta = item.get("metadata", {}) or {}
        ns = meta.get("namespace", "")
        ingress_name = meta.get("name", "")
        for tls in (item.get("spec", {}) or {}).get("tls", []) or []:
            secret = tls.get("secretName")
            if not secret:
                continue
            refs.setdefault((ns, secret), []).append(ingress_name)
    return refs


def list_tls_certificates(namespace: str = "") -> Dict[str, Any]:
    args = ["get", "secrets"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    data = kubectl_tool.run_json(args, timeout=30)
    ingress_refs = _secret_refs_from_ingresses()
    now = datetime.now(timezone.utc)
    certs: List[Dict[str, Any]] = []

    for secret in _items(data):
        if secret.get("type") != "kubernetes.io/tls":
            continue
        meta = secret.get("metadata", {}) or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        encoded = (secret.get("data", {}) or {}).get("tls.crt", "")
        row: Dict[str, Any] = {
            "namespace": ns,
            "secret": name,
            "status": "unreadable",
            "ingresses": ingress_refs.get((ns, name), []),
        }
        try:
            raw = base64.b64decode(encoded)
        except Exception as exc:  # noqa: BLE001
            row["error"] = str(exc)
            certs.append(row)
            continue

        cert, error = _parse_cert(raw)
        if not cert:
            row["error"] = error
            certs.append(row)
            continue

        not_before = _cert_dt(cert, "not_valid_before")
        not_after = _cert_dt(cert, "not_valid_after")
        days = (not_after - now).days
        status = "expired" if days < 0 else "critical" if days <= 7 else "warning" if days <= 30 else "healthy"
        row.update(
            {
                "status": status,
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial": format(cert.serial_number, "x"),
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_remaining": days,
                "dns_names": _dns_names(cert),
            }
        )
        certs.append(row)

    certs.sort(key=lambda c: (c.get("days_remaining", 999999), c.get("namespace", ""), c.get("secret", "")))
    counts = {"healthy": 0, "warning": 0, "critical": 0, "expired": 0, "unreadable": 0}
    for cert in certs:
        counts[cert.get("status", "unreadable")] = counts.get(cert.get("status", "unreadable"), 0) + 1
    return {"certificates": certs, "count": len(certs), "counts": counts}


def _dns_names(cert: x509.Certificate) -> List[str]:
    if x509 is None:
        return []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return list(san.value.get_values_for_type(x509.DNSName))
    except Exception:
        return []


def cert_manager_certificates(namespace: str = "") -> Dict[str, Any]:
    args = ["get", "certificates.cert-manager.io"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    data = kubectl_tool.run_json(args, timeout=20)
    rows: List[Dict[str, Any]] = []
    for item in _items(data):
        meta = item.get("metadata", {}) or {}
        spec = item.get("spec", {}) or {}
        status = item.get("status", {}) or {}
        ready = ""
        reason = ""
        for cond in status.get("conditions", []) or []:
            if cond.get("type") == "Ready":
                ready = cond.get("status", "")
                reason = cond.get("reason", "")
                break
        rows.append(
            {
                "namespace": meta.get("namespace", ""),
                "name": meta.get("name", ""),
                "secret": spec.get("secretName", ""),
                "issuer": spec.get("issuerRef", {}),
                "ready": ready,
                "reason": reason,
                "not_after": status.get("notAfter", ""),
                "renewal_time": status.get("renewalTime", ""),
            }
        )
    return {"cert_manager": rows, "count": len(rows)}


def certificate_report(namespace: str = "") -> Dict[str, Any]:
    tls = list_tls_certificates(namespace)
    cm = cert_manager_certificates(namespace)
    return {
        "certificates": tls.get("certificates", []),
        "count": tls.get("count", 0),
        "counts": tls.get("counts", {}),
        "cert_manager": cm.get("cert_manager", []),
        "cert_manager_count": cm.get("count", 0),
    }
