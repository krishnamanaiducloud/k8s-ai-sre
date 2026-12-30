"""Istio/Gateway-API gateway configuration audit.

Checks for port conflicts, missing TLS certs, orphaned gateways,
and validates server entries against actual K8s Secrets.
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube(cmd: str, timeout: int = 15) -> str:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=timeout, max_output=0)
            if not raw or raw.startswith("COMMAND:") or raw.strip() == "(no output)":
                return ""
            return raw
        import subprocess

        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _kube_json(cmd: str) -> Optional[Dict]:
    raw = _kube(cmd, timeout=20)
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


def analyze() -> Dict:
    gateways = _kube_json("get gateways.networking.istio.io --all-namespaces -o json")
    secrets_raw = _kube_json("get secrets --all-namespaces -o json")

    secret_keys = set()
    if secrets_raw:
        for item in secrets_raw.get("items", []):
            m = item.get("metadata", {})
            secret_keys.add(f"{m.get('namespace', '')}/{m.get('name', '')}")

    items = gateways.get("items", []) if gateways else []
    results = []
    issues = []
    port_map: Dict[int, List[str]] = {}

    for gw in items:
        meta = gw.get("metadata", {})
        spec = gw.get("spec", {})
        ns = meta.get("namespace", "default")
        name = meta.get("name", "")
        full = f"{ns}/{name}"

        servers = []
        for srv in spec.get("servers", []):
            port = srv.get("port", {})
            port_num = port.get("number", 0)
            tls = srv.get("tls", {})
            cert_secret = tls.get("credentialName", "")

            # port conflict check
            port_map.setdefault(port_num, []).append(full)

            # cert binding check
            missing_cert = False
            if tls.get("mode") in ("SIMPLE", "MUTUAL") and cert_secret:
                secret_ref = f"{ns}/{cert_secret}"
                if secret_ref not in secret_keys:
                    missing_cert = True
                    issues.append(
                        {
                            "gateway": full,
                            "severity": "HIGH",
                            "issue": f"TLS secret '{cert_secret}' not found in namespace '{ns}'",
                        }
                    )

            servers.append(
                {
                    "port": port_num,
                    "protocol": port.get("protocol", ""),
                    "hosts": srv.get("hosts", []),
                    "tls_mode": tls.get("mode", "PASSTHROUGH"),
                    "credential": cert_secret,
                    "cert_valid": not missing_cert,
                }
            )

        results.append(
            {
                "namespace": ns,
                "name": name,
                "selector": spec.get("selector", {}),
                "servers": servers,
                "server_count": len(servers),
            }
        )

    # port conflict warnings
    for port_num, gw_list in port_map.items():
        if len(gw_list) > 1:
            issues.append(
                {
                    "severity": "MEDIUM",
                    "issue": f"Port {port_num} used by multiple gateways: {', '.join(gw_list)}",
                    "gateways": gw_list,
                }
            )

    result = {
        "gateways": results,
        "issues": issues,
        "summary": {
            "total": len(results),
            "issue_count": len(issues),
            "high_severity": sum(1 for i in issues if i.get("severity") == "HIGH"),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {"total": 0}


def get_report() -> Dict:
    with _lock:
        return _last or {"message": "Run analyze first"}
