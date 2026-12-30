"""Admission webhook latency and failure tracker.

Discovers MutatingWebhookConfigurations and ValidatingWebhookConfigurations,
checks failure policies, timeout settings, and flags risky configs.
"""

import json
import logging
import os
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
    mutating = _kube_json("get mutatingwebhookconfigurations -o json")
    validating = _kube_json("get validatingwebhookconfigurations -o json")

    webhooks = []
    issues = []

    for kind, data in [("Mutating", mutating), ("Validating", validating)]:
        if not data:
            continue
        for cfg in data.get("items", []):
            cfg_name = cfg.get("metadata", {}).get("name", "")
            for wh in cfg.get("webhooks", []):
                name = wh.get("name", "")
                timeout_secs = wh.get("timeoutSeconds", 10)
                failure_policy = wh.get("failurePolicy", "Fail")
                match_policy = wh.get("matchPolicy", "Exact")
                side_effects = wh.get("sideEffects", "Unknown")
                rules = wh.get("rules", [])

                svc = wh.get("clientConfig", {}).get("service", {})
                svc_ref = f"{svc.get('namespace', '')}/{svc.get('name', '')}" if svc else "external"

                entry = {
                    "config_name": cfg_name,
                    "webhook_name": name,
                    "kind": kind,
                    "timeout_seconds": timeout_secs,
                    "failure_policy": failure_policy,
                    "match_policy": match_policy,
                    "side_effects": side_effects,
                    "service": svc_ref,
                    "rule_count": len(rules),
                }
                webhooks.append(entry)

                # Flag dangerous configs
                if failure_policy == "Fail" and timeout_secs > 15:
                    issues.append(
                        {
                            "webhook": name,
                            "severity": "HIGH",
                            "issue": f"Fail policy with {timeout_secs}s timeout — can block API requests",
                        }
                    )
                if side_effects == "Unknown":
                    issues.append(
                        {
                            "webhook": name,
                            "severity": "MEDIUM",
                            "issue": "sideEffects=Unknown — should be None or NoneOnDryRun",
                        }
                    )
                # Catch-all webhooks that match everything
                for rule in rules:
                    if "*" in rule.get("resources", []) and "*" in rule.get("apiGroups", []):
                        issues.append(
                            {
                                "webhook": name,
                                "severity": "WARNING",
                                "issue": "Matches ALL resources in ALL API groups — very broad scope",
                            }
                        )

    result = {
        "webhooks": webhooks,
        "issues": issues,
        "summary": {
            "total_webhooks": len(webhooks),
            "mutating": sum(1 for w in webhooks if w["kind"] == "Mutating"),
            "validating": sum(1 for w in webhooks if w["kind"] == "Validating"),
            "issue_count": len(issues),
            "high_risk": sum(1 for i in issues if i["severity"] == "HIGH"),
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


def get_report() -> Dict:
    with _lock:
        return _last or {"message": "Run analyze first"}
