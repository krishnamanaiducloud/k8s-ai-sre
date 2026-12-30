"""
webhook_analyzer.py  --  Analyze ValidatingWebhookConfiguration and MutatingWebhookConfiguration.

Webhooks that are slow, misconfigured, or have failurePolicy=Fail can
cause cluster-wide outages by blocking pod creation. This module identifies
risky webhook configurations and timeout issues.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_validating_webhooks() -> List[Dict]:
    """Retrieve all ValidatingWebhookConfigurations."""
    raw = _run("kubectl get validatingwebhookconfigurations -o json")
    if not raw:
        return []
    return _parse_webhooks(raw, "ValidatingWebhook")


def get_mutating_webhooks() -> List[Dict]:
    """Retrieve all MutatingWebhookConfigurations."""
    raw = _run("kubectl get mutatingwebhookconfigurations -o json")
    if not raw:
        return []
    return _parse_webhooks(raw, "MutatingWebhook")


def _parse_webhooks(raw: str, kind: str) -> List[Dict]:
    """Parse webhook configuration JSON."""
    webhooks = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            config_name = meta.get("name", "")

            for wh in item.get("webhooks", []):
                client_config = wh.get("clientConfig", {})
                service = client_config.get("service", {})

                ns_selector = wh.get("namespaceSelector", {})
                obj_selector = wh.get("objectSelector", {})
                rules = wh.get("rules", [])

                affected_resources = []
                for rule in rules:
                    for res in rule.get("resources", []):
                        affected_resources.append(res)

                webhooks.append(
                    {
                        "config_name": config_name,
                        "webhook_name": wh.get("name", ""),
                        "kind": kind,
                        "failure_policy": wh.get("failurePolicy", "Fail"),
                        "timeout_seconds": wh.get("timeoutSeconds", 10),
                        "side_effects": wh.get("sideEffects", "Unknown"),
                        "service_namespace": service.get("namespace", ""),
                        "service_name": service.get("name", ""),
                        "service_port": service.get("port", 443),
                        "url": client_config.get("url", ""),
                        "namespace_selector": ns_selector,
                        "object_selector": obj_selector,
                        "affected_resources": affected_resources,
                        "match_policy": wh.get("matchPolicy", "Equivalent"),
                    }
                )
    except json.JSONDecodeError:
        pass

    return webhooks


def analyze_risks(webhooks: List[Dict]) -> List[Dict]:
    """Identify risky webhook configurations."""
    findings = []

    for wh in webhooks:
        ref = f"{wh['config_name']}/{wh['webhook_name']}"

        # Fail-closed on broad resources
        if wh["failure_policy"] == "Fail" and ("*" in wh["affected_resources"] or "pods" in wh["affected_resources"]):
            findings.append(
                {
                    "severity": "CRITICAL",
                    "webhook": ref,
                    "kind": wh["kind"],
                    "check": "fail_closed_broad",
                    "message": (
                        f"failurePolicy=Fail on broad resources ({', '.join(wh['affected_resources'])}). "
                        f"If the webhook service goes down, pod creation will be blocked cluster-wide."
                    ),
                    "advice": "Consider failurePolicy=Ignore for non-security webhooks, or ensure HA for the service.",
                }
            )

        # High timeout
        if wh["timeout_seconds"] > 15:
            findings.append(
                {
                    "severity": "HIGH",
                    "webhook": ref,
                    "kind": wh["kind"],
                    "check": "high_timeout",
                    "message": f"Timeout is {wh['timeout_seconds']}s — API requests will block for this long if the webhook is slow.",
                    "advice": "Reduce timeout to 5-10s. Webhook should respond quickly or fail fast.",
                }
            )

        # No namespace selector (catches everything)
        if not wh.get("namespace_selector") and not wh.get("object_selector"):
            findings.append(
                {
                    "severity": "MEDIUM",
                    "webhook": ref,
                    "kind": wh["kind"],
                    "check": "no_selector",
                    "message": "No namespace or object selector — webhook intercepts requests across all namespaces.",
                    "advice": "Add a namespaceSelector to exclude kube-system and other system namespaces.",
                }
            )

        # SideEffects not set to None
        if wh.get("side_effects") != "None":
            findings.append(
                {
                    "severity": "LOW",
                    "webhook": ref,
                    "kind": wh["kind"],
                    "check": "side_effects",
                    "message": f"sideEffects is '{wh['side_effects']}' — should be 'None' for safe dry-run support.",
                    "advice": "Set sideEffects: None if the webhook only validates/mutates the request.",
                }
            )

        # Check if webhook service actually exists
        if wh.get("service_name") and wh.get("service_namespace"):
            svc_check = _run(
                f"kubectl get service {wh['service_name']} -n {wh['service_namespace']} "
                f"-o jsonpath='{{.metadata.name}}' 2>/dev/null"
            )
            if not svc_check:
                findings.append(
                    {
                        "severity": "CRITICAL",
                        "webhook": ref,
                        "kind": wh["kind"],
                        "check": "missing_service",
                        "message": f"Backend service {wh['service_namespace']}/{wh['service_name']} not found.",
                        "advice": "The webhook references a missing Service. Remove the webhook or deploy the service.",
                    }
                )

    return findings


def full_analysis() -> Dict:
    """Run a comprehensive webhook analysis."""
    log.info("Analyzing admission webhooks")

    validating = get_validating_webhooks()
    mutating = get_mutating_webhooks()
    all_webhooks = validating + mutating
    findings = analyze_risks(all_webhooks)

    by_severity = {}
    for f in findings:
        s = f["severity"]
        by_severity[s] = by_severity.get(s, 0) + 1

    fail_closed = sum(1 for w in all_webhooks if w["failure_policy"] == "Fail")

    return {
        "total_webhooks": len(all_webhooks),
        "validating": len(validating),
        "mutating": len(mutating),
        "fail_closed_count": fail_closed,
        "findings": findings,
        "by_severity": by_severity,
        "webhooks": all_webhooks,
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable webhook analysis summary."""
    lines = [
        "**Admission Webhook Analysis**\n",
        f"Total Webhooks: {analysis.get('total_webhooks', 0)}  |  "
        f"Validating: {analysis.get('validating', 0)}  |  "
        f"Mutating: {analysis.get('mutating', 0)}  |  "
        f"Fail-Closed: {analysis.get('fail_closed_count', 0)}\n",
    ]

    findings = analysis.get("findings", [])
    if findings:
        lines.append(f"**Issues ({len(findings)}):**")
        for f in findings[:20]:
            lines.append(f"- [{f['severity']}] {f['webhook']}: {f['message']}")
            lines.append(f"  Fix: {f['advice']}")
        if len(findings) > 20:
            lines.append(f"\n... and {len(findings) - 20} more findings.")
    else:
        lines.append("All webhooks are properly configured. No risks detected.")

    return "\n".join(lines)
