"""
Integration Hub — External system integrations.

PagerDuty/OpsGenie: Auto-page on P0 findings.
Jira/ServiceNow: Auto-ticket remediations with ownership routing.
Slack: Summarized cluster health digest on cadence.
OPA/Kyverno: Push generated policies.
ArgoCD/Flux: Trigger reconciliation or block deploys.
Wiz/Tenable: Close vuln loop with cluster context.
"""

import json
import logging
import os
import time
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

try:
    import requests as _req
except ImportError:
    _req = None

log = logging.getLogger(__name__)

_lock = threading.Lock()
_last_status: Optional[Dict] = None
_event_log: List[Dict] = []
_MAX_LOG = 200

# Configuration

INTEGRATIONS = {
    "pagerduty": {
        "name": "PagerDuty",
        "enabled": bool(os.environ.get("PAGERDUTY_ROUTING_KEY", "")),
        "env_vars": ["PAGERDUTY_ROUTING_KEY"],
        "description": "Auto-page on P0/P1 findings",
    },
    "opsgenie": {
        "name": "OpsGenie",
        "enabled": bool(os.environ.get("OPSGENIE_API_KEY", "")),
        "env_vars": ["OPSGENIE_API_KEY"],
        "description": "Auto-alert on critical findings",
    },
    "jira": {
        "name": "Jira",
        "enabled": bool(os.environ.get("JIRA_URL", "")),
        "env_vars": ["JIRA_URL", "JIRA_TOKEN", "JIRA_PROJECT"],
        "description": "Auto-create remediation tickets",
    },
    "servicenow": {
        "name": "ServiceNow",
        "enabled": bool(os.environ.get("SNOW_INSTANCE", "") or os.environ.get("SNOW_URL", "")),
        "env_vars": ["SNOW_INSTANCE", "SNOW_URL", "SNOW_USER", "SNOW_PASSWORD", "SNOW_TABLE"],
        "description": "Auto-create incident/change tickets",
    },
    "slack": {
        "name": "Slack",
        "enabled": bool(os.environ.get("SLACK_WEBHOOK_URL", "")),
        "env_vars": ["SLACK_WEBHOOK_URL"],
        "description": "Cluster health digest to channel",
    },
    "opa_kyverno": {
        "name": "OPA / Kyverno",
        "enabled": True,  # Always available via kubectl
        "env_vars": [],
        "description": "Push generated policies to enforce findings",
    },
    "argocd": {
        "name": "ArgoCD",
        "enabled": bool(os.environ.get("ARGOCD_SERVER", "")),
        "env_vars": ["ARGOCD_SERVER", "ARGOCD_AUTH_TOKEN"],
        "description": "Trigger reconciliation or block deploys",
    },
    "flux": {
        "name": "Flux",
        "enabled": True,  # Available via CLI
        "env_vars": [],
        "description": "Trigger reconciliation via flux CLI",
    },
    "wiz": {
        "name": "Wiz",
        "enabled": bool(os.environ.get("WIZ_CLIENT_ID", "")),
        "env_vars": ["WIZ_CLIENT_ID", "WIZ_CLIENT_SECRET"],
        "description": "Correlate vuln data with cluster context",
    },
    "tenable": {
        "name": "Tenable",
        "enabled": bool(os.environ.get("TENABLE_ACCESS_KEY", "")),
        "env_vars": ["TENABLE_ACCESS_KEY", "TENABLE_SECRET_KEY"],
        "description": "Import container scan results",
    },
    "backstage": {
        "name": "Backstage",
        "enabled": bool(os.environ.get("BACKSTAGE_URL", "")),
        "env_vars": ["BACKSTAGE_URL", "BACKSTAGE_CATALOG_URL", "BACKSTAGE_TOKEN"],
        "description": "Developer portal and service catalog context",
    },
}


def _log_event(integration: str, action: str, status: str, detail: str = ""):
    with _lock:
        _event_log.append(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "integration": integration,
                "action": action,
                "status": status,
                "detail": detail[:300],
            }
        )
        if len(_event_log) > _MAX_LOG:
            _event_log.pop(0)


# PagerDuty


def pagerduty_trigger(title: str, severity: str, details: Dict) -> Dict:
    """Trigger a PagerDuty incident."""
    routing_key = os.environ.get("PAGERDUTY_ROUTING_KEY", "")
    if not routing_key or not _req:
        _log_event("pagerduty", "trigger", "skipped", "Not configured")
        return {"sent": False, "reason": "Not configured"}

    pd_severity = {"P0": "critical", "P1": "error", "P2": "warning"}.get(details.get("priority", ""), "info")

    payload = {
        "routing_key": routing_key,
        "event_action": "trigger",
        "payload": {
            "summary": title[:1024],
            "source": "k8s-ai-sre",
            "severity": pd_severity,
            "custom_details": details,
        },
    }

    try:
        resp = _req.post("https://events.pagerduty.com/v2/enqueue", json=payload, timeout=10)
        ok = resp.status_code in (200, 201, 202)
        _log_event("pagerduty", "trigger", "ok" if ok else "error", f"{resp.status_code}: {resp.text[:100]}")
        return {"sent": ok, "status": resp.status_code}
    except Exception as e:
        _log_event("pagerduty", "trigger", "error", str(e))
        return {"sent": False, "error": str(e)}


# OpsGenie


def opsgenie_alert(title: str, priority: str, details: Dict) -> Dict:
    api_key = os.environ.get("OPSGENIE_API_KEY", "")
    if not api_key or not _req:
        return {"sent": False, "reason": "Not configured"}

    og_priority = {"P0": "P1", "P1": "P2", "P2": "P3"}.get(priority, "P4")
    payload = {"message": title[:130], "priority": og_priority, "details": details}

    try:
        resp = _req.post(
            "https://api.opsgenie.com/v2/alerts",
            json=payload,
            headers={"Authorization": f"GenieKey {api_key}"},
            timeout=10,
        )
        ok = resp.status_code in (200, 201, 202)
        _log_event("opsgenie", "alert", "ok" if ok else "error", f"{resp.status_code}")
        return {"sent": ok, "status": resp.status_code}
    except Exception as e:
        _log_event("opsgenie", "alert", "error", str(e))
        return {"sent": False, "error": str(e)}


# Jira


def jira_create_ticket(summary: str, description: str, priority: str, labels: List[str] = None) -> Dict:
    url = os.environ.get("JIRA_URL", "")
    token = os.environ.get("JIRA_TOKEN", "")
    project = os.environ.get("JIRA_PROJECT", "OPS")
    if not url or not token or not _req:
        return {"created": False, "reason": "Not configured"}

    jira_prio = {"P0": "Highest", "P1": "High", "P2": "Medium", "P3": "Low"}.get(priority, "Low")
    payload = {
        "fields": {
            "project": {"key": project},
            "summary": summary[:255],
            "description": description,
            "issuetype": {"name": "Bug"},
            "priority": {"name": jira_prio},
            "labels": labels or ["k8s-sre", "auto-generated"],
        }
    }

    try:
        resp = _req.post(
            f"{url}/rest/api/2/issue",
            json=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            timeout=15,
        )
        ok = resp.status_code in (200, 201)
        key = resp.json().get("key", "") if ok else ""
        _log_event("jira", "create_ticket", "ok" if ok else "error", key or f"{resp.status_code}")
        return {"created": ok, "key": key, "status": resp.status_code}
    except Exception as e:
        _log_event("jira", "create_ticket", "error", str(e))
        return {"created": False, "error": str(e)}


# ServiceNow


def _servicenow_base_url() -> str:
    url = os.environ.get("SNOW_URL", "").strip().rstrip("/")
    if url:
        return url
    instance = os.environ.get("SNOW_INSTANCE", "").strip().rstrip("/")
    if not instance:
        return ""
    if instance.startswith("http://") or instance.startswith("https://"):
        return instance
    return f"https://{instance}.service-now.com"


def servicenow_status() -> Dict:
    base = _servicenow_base_url()
    user = os.environ.get("SNOW_USER", "")
    password = os.environ.get("SNOW_PASSWORD", "")
    table = os.environ.get("SNOW_TABLE", "incident")
    configured = bool(base and user and password and _req)
    return {
        "available": configured,
        "configured": configured,
        "url": base,
        "table": table,
        "detail": "Configured" if configured else "Set SNOW_INSTANCE or SNOW_URL plus SNOW_USER and SNOW_PASSWORD",
    }


def servicenow_create_incident(title: str, description: str, urgency: int = 2) -> Dict:
    base = _servicenow_base_url()
    user = os.environ.get("SNOW_USER", "")
    password = os.environ.get("SNOW_PASSWORD", "")
    table = os.environ.get("SNOW_TABLE", "incident")
    if not base or not user or not password or not _req:
        _log_event("servicenow", "create_incident", "skipped", "Not configured")
        return {"created": False, "reason": "Not configured"}

    payload = {
        "short_description": title[:160],
        "description": description,
        "urgency": urgency,
        "category": "Kubernetes",
    }

    try:
        resp = _req.post(
            f"{base}/api/now/table/{table}",
            json=payload,
            auth=(user, password),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            timeout=15,
        )
        ok = resp.status_code in (200, 201)
        data = {}
        try:
            data = resp.json().get("result", {}) if ok else {}
        except Exception:
            data = {}
        number = data.get("number", "")
        sys_id = data.get("sys_id", "")
        detail = number or sys_id or f"{resp.status_code}: {resp.text[:120]}"
        _log_event("servicenow", "create_incident", "ok" if ok else "error", detail)
        return {
            "created": ok,
            "status": resp.status_code,
            "number": number,
            "sys_id": sys_id,
            "url": f"{base}/nav_to.do?uri={table}.do?sys_id={sys_id}" if ok and sys_id else base,
        }
    except Exception as e:
        _log_event("servicenow", "create_incident", "error", str(e))
        return {"created": False, "error": str(e)}


# Backstage


def backstage_status() -> Dict:
    base = os.environ.get("BACKSTAGE_URL", "").strip().rstrip("/")
    catalog_url = os.environ.get("BACKSTAGE_CATALOG_URL", "").strip().rstrip("/")
    if not catalog_url and base:
        catalog_url = f"{base}/catalog"
    token_configured = bool(os.environ.get("BACKSTAGE_TOKEN", "") or os.environ.get("BACKSTAGE_API_TOKEN", ""))
    configured = bool(base)
    return {
        "available": configured,
        "configured": configured,
        "url": base,
        "catalog_url": catalog_url,
        "local_catalog_url": "/api/backstage/catalog",
        "token_configured": token_configured,
        "detail": "Configured" if configured else "Set BACKSTAGE_URL and optionally BACKSTAGE_TOKEN",
    }


# Slack


def slack_send(message: str, blocks: List[Dict] = None) -> Dict:
    webhook = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not webhook or not _req:
        return {"sent": False, "reason": "Not configured"}

    payload = {"text": message}
    if blocks:
        payload["blocks"] = blocks

    try:
        resp = _req.post(webhook, json=payload, timeout=10)
        ok = resp.status_code == 200
        _log_event("slack", "send", "ok" if ok else "error", f"{resp.status_code}")
        return {"sent": ok, "status": resp.status_code}
    except Exception as e:
        _log_event("slack", "send", "error", str(e))
        return {"sent": False, "error": str(e)}


def slack_health_digest() -> Dict:
    """Send a cluster health digest to Slack."""
    try:
        import executive_dashboard

        report = executive_dashboard.generate_report()
        stats = report.get("summary_stats", {})
        score = report.get("cluster_risk_score", 0)
        level = report.get("risk_level", "low")

        emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(level, "⚪")
        msg = (
            f"{emoji} *K8s Cluster Health Digest*\n"
            f"Risk Score: *{score}/100* ({level})\n"
            f"Incidents: {stats.get('incidents', 0)} | OOM: {stats.get('oomkilled', 0)} | "
            f"Shadows: {stats.get('shadows', 0)} | Failed: {stats.get('failed_applies', 0)}\n"
            f"CPU: {stats.get('cpu_used_pct', 0)}% | Mem: {stats.get('mem_used_pct', 0)}%"
        )
        return slack_send(msg)
    except Exception as e:
        return {"sent": False, "error": str(e)}


# Auto-dispatchon findings


def dispatch_finding(finding: Dict) -> List[Dict]:
    """Auto-dispatch a classified finding to appropriate integrations."""
    results = []
    priority = finding.get("priority", "P4")
    ns = finding.get("namespace", "")
    title = f"[{priority}] {finding.get('pattern', finding.get('type', 'Finding'))}: {ns}/{finding.get('name', finding.get('pod', ''))}"

    # P0/P1: Page
    if priority in ("P0", "P1"):
        if INTEGRATIONS["pagerduty"]["enabled"]:
            results.append({"integration": "pagerduty", **pagerduty_trigger(title, priority, finding)})
        if INTEGRATIONS["opsgenie"]["enabled"]:
            results.append({"integration": "opsgenie", **opsgenie_alert(title, priority, finding)})

    # P0-P2: Ticket
    if priority in ("P0", "P1", "P2"):
        if INTEGRATIONS["jira"]["enabled"]:
            desc = json.dumps(finding, indent=2, default=str)[:3000]
            results.append({"integration": "jira", **jira_create_ticket(title, desc, priority)})
        if servicenow_status().get("available"):
            desc = json.dumps(finding, indent=2, default=str)[:3000]
            urgency = {"P0": 1, "P1": 1, "P2": 2}.get(priority, 3)
            results.append({"integration": "servicenow", **servicenow_create_incident(title, desc, urgency)})

    # All: Slack for P0-P1
    if priority in ("P0", "P1"):
        if INTEGRATIONS["slack"]["enabled"]:
            results.append({"integration": "slack", **slack_send(f"🚨 {title}")})

    return results


# Status


def get_status() -> Dict:
    dynamic = {}
    for k, v in INTEGRATIONS.items():
        enabled = v["enabled"]
        detail = ""
        if k == "servicenow":
            snow = servicenow_status()
            enabled = bool(snow.get("available"))
            detail = snow.get("detail", "")
        elif k == "backstage":
            backstage = backstage_status()
            enabled = bool(backstage.get("available"))
            detail = backstage.get("detail", "")
        dynamic[k] = {
            "name": v["name"],
            "enabled": enabled,
            "description": v["description"],
            "detail": detail,
            "env_vars": v.get("env_vars", []),
        }
        if k == "backstage":
            dynamic[k].update(
                {
                    "url": backstage.get("url", ""),
                    "catalog_url": backstage.get("catalog_url", ""),
                    "local_catalog_url": backstage.get("local_catalog_url", "/api/backstage/catalog"),
                    "token_configured": backstage.get("token_configured", False),
                }
            )
    return {
        "integrations": dynamic,
        "recent_events": list(reversed(_event_log[-20:])),
    }


def get_event_log() -> List[Dict]:
    return list(reversed(_event_log))


def build_llm_summary() -> str:
    status = get_status()
    enabled = [k for k, v in status["integrations"].items() if v["enabled"]]
    disabled = [k for k, v in status["integrations"].items() if not v["enabled"]]
    lines = [
        "INTEGRATION HUB STATUS",
        f"Enabled: {', '.join(enabled) if enabled else 'none'}",
        f"Disabled: {', '.join(disabled) if disabled else 'none'}",
    ]
    events = status.get("recent_events", [])[:5]
    if events:
        lines.append("\nRECENT EVENTS:")
        for e in events:
            lines.append(f"  [{e['status']}] {e['integration']}/{e['action']} — {e.get('detail', '')[:80]}")
    return "\n".join(lines)
