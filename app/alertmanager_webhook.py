"""
Alertmanager webhook receiver — auto-triggers RCA on firing alerts and
optionally posts results to Slack or Microsoft Teams.

Passive: if SLACK_WEBHOOK_URL / TEAMS_WEBHOOK_URL are not set, posting is silently skipped.
"""

import hashlib
import json
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, List, Optional

# In-process metrics (PyPI `prometheus-client`, exposed via /metrics from metrics.py).
# Historically this module tried to `import prometheus_client as prom`, but the
# local query client (`prometheus_query.py`, formerly `prometheus_client.py`)
# shadowed the PyPI package on sys.path, so these Counter/Histogram objects were
# silently never created. The module-local rename fixes that.
try:
    import prometheus_client as _pc

    _METRICS_ENABLED = True
except ImportError:
    _METRICS_ENABLED = False

if _METRICS_ENABLED:
    _alerts_received = _pc.Counter("alertmanager_alerts_received_total", "Total alerts received", ["status"])
    _alerts_processed = _pc.Counter("alertmanager_alerts_processed_total", "Total alerts processed")
    _alerts_deduplicated = _pc.Counter("alertmanager_alerts_deduplicated_total", "Total alerts deduplicated")
    _alerts_dropped = _pc.Counter("alertmanager_alerts_dropped_total", "Total alerts dropped due to overload")
    _rca_duration = _pc.Histogram("alertmanager_rca_duration_seconds", "RCA execution duration")
    _notification_duration = _pc.Histogram(
        "alertmanager_notification_duration_seconds", "Notification send duration", ["channel"]
    )
    _notification_failures = _pc.Counter(
        "alertmanager_notification_failures_total", "Notification failures", ["channel"]
    )
    _maintenance_suppressions = _pc.Counter(
        "alertmanager_maintenance_suppressions_total", "Alerts suppressed during maintenance"
    )
else:
    # No-op placeholders
    class _NoOp:
        def inc(self, *args, **kwargs):
            pass

        def observe(self, *args, **kwargs):
            pass

    _alerts_received = _alerts_processed = _alerts_deduplicated = _alerts_dropped = _rca_duration = (
        _notification_duration
    ) = _notification_failures = _maintenance_suppressions = _NoOp()

log = logging.getLogger(__name__)

SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
TEAMS_WEBHOOK_URL = os.environ.get("TEAMS_WEBHOOK_URL", "")
PAGERDUTY_KEY = os.environ.get("PAGERDUTY_ROUTING_KEY", "")
AUTO_RCA_ENABLED = os.environ.get("AUTO_RCA_ENABLED", "true").lower() not in ("false", "0", "no")

# Concurrency control and deduplication
_executor = ThreadPoolExecutor(max_workers=5, thread_name_prefix="alert-rca")
_recent_alerts: Dict[str, float] = {}
_DEDUP_TTL = 300  # seconds
_QUEUE_LIMIT = 100
_RCA_TIMEOUT = 60  # seconds


def _alert_fingerprint(alert: Dict) -> str:
    """Generate a stable fingerprint for deduplication."""
    key = f"{alert.get('name', '')}:{alert.get('namespace', '')}:{alert.get('pod', '')}:{alert.get('node', '')}:{alert.get('severity', '')}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _cleanup_old_alerts():
    """Gradually evict expired alerts to avoid memory leaks."""
    now = time.time()
    expired = [k for k, v in _recent_alerts.items() if now - v > _DEDUP_TTL]
    for k in expired:
        del _recent_alerts[k]


def _is_duplicated(fingerprint: str) -> bool:
    """Return True if this alert was processed recently."""
    now = time.time()
    if fingerprint in _recent_alerts:
        if now - _recent_alerts[fingerprint] < _DEDUP_TTL:
            return True
    _recent_alerts[fingerprint] = now
    # Cleanup old entries periodically (gradual eviction)
    if len(_recent_alerts) > 1000:
        _cleanup_old_alerts()
    return False


def _normalize_severity(sev: str) -> str:
    """Normalize severity for downstream systems."""
    sev = sev.lower()
    if sev not in ("critical", "error", "warning", "info"):
        sev = "warning"
    return sev


def _safe_analyze(question: str, timeout: int = 60) -> str:
    """Run analyze() with timeout to prevent thread hanging."""
    import concurrent.futures

    start = time.time()
    try:
        from agent import analyze

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(analyze, question)
            result = future.result(timeout=timeout)
            _rca_duration.observe(time.time() - start)
            return result
    except concurrent.futures.TimeoutError:
        _rca_duration.observe(timeout)
        log.warning("alertmanager_webhook: RCA timeout after %ds", timeout)
        return f"ERROR: RCA analysis timed out after {timeout} seconds"
    except Exception as exc:
        _rca_duration.observe(time.time() - start)
        log.error("alertmanager_webhook: RCA execution failed: %s", exc)
        return f"ERROR: RCA execution failed: {exc}"


# ---------------------------------------------------------------------------
# Slack / Teams / PagerDuty notification helpers
# ---------------------------------------------------------------------------


def _post_slack(text: str, alert_name: str = "", severity: str = "warning") -> bool:
    if not SLACK_WEBHOOK_URL:
        return False
    import requests

    start = time.time()
    sev_norm = _normalize_severity(severity)
    emoji = {
        "critical": ":rotating_light:",
        "error": ":x:",
        "warning": ":warning:",
        "info": ":information_source:",
    }.get(sev_norm, ":warning:")
    payload = {
        "text": f"{emoji} *K8s AI SRE — Alert: {alert_name} ({sev_norm.upper()})*",
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Alert:* {alert_name} ({sev_norm.upper()})\n*Auto-RCA:*\n```{text[:2500]}```",
                },
            }
        ],
    }
    for attempt in range(3):
        try:
            resp = requests.post(SLACK_WEBHOOK_URL, json=payload, timeout=10)
            if resp.status_code == 200:
                _notification_duration.labels(channel="slack").observe(time.time() - start)
                return True
            log.warning("alertmanager_webhook: Slack post attempt %d failed: %d", attempt + 1, resp.status_code)
        except Exception as exc:
            log.warning("alertmanager_webhook: Slack post attempt %d exception: %s", attempt + 1, exc)
        if attempt < 2:
            time.sleep(2**attempt)  # exponential backoff: 1s, 2s, 4s
    _notification_failures.labels(channel="slack").inc()
    return False


def _post_teams(text: str, alert_name: str = "") -> bool:
    if not TEAMS_WEBHOOK_URL:
        return False
    import requests

    start = time.time()
    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": "FF0000",
        "summary": f"K8s AI SRE Alert: {alert_name}",
        "sections": [
            {
                "activityTitle": f"🚨 K8s SRE Alert: {alert_name}",
                "activitySubtitle": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "text": text[:3000],
                "markdown": True,
            }
        ],
    }
    for attempt in range(3):
        try:
            resp = requests.post(TEAMS_WEBHOOK_URL, json=payload, timeout=10)
            if resp.status_code in (200, 202):
                _notification_duration.labels(channel="teams").observe(time.time() - start)
                return True
            log.warning("alertmanager_webhook: Teams post attempt %d failed: %d", attempt + 1, resp.status_code)
        except Exception as exc:
            log.warning("alertmanager_webhook: Teams post attempt %d exception: %s", attempt + 1, exc)
        if attempt < 2:
            time.sleep(2**attempt)
    _notification_failures.labels(channel="teams").inc()
    return False


def _post_pagerduty(alert_name: str, summary: str, severity: str = "critical") -> bool:
    if not PAGERDUTY_KEY:
        return False
    import requests

    start = time.time()
    payload = {
        "routing_key": PAGERDUTY_KEY,
        "event_action": "trigger",
        "payload": {
            "summary": f"{alert_name}: {summary[:200]}",
            "severity": _normalize_severity(severity),
            "source": "k8s-ai-sre",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "custom_details": {"rca": summary[:500]},
        },
    }
    for attempt in range(3):
        try:
            resp = requests.post(
                "https://events.pagerduty.com/v2/enqueue",
                json=payload,
                timeout=10,
            )
            if resp.status_code in (200, 202):
                _notification_duration.labels(channel="pagerduty").observe(time.time() - start)
                return True
            log.warning("alertmanager_webhook: PagerDuty post attempt %d failed: %d", attempt + 1, resp.status_code)
        except Exception as exc:
            log.warning("alertmanager_webhook: PagerDuty post attempt %d exception: %s", attempt + 1, exc)
        if attempt < 2:
            time.sleep(2**attempt)
    _notification_failures.labels(channel="pagerduty").inc()
    return False


def notify(text: str, alert_name: str, severity: str = "critical") -> Dict:
    """Send notifications to all configured channels. Returns delivery status."""
    return {
        "slack": _post_slack(text, alert_name, severity) if SLACK_WEBHOOK_URL else "not_configured",
        "teams": _post_teams(text, alert_name) if TEAMS_WEBHOOK_URL else "not_configured",
        "pagerduty": _post_pagerduty(alert_name, text, severity) if PAGERDUTY_KEY else "not_configured",
    }


# ---------------------------------------------------------------------------
# Alert parsing
# ---------------------------------------------------------------------------


def parse_alertmanager_payload(body: Dict) -> List[Dict]:
    """
    Parse Alertmanager webhook v1 or v2 payload.
    Returns list of normalized alert dicts.
    """
    alerts = []
    raw_alerts = body.get("alerts") or []

    for a in raw_alerts:
        labels = a.get("labels", {})
        annots = a.get("annotations", {})
        status = a.get("status", "firing")

        alerts.append(
            {
                "name": labels.get("alertname", "UnknownAlert"),
                "status": status,
                "severity": labels.get("severity", "warning"),
                "namespace": labels.get("namespace", ""),
                "pod": labels.get("pod", "") or labels.get("pod_name", ""),
                "node": labels.get("node", "") or labels.get("instance", ""),
                "service": labels.get("service", ""),
                "deployment": labels.get("deployment", ""),
                "summary": annots.get("summary", ""),
                "description": annots.get("description", ""),
                "runbook": annots.get("runbook_url", ""),
                "labels": labels,
                "starts_at": a.get("startsAt", ""),
                "ends_at": a.get("endsAt", ""),
                "generator": a.get("generatorURL", ""),
            }
        )

    return alerts


def build_rca_question(alert: Dict) -> str:
    """
    Build a natural-language question for the agent from an alert.
    Produces a targeted question so the intent classifier routes correctly.
    """
    name = alert["name"]
    ns = alert["namespace"]
    pod = alert["pod"]
    node = alert["node"]
    svc = alert["service"]
    desc = alert["description"] or alert["summary"]
    sev = alert["severity"].upper()

    parts = [f"[ALERTMANAGER AUTO-RCA] Alert: {name} (severity={sev})"]
    if ns:
        parts.append(f"namespace={ns}")
    if pod:
        parts.append(f"pod={pod}")
    if node:
        parts.append(f"node={node}")
    if svc:
        parts.append(f"service={svc}")
    if desc:
        parts.append(f"description={desc}")

    parts.append("Perform full root cause analysis.")
    return " ".join(parts)


# ---------------------------------------------------------------------------
# FastAPI router — import into api.py
# ---------------------------------------------------------------------------


def create_webhook_router():
    """
    Returns a FastAPI APIRouter with the /api/alertmanager/webhook endpoint.
    Imported lazily so this module never crashes if FastAPI is absent.
    """
    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse

    router = APIRouter()

    @router.post("/api/alertmanager/webhook")
    async def alertmanager_webhook(request: Request):
        """
        Receives Alertmanager webhook, runs auto-RCA for each firing alert,
        and posts results to configured notification channels.
        Returns 200 immediately (Alertmanager retry-safe).
        """
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"status": "error", "detail": "Invalid JSON"}, status_code=400)

        alerts = parse_alertmanager_payload(body)
        firing = [a for a in alerts if a["status"] == "firing"]

        # Metrics
        _alerts_received.labels(status="firing").inc(len(firing))
        _alerts_received.labels(status="resolved").inc(len(alerts) - len(firing))

        if not firing:
            return JSONResponse({"status": "ok", "processed": 0})

        # Run RCA in background to avoid blocking Alertmanager
        if AUTO_RCA_ENABLED:
            # Rate limiting: drop if queue is overloaded
            if _executor._work_queue.qsize() > _QUEUE_LIMIT:
                _alerts_dropped.inc(len(firing))
                log.warning("alertmanager_webhook: dropped %d alerts due to queue overload", len(firing))
                return JSONResponse(
                    {
                        "status": "overloaded",
                        "received": len(alerts),
                        "firing": len(firing),
                        "dropped": len(firing),
                        "auto_rca": AUTO_RCA_ENABLED,
                    }
                )
            log.info(
                "alertmanager_webhook: received alerts",
                extra={"total_received": len(alerts), "firing": len(firing), "auto_rca_enabled": AUTO_RCA_ENABLED},
            )
            _executor.submit(_process_alerts_background, firing)

        return JSONResponse(
            {
                "status": "ok",
                "received": len(alerts),
                "firing": len(firing),
                "auto_rca": AUTO_RCA_ENABLED,
            }
        )

    @router.get("/api/alertmanager/status")
    async def alertmanager_status():
        return {
            "auto_rca_enabled": AUTO_RCA_ENABLED,
            "slack_configured": bool(SLACK_WEBHOOK_URL),
            "teams_configured": bool(TEAMS_WEBHOOK_URL),
            "pagerduty_configured": bool(PAGERDUTY_KEY),
        }

    return router


def _process_alerts_background(alerts: List[Dict]) -> None:
    """Background worker: analyze each alert and post results."""
    try:
        from agent import analyze
        from incident_store import IncidentStore
        import maintenance as _maint
    except Exception as exc:
        log.error("alertmanager_webhook: cannot import agent: %s", exc)
        return

    for alert in alerts:
        try:
            # Deduplication check
            fingerprint = _alert_fingerprint(alert)
            if _is_duplicated(fingerprint):
                _alerts_deduplicated.inc()
                log.info(
                    "alertmanager_webhook: deduplicated",
                    extra={"alert": alert["name"], "namespace": alert.get("namespace"), "fingerprint": fingerprint},
                )
                continue

            question = build_rca_question(alert)
            _alerts_processed.inc()
            log.info(
                "alertmanager_webhook: rca_start",
                extra={
                    "alert": alert["name"],
                    "namespace": alert.get("namespace"),
                    "pod": alert.get("pod"),
                    "node": alert.get("node"),
                    "severity": alert.get("severity"),
                    "fingerprint": fingerprint,
                },
            )

            # Maintenancewindow check
            if _maint.is_active():
                _maintenance_suppressions.inc()
                log.info(
                    "alertmanager_webhook: maintenance_suppression",
                    extra={
                        "alert": alert["name"],
                        "namespace": alert.get("namespace"),
                        "severity": alert.get("severity"),
                    },
                )
                try:
                    _maint.log_suppressed_alert(
                        alert_name=alert["name"],
                        severity=_normalize_severity(alert.get("severity", "warning")),
                        namespace=alert.get("namespace", ""),
                        pod=alert.get("pod", ""),
                    )
                except Exception:
                    pass
                # Still run RCA and store incident — just don't notify
                rca = _safe_analyze(question)
                try:
                    IncidentStore.get().save(
                        question=question,
                        response=rca,
                        intent="alertmanager",
                        severity=_normalize_severity(alert["severity"]),
                        category=alert["name"],
                    )
                except Exception:
                    pass
                continue  # skip notify()
            #
            rca = _safe_analyze(question, timeout=_RCA_TIMEOUT)

            # Persist as incident
            try:
                IncidentStore.get().save(
                    question=question,
                    response=rca,
                    intent="alertmanager",
                    severity=_normalize_severity(alert["severity"]),
                    category=alert["name"],
                )
            except Exception:
                pass

            # Notify channels
            notifications = notify(rca, alert_name=alert["name"], severity=_normalize_severity(alert["severity"]))
            log.info(
                "alertmanager_webhook: rca_complete",
                extra={"alert": alert["name"], "fingerprint": fingerprint, "notifications_sent": notifications},
            )

        except Exception as exc:
            log.error("alertmanager_webhook: RCA failed for %s: %s", alert["name"], exc)
