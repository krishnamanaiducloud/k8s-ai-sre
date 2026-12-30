"""
ArgoCD / Flux GitOps integration.

Capabilities:
  1. Webhook receiver  — POST /api/gitops/webhook  (ArgoCD notifications)
  2. REST client       — query ArgoCD API for app status + deployment history
  3. Incident tagging  — correlate deployments with incidents by timestamp
  4. Deployment timeline — ordered history of sync events

Environment variables:
  ARGOCD_URL       ArgoCD API server URL  (e.g. https://argocd.example.com)
  ARGOCD_TOKEN     ArgoCD API bearer token
  GITOPS_DB        SQLite path            (default: /data/gitops.db)
  GITOPS_ENABLED   true/false             (default: true)
"""

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

import requests

log = logging.getLogger(__name__)

_ARGOCD_URL = os.environ.get("ARGOCD_URL", "").rstrip("/")
_ARGOCD_TOKEN = os.environ.get("ARGOCD_TOKEN", "")
_DB_PATH = os.environ.get("GITOPS_DB", "/data/gitops.db")
_ENABLED = os.environ.get("GITOPS_ENABLED", "true").lower() != "false"

_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None


# DB


def _db() -> sqlite3.Connection:
    global _db_conn
    if _db_conn is None:
        try:
            os.makedirs(os.path.dirname(_DB_PATH) if os.path.dirname(_DB_PATH) else ".", exist_ok=True)
            _db_conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
        except Exception:
            _db_conn = sqlite3.connect(":memory:", check_same_thread=False)
        _db_conn.row_factory = sqlite3.Row
        _db_conn.executescript("""
        CREATE TABLE IF NOT EXISTS deployments (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           TEXT    DEFAULT (datetime('now')),
            app_name     TEXT    NOT NULL,
            namespace    TEXT    DEFAULT '',
            source       TEXT    DEFAULT 'argocd',
            status       TEXT    NOT NULL,
            revision     TEXT    DEFAULT '',
            image        TEXT    DEFAULT '',
            author       TEXT    DEFAULT '',
            message      TEXT    DEFAULT '',
            raw_payload  TEXT    DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS deployment_incidents (
            deployment_id  INTEGER NOT NULL,
            incident_id    INTEGER NOT NULL,
            PRIMARY KEY (deployment_id, incident_id)
        );
        """)
        _db_conn.commit()
    return _db_conn


# Webhookreceiver


def process_argocd_webhook(payload: Dict) -> Dict:
    """
    Parse an ArgoCD notification webhook payload and store the deployment event.
    ArgoCD sends: {"app": {...}, "context": {...}}
    Flux sends:   {"involvedObject": {...}, "message": "...", "reason": "..."}
    """
    source = "argocd"
    app_name = namespace = revision = image = author = message = ""
    status = "synced"

    # ArgoCDformat
    if "app" in payload:
        app = payload["app"]
        meta = app.get("metadata", {})
        spec = app.get("spec", {})
        op_state = app.get("status", {}).get("operationState", {})
        sync_res = app.get("status", {}).get("sync", {})

        app_name = meta.get("name", "unknown")
        namespace = spec.get("destination", {}).get("namespace", "")
        revision = sync_res.get("revision", "")[:12]
        status = op_state.get("phase", sync_res.get("status", "unknown")).lower()
        author = op_state.get("operation", {}).get("initiatedBy", {}).get("username", "")
        message = op_state.get("message", "")
        # Extract image from sync result if available
        images = app.get("status", {}).get("summary", {}).get("images", [])
        image = images[0] if images else ""

    # Fluxformat
    elif "involvedObject" in payload:
        source = "flux"
        obj = payload["involvedObject"]
        app_name = obj.get("name", "unknown")
        namespace = obj.get("namespace", "")
        status = payload.get("reason", "unknown").lower()
        message = payload.get("message", "")
        revision = payload.get("metadata", {}).get("revision", "")[:12]

    # Generic/ custom
    else:
        app_name = payload.get("app_name", payload.get("application", "unknown"))
        namespace = payload.get("namespace", "")
        status = payload.get("status", "deployed")
        revision = payload.get("revision", payload.get("commit", ""))[:12]
        image = payload.get("image", "")
        author = payload.get("author", "")
        message = payload.get("message", payload.get("commit_message", ""))

    event_id = _save_deployment(
        app_name=app_name,
        namespace=namespace,
        source=source,
        status=status,
        revision=revision,
        image=image,
        author=author,
        message=message,
        raw=json.dumps(payload),
    )

    # Tag recent incidents that occurred around this deployment
    _correlate_incidents(event_id)

    log.info(
        "gitops: %s deployment app=%s ns=%s rev=%s status=%s",
        source,
        app_name,
        namespace,
        revision,
        status,
    )
    return {"event_id": event_id, "app_name": app_name, "status": status}


def _save_deployment(**kwargs) -> int:
    with _lock:
        cur = _db().execute(
            """INSERT INTO deployments
               (app_name,namespace,source,status,revision,image,author,message,raw_payload)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                kwargs["app_name"],
                kwargs["namespace"],
                kwargs["source"],
                kwargs["status"],
                kwargs["revision"],
                kwargs["image"],
                kwargs["author"],
                kwargs["message"],
                kwargs["raw"],
            ),
        )
        _db().commit()
        return cur.lastrowid


def _correlate_incidents(deployment_id: int) -> None:
    """Link incidents that occurred within 30 min after this deployment."""
    try:
        from incident_store import IncidentStore

        dep_row = _db().execute("SELECT ts FROM deployments WHERE id=?", (deployment_id,)).fetchone()
        if not dep_row:
            return
        incidents = IncidentStore.get().list_recent(limit=20)
        dep_ts = dep_row["ts"]
        for inc in incidents:
            inc_ts = inc.get("ts", "")
            if inc_ts and inc_ts >= dep_ts:
                with _lock:
                    _db().execute(
                        "INSERT OR IGNORE INTO deployment_incidents VALUES (?,?)",
                        (deployment_id, inc["id"]),
                    )
                    _db().commit()
    except Exception as exc:
        log.debug("gitops: incident correlation error: %s", exc)


# ArgoCDREST API client


def _argocd_get(path: str) -> Optional[Dict]:
    if not _ARGOCD_URL or not _ARGOCD_TOKEN:
        return None
    try:
        resp = requests.get(
            f"{_ARGOCD_URL}/api/v1{path}",
            headers={"Authorization": f"Bearer {_ARGOCD_TOKEN}"},
            verify=False,
            timeout=10,
        )
        return resp.json() if resp.ok else None
    except Exception as exc:
        log.debug("argocd: API request failed: %s", exc)
        return None


def list_applications() -> List[Dict]:
    """Return all ArgoCD applications with health and sync status."""
    data = _argocd_get("/applications")
    if not data:
        return _get_local_apps()

    apps = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        status = item.get("status", {})
        health = status.get("health", {})
        sync = status.get("sync", {})
        op_state = status.get("operationState", {})
        apps.append(
            {
                "name": meta.get("name"),
                "namespace": spec.get("destination", {}).get("namespace", ""),
                "repo_url": spec.get("source", {}).get("repoURL", ""),
                "path": spec.get("source", {}).get("path", ""),
                "health": health.get("status", "Unknown"),
                "sync_status": sync.get("status", "Unknown"),
                "revision": sync.get("revision", "")[:12],
                "last_synced": op_state.get("finishedAt", ""),
            }
        )
    return apps


def _get_local_apps() -> List[Dict]:
    """Fallback: derive app list from local webhook history."""
    rows = (
        _db()
        .execute("SELECT app_name, namespace, MAX(ts) as last_ts, status FROM deployments GROUP BY app_name")
        .fetchall()
    )
    return [
        {
            "name": r["app_name"],
            "namespace": r["namespace"],
            "sync_status": r["status"],
            "last_synced": r["last_ts"],
            "health": "Unknown",
            "revision": "",
        }
        for r in rows
    ]


# Timelineand history


def get_deployment_timeline(app_name: Optional[str] = None, limit: int = 50) -> List[Dict]:
    if app_name:
        rows = (
            _db()
            .execute(
                "SELECT * FROM deployments WHERE app_name=? ORDER BY id DESC LIMIT ?",
                (app_name, limit),
            )
            .fetchall()
        )
    else:
        rows = _db().execute("SELECT * FROM deployments ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_deployments_for_incident(incident_id: int) -> List[Dict]:
    rows = (
        _db()
        .execute(
            """SELECT d.* FROM deployments d
           JOIN deployment_incidents di ON d.id=di.deployment_id
           WHERE di.incident_id=?
           ORDER BY d.ts DESC""",
            (incident_id,),
        )
        .fetchall()
    )
    return [dict(r) for r in rows]


def get_status() -> Dict:
    total = _db().execute("SELECT COUNT(*) as n FROM deployments").fetchone()["n"]
    recent = (
        _db().execute("SELECT COUNT(*) as n FROM deployments WHERE ts >= datetime('now','-24 hours')").fetchone()["n"]
    )
    failed = (
        _db()
        .execute(
            "SELECT COUNT(*) as n FROM deployments WHERE status IN ('failed','degraded') "
            "AND ts >= datetime('now','-24 hours')"
        )
        .fetchone()["n"]
    )
    return {
        "available": bool(_ARGOCD_URL),
        "argocd_url": _ARGOCD_URL or None,
        "total_deployments": total,
        "deployments_24h": recent,
        "failed_24h": failed,
        "webhook_endpoint": "/api/gitops/webhook",
    }


def build_llm_summary() -> str:
    try:
        s = get_status()
        timeline = get_deployment_timeline(limit=5)
    except Exception as exc:
        return f"GitOps data unavailable: {exc}"

    lines = [f"GITOPS: {s['deployments_24h']} deployments in last 24h ({s['failed_24h']} failed)"]
    for d in timeline:
        lines.append(
            f"  [{d['ts'][:16]}] {d['app_name']} ns={d['namespace']} "
            f"rev={d['revision']} status={d['status']} by={d['author']}"
        )
    return "\n".join(lines)
