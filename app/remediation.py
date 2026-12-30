"""Auto-remediation engine.

Supports restart, scale, kill_pod, cordon/uncordon. Everything defaults to
dry-run mode. There's a per-target cooldown and a circuit breaker so we
don't accidentally nuke a cluster.

See REMEDIATION_* env vars for config.
"""

import logging
import os
import sqlite3
import subprocess
import threading

import kubectl_tool as _kubectl_tool
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("REMEDIATION_ENABLED", "false").lower() == "true"
_DRY_RUN = os.environ.get("REMEDIATION_DRY_RUN", "true").lower() != "false"  # safe default
_COOLDOWN_MIN = int(os.environ.get("REMEDIATION_COOLDOWN_MIN", "10"))
_MAX_PER_HOUR = int(os.environ.get("REMEDIATION_MAX_PER_HOUR", "10"))
_NS_WHITELIST = [s.strip() for s in os.environ.get("REMEDIATION_NS_WHITELIST", "").split(",") if s.strip()]
_DB_PATH = os.environ.get("REMEDIATION_DB", "/data/remediation.db")

_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None

# --- DB ---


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
        CREATE TABLE IF NOT EXISTS remediation_log (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            ts            TEXT    DEFAULT (datetime('now')),
            action        TEXT    NOT NULL,
            namespace     TEXT    DEFAULT '',
            target        TEXT    NOT NULL,
            params        TEXT    DEFAULT '{}',
            dry_run       INTEGER DEFAULT 1,
            success       INTEGER DEFAULT 0,
            output        TEXT    DEFAULT '',
            triggered_by  TEXT    DEFAULT 'auto'
        );
        """)
        _db_conn.commit()
    return _db_conn


# Safetychecks


def _in_cooldown(action: str, target: str) -> bool:
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=_COOLDOWN_MIN)).isoformat()
    row = (
        _db()
        .execute(
            "SELECT id FROM remediation_log WHERE action=? AND target=? AND ts>? AND success=1 LIMIT 1",
            (action, target, cutoff),
        )
        .fetchone()
    )
    return row is not None


def _circuit_open() -> bool:
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    row = (
        _db()
        .execute(
            "SELECT COUNT(*) as cnt FROM remediation_log WHERE ts>? AND success=1 AND dry_run=0",
            (cutoff,),
        )
        .fetchone()
    )
    return (row["cnt"] if row else 0) >= _MAX_PER_HOUR


def _ns_allowed(namespace: str) -> bool:
    if not _NS_WHITELIST:
        return True
    return namespace in _NS_WHITELIST


# Coreexecutor


def _run_kubectl(args: List[str]) -> tuple[bool, str]:
    """Run kubectl and return (success, output)."""
    result = _kubectl_tool.run_text(args, timeout=30)
    if result:
        return True, result
    return False, "kubectl command failed or returned empty"


def _log_action(action, namespace, target, params, dry_run, success, output, triggered_by="auto"):
    import json

    with _lock:
        _db().execute(
            "INSERT INTO remediation_log (action,namespace,target,params,dry_run,success,output,triggered_by) VALUES (?,?,?,?,?,?,?,?)",
            (action, namespace, target, json.dumps(params), int(dry_run), int(success), output, triggered_by),
        )
        _db().commit()


# Publicaction API


def execute(
    action: str,
    namespace: str = "default",
    target: str = "",
    params: Optional[Dict] = None,
    triggered_by: str = "auto",
    force: bool = False,
) -> Dict:
    """
    Execute a remediation action.

    Returns:
        {success, dry_run, skipped, reason, output}
    """
    params = params or {}
    dry_run = _DRY_RUN

    # Gatechecks
    if not _ENABLED and not force:
        return {
            "success": False,
            "dry_run": dry_run,
            "skipped": True,
            "reason": "REMEDIATION_ENABLED=false. Set to true to enable auto-remediation.",
        }

    if not _ns_allowed(namespace):
        return {
            "success": False,
            "dry_run": dry_run,
            "skipped": True,
            "reason": f"Namespace '{namespace}' not in REMEDIATION_NS_WHITELIST.",
        }

    if not dry_run and _circuit_open():
        return {
            "success": False,
            "dry_run": dry_run,
            "skipped": True,
            "reason": f"Circuit breaker open: >{_MAX_PER_HOUR} actions in the last hour.",
        }

    if not dry_run and _in_cooldown(action, target):
        return {
            "success": False,
            "dry_run": dry_run,
            "skipped": True,
            "reason": f"Cooldown: same action on '{target}' within last {_COOLDOWN_MIN} min.",
        }

    # Buildkubectl command
    cmd: List[str] = []

    if action == "restart_deployment":
        cmd = ["rollout", "restart", f"deployment/{target}", "-n", namespace]

    elif action == "scale_deployment":
        replicas = int(params.get("replicas", 1))
        cmd = ["scale", f"deployment/{target}", f"--replicas={replicas}", "-n", namespace]

    elif action == "kill_pod":
        cmd = ["delete", "pod", target, "-n", namespace, "--grace-period=0", "--force"]

    elif action == "cordon_node":
        cmd = ["cordon", target]

    elif action == "uncordon_node":
        cmd = ["uncordon", target]

    else:
        return {"success": False, "dry_run": dry_run, "skipped": True, "reason": f"Unknown action: {action}"}

    # Executeor dry-run
    if dry_run:
        output = f"[DRY RUN] Would execute: kubectl {' '.join(cmd)}"
        log.info("remediation DRY RUN: %s", output)
        success = True
    else:
        log.info("remediation EXECUTING: kubectl %s", " ".join(cmd))
        success, output = _run_kubectl(cmd)

    _log_action(action, namespace, target, params, dry_run, success, output, triggered_by)

    return {
        "success": success,
        "dry_run": dry_run,
        "skipped": False,
        "action": action,
        "namespace": namespace,
        "target": target,
        "output": output,
    }


# Queryhelpers


def get_log(limit: int = 50) -> List[Dict]:
    rows = _db().execute("SELECT * FROM remediation_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_config() -> Dict:
    return {
        "enabled": _ENABLED,
        "dry_run": _DRY_RUN,
        "cooldown_min": _COOLDOWN_MIN,
        "max_per_hour": _MAX_PER_HOUR,
        "ns_whitelist": _NS_WHITELIST,
        "circuit_open": _circuit_open() if _ENABLED else False,
    }


# Alert-triggeredremediation map

ALERT_ACTION_MAP = {
    "KubePodCrashLooping": {"action": "restart_deployment", "target_from": "deployment"},
    "KubePodNotReady": {"action": "kill_pod", "target_from": "pod"},
    "KubeNodeNotReady": {"action": "cordon_node", "target_from": "node"},
    "KubeDeploymentReplicasMismatch": {"action": "restart_deployment", "target_from": "deployment"},
    "ContainerOOMKilled": {"action": "restart_deployment", "target_from": "deployment"},
}


def handle_alert(alert_name: str, namespace: str, labels: Dict) -> Optional[Dict]:
    """
    Map an Alertmanager alert to a remediation action and execute it.
    Returns the result dict or None if no mapping.
    """
    mapping = ALERT_ACTION_MAP.get(alert_name)
    if not mapping:
        return None

    action = mapping["action"]
    target_from = mapping["target_from"]
    target = labels.get(target_from) or labels.get("pod") or labels.get("deployment", "")

    if not target:
        return None

    return execute(
        action=action,
        namespace=namespace,
        target=target,
        triggered_by=f"alert:{alert_name}",
    )
