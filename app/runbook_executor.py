"""
Runbook Executor — Execute remediation steps with approval workflow.

Capabilities:
- Define runbooks with ordered steps (kubectl commands)
- Dry-run preview showing exactly what will happen
- Approval workflow (pending → approved → executing → done/failed)
- Automatic rollback on step failure
- Execution audit log
"""

import json
import logging
import os
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("RUNBOOK_EXECUTOR_ENABLED", "true").lower() != "false"
_AUTO_APPROVE = os.environ.get("RUNBOOK_AUTO_APPROVE", "false").lower() == "true"
_EXCLUDED_NS = {"kube-system", "kube-public", "kube-node-lease"}

_lock = threading.Lock()
_runbooks: Dict[str, Dict] = {}  # id -> runbook
_MAX_HISTORY = 50


def _kubectl(cmd: str, timeout: int = 30) -> Dict:
    """Execute a kubectl command and return structured result."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return {
            "command": cmd,
            "exit_code": r.returncode,
            "stdout": r.stdout.strip(),
            "stderr": r.stderr.strip(),
            "success": r.returncode == 0,
        }
    except subprocess.TimeoutExpired:
        return {"command": cmd, "exit_code": -1, "stdout": "", "stderr": "timeout", "success": False}
    except Exception as e:
        return {"command": cmd, "exit_code": -1, "stdout": "", "stderr": str(e), "success": False}


# RunbookTemplates

RUNBOOK_TEMPLATES = {
    "restart-deployment": {
        "name": "Restart Deployment",
        "description": "Rolling restart of a deployment",
        "required_params": ["namespace", "deployment"],
        "steps": [
            {
                "name": "check-status",
                "command": "kubectl rollout status deployment/{deployment} -n {namespace} --timeout=5s 2>/dev/null || true",
            },
            {"name": "restart", "command": "kubectl rollout restart deployment/{deployment} -n {namespace}"},
            {
                "name": "wait-rollout",
                "command": "kubectl rollout status deployment/{deployment} -n {namespace} --timeout=120s",
            },
        ],
        "rollback_steps": [
            {"name": "undo", "command": "kubectl rollout undo deployment/{deployment} -n {namespace}"},
        ],
    },
    "scale-deployment": {
        "name": "Scale Deployment",
        "description": "Scale a deployment to a target replica count",
        "required_params": ["namespace", "deployment", "replicas"],
        "steps": [
            {"name": "current-state", "command": "kubectl get deployment {deployment} -n {namespace} -o wide"},
            {"name": "scale", "command": "kubectl scale deployment/{deployment} -n {namespace} --replicas={replicas}"},
            {
                "name": "verify",
                "command": "kubectl rollout status deployment/{deployment} -n {namespace} --timeout=60s",
            },
        ],
        "rollback_steps": [
            {"name": "undo-scale", "command": "kubectl rollout undo deployment/{deployment} -n {namespace}"},
        ],
    },
    "rollback-deployment": {
        "name": "Rollback Deployment",
        "description": "Rollback to previous revision",
        "required_params": ["namespace", "deployment"],
        "steps": [
            {"name": "history", "command": "kubectl rollout history deployment/{deployment} -n {namespace}"},
            {"name": "rollback", "command": "kubectl rollout undo deployment/{deployment} -n {namespace}"},
            {
                "name": "verify",
                "command": "kubectl rollout status deployment/{deployment} -n {namespace} --timeout=120s",
            },
        ],
        "rollback_steps": [],
    },
    "drain-node": {
        "name": "Drain Node",
        "description": "Safely drain a node for maintenance",
        "required_params": ["node"],
        "steps": [
            {"name": "cordon", "command": "kubectl cordon {node}"},
            {
                "name": "drain",
                "command": "kubectl drain {node} --ignore-daemonsets --delete-emptydir-data --timeout=300s",
            },
        ],
        "rollback_steps": [
            {"name": "uncordon", "command": "kubectl uncordon {node}"},
        ],
    },
    "delete-stuck-pods": {
        "name": "Delete Stuck Pods",
        "description": "Force-delete pods in a stuck state",
        "required_params": ["namespace", "label_selector"],
        "steps": [
            {"name": "list-pods", "command": "kubectl get pods -n {namespace} -l {label_selector} -o wide"},
            {
                "name": "delete",
                "command": "kubectl delete pods -n {namespace} -l {label_selector} --grace-period=0 --force",
            },
            {"name": "verify", "command": "kubectl get pods -n {namespace} -l {label_selector} -o wide"},
        ],
        "rollback_steps": [],
    },
    "custom": {
        "name": "Custom Runbook",
        "description": "User-defined set of commands",
        "required_params": [],
        "steps": [],
        "rollback_steps": [],
    },
}


# RunbookLifecycle


def create_runbook(
    template: str,
    params: Dict,
    custom_steps: List[Dict] = None,
    dry_run: bool = True,
) -> Dict:
    """Create a new runbook from a template."""
    if not _ENABLED:
        return {"error": "Runbook executor is disabled. Set RUNBOOK_EXECUTOR_ENABLED=true."}

    if template not in RUNBOOK_TEMPLATES:
        return {"error": f"Unknown template: {template}", "available": list(RUNBOOK_TEMPLATES.keys())}

    tmpl = RUNBOOK_TEMPLATES[template]
    ns = params.get("namespace", "")
    if ns in _EXCLUDED_NS:
        return {"error": f"Namespace '{ns}' is protected."}

    runbook_id = str(uuid.uuid4())[:8]
    now = datetime.now(timezone.utc).isoformat()

    # Resolve steps with params
    if template == "custom" and custom_steps:
        steps = custom_steps
    else:
        steps = []
        for s in tmpl["steps"]:
            resolved_cmd = s["command"]
            for k, v in params.items():
                resolved_cmd = resolved_cmd.replace(f"{{{k}}}", str(v))
            steps.append(
                {
                    "name": s["name"],
                    "command": resolved_cmd,
                    "status": "pending",
                    "output": None,
                }
            )

    rollback_steps = []
    for s in tmpl.get("rollback_steps", []):
        resolved_cmd = s["command"]
        for k, v in params.items():
            resolved_cmd = resolved_cmd.replace(f"{{{k}}}", str(v))
        rollback_steps.append(
            {
                "name": s["name"],
                "command": resolved_cmd,
                "status": "pending",
                "output": None,
            }
        )

    runbook = {
        "id": runbook_id,
        "template": template,
        "name": tmpl["name"],
        "description": tmpl["description"],
        "params": params,
        "dry_run": dry_run,
        "status": "pending_approval" if not _AUTO_APPROVE and not dry_run else "approved",
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "steps": steps,
        "rollback_steps": rollback_steps,
        "current_step": 0,
        "error": None,
    }

    if dry_run:
        runbook["status"] = "dry_run"
        runbook["completed_at"] = now

    with _lock:
        _runbooks[runbook_id] = runbook
        # Trim history
        if len(_runbooks) > _MAX_HISTORY:
            oldest = sorted(_runbooks.keys(), key=lambda k: _runbooks[k]["created_at"])
            for k in oldest[: len(_runbooks) - _MAX_HISTORY]:
                del _runbooks[k]

    # Auto-execute if approved and not dry-run
    if runbook["status"] == "approved" and not dry_run:
        _execute_runbook(runbook_id)

    return runbook


def approve_runbook(runbook_id: str) -> Dict:
    """Approve a pending runbook for execution."""
    with _lock:
        rb = _runbooks.get(runbook_id)
        if not rb:
            return {"error": f"Runbook {runbook_id} not found."}
        if rb["status"] != "pending_approval":
            return {"error": f"Runbook {runbook_id} is in status '{rb['status']}', not pending."}
        rb["status"] = "approved"

    _execute_runbook(runbook_id)
    with _lock:
        return _runbooks[runbook_id]


def _execute_runbook(runbook_id: str):
    """Execute all steps of an approved runbook."""
    with _lock:
        rb = _runbooks.get(runbook_id)
        if not rb or rb["status"] not in ("approved",):
            return
        rb["status"] = "executing"
        rb["started_at"] = datetime.now(timezone.utc).isoformat()

    failed = False
    for i, step in enumerate(rb["steps"]):
        with _lock:
            rb["current_step"] = i
            step["status"] = "executing"

        result = _kubectl(step["command"])
        step["output"] = result

        if result["success"]:
            step["status"] = "completed"
        else:
            step["status"] = "failed"
            failed = True
            rb["error"] = f"Step '{step['name']}' failed: {result['stderr']}"
            break

    if failed and rb["rollback_steps"]:
        # Execute rollback
        for rs in rb["rollback_steps"]:
            rs["status"] = "executing"
            result = _kubectl(rs["command"])
            rs["output"] = result
            rs["status"] = "completed" if result["success"] else "failed"

    with _lock:
        rb["status"] = "failed" if failed else "completed"
        rb["completed_at"] = datetime.now(timezone.utc).isoformat()


# QueryAPI


def get_runbook(runbook_id: str) -> Optional[Dict]:
    with _lock:
        return _runbooks.get(runbook_id)


def list_runbooks(status: str = None, limit: int = 50) -> List[Dict]:
    with _lock:
        items = list(_runbooks.values())
    if status:
        items = [r for r in items if r["status"] == status]
    return sorted(items, key=lambda x: x["created_at"], reverse=True)[:limit]


def get_summary() -> Dict:
    with _lock:
        total = len(_runbooks)
        by_status = {}
        for r in _runbooks.values():
            by_status[r["status"]] = by_status.get(r["status"], 0) + 1

    return {
        "enabled": _ENABLED,
        "auto_approve": _AUTO_APPROVE,
        "total_runbooks": total,
        "by_status": by_status,
        "templates": list(RUNBOOK_TEMPLATES.keys()),
    }


def build_llm_summary() -> str:
    s = get_summary()
    lines = [
        "RUNBOOK EXECUTOR STATUS:",
        f"  Enabled: {s['enabled']}, Auto-approve: {s['auto_approve']}",
        f"  Total runbooks: {s['total_runbooks']}",
        f"  By status: {json.dumps(s['by_status'])}",
        f"  Templates: {', '.join(s['templates'])}",
    ]
    return "\n".join(lines)
