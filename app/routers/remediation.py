"""Remediation configuration, history, and execution endpoints."""

from fastapi import APIRouter, Depends, Request

import audit_log
import remediation as remediation_service
from auth import require_write


router = APIRouter(tags=["remediation"])


@router.get("/api/remediation/config")
def get_remediation_config():
    return remediation_service.get_config()


@router.get("/api/remediation/log")
def get_remediation_log(limit: int = 50):
    return {"log": remediation_service.get_log(limit)}


@router.post("/api/remediation/execute")
async def execute_remediation(request: Request, identity=Depends(require_write)):
    body = await request.json()
    triggered_by = body.get("triggered_by") or (identity.subject if identity else "manual")
    result = remediation_service.execute(
        action=body.get("action", ""),
        namespace=body.get("namespace", "default"),
        target=body.get("target", ""),
        params=body.get("params", {}),
        triggered_by=triggered_by,
        force=body.get("force", False),
    )
    audit_log.record_request_event(
        request,
        action="remediation.attempt",
        resource_type="remediation",
        resource_name=body.get("target", ""),
        namespace=body.get("namespace", "default"),
        result="success" if result.get("success") else "failure",
        reason=result.get("reason", ""),
        metadata={
            "action": body.get("action", ""),
            "dry_run": result.get("dry_run", True),
            "skipped": result.get("skipped", False),
            "force": bool(body.get("force", False)),
        },
        actor=triggered_by,
    )
    return result


@router.post("/api/remediation/alert-action")
async def alert_remediation(request: Request):
    """Map an alert name to a remediation action and execute it."""
    body = await request.json()
    alert_name = body.get("alert_name", "")
    namespace = body.get("namespace", "default")
    labels = body.get("labels", {})
    result = remediation_service.handle_alert(alert_name, namespace, labels)
    if result is None:
        audit_log.record_request_event(
            request,
            action="remediation.alert_action",
            resource_type="alert",
            resource_name=alert_name,
            namespace=namespace,
            result="failure",
            reason="no remediation mapping",
            metadata={"label_keys": sorted(str(k) for k in labels.keys())},
        )
        return {"skipped": True, "reason": f"No remediation mapping for alert '{alert_name}'"}
    audit_log.record_request_event(
        request,
        action="remediation.alert_action",
        resource_type="alert",
        resource_name=alert_name,
        namespace=namespace,
        result="success" if result.get("success") else "failure",
        reason=result.get("reason", ""),
        metadata={
            "mapped_action": result.get("action", ""),
            "target": result.get("target", ""),
            "dry_run": result.get("dry_run", True),
            "skipped": result.get("skipped", False),
        },
    )
    return result
