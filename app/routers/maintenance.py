"""Maintenance window endpoints."""

from fastapi import APIRouter, Request

import maintenance


router = APIRouter(tags=["maintenance"])


@router.get("/api/maintenance")
def get_maintenance():
    return maintenance.get_state()


@router.post("/api/maintenance/enable")
async def enable_maintenance(request: Request):
    body = await request.json()
    reason = body.get("reason", "Maintenance")
    duration = int(body.get("duration_minutes", 60))
    user = body.get("created_by", "user")
    return maintenance.enable(reason=reason, duration_minutes=duration, created_by=user)


@router.post("/api/maintenance/disable")
def disable_maintenance():
    return maintenance.disable()


@router.get("/api/maintenance/suppressed")
def get_suppressed(window_id: int | None = None):
    alerts = maintenance.get_suppressed_alerts(window_id=window_id)
    return {"alerts": alerts}


@router.get("/api/maintenance/history")
def get_maintenance_history(limit: int = 20):
    return {"windows": maintenance.get_history(limit=limit)}
