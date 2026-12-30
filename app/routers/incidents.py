"""Incident persistence, summaries, and runbook endpoints."""

import asyncio

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from executor import executor as _executor

import incident_runbook


router = APIRouter(tags=["incidents"])


@router.get("/api/incidents")
def list_incidents(limit: int = 30):
    try:
        from incident_store import IncidentStore

        rows = IncidentStore.get().list_recent(limit)
        return {"incidents": rows}
    except Exception as exc:
        return {"incidents": [], "error": str(exc)}


@router.get("/api/incidents/detail/{incident_id}")
def get_incident(incident_id: int):
    try:
        from incident_store import IncidentStore

        inc = IncidentStore.get().get_by_id(incident_id)
        return inc or JSONResponse({"error": "Not found"}, status_code=404)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@router.post("/api/incidents/analyze")
async def incidents_analyze():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, incident_runbook.run_analysis)
    return result


@router.get("/api/incidents/summary")
def incidents_summary():
    return incident_runbook.get_summary()


@router.get("/api/incidents/report")
def incidents_report():
    report = incident_runbook.get_last_analysis()
    if not report:
        return JSONResponse({"error": "No incident analysis yet."}, status_code=404)
    return report


@router.get("/api/incidents/runbooks")
def incidents_runbooks():
    return {"runbooks": incident_runbook.get_runbooks()}


@router.get("/api/incidents/correlations")
def incidents_correlations():
    return {"correlations": incident_runbook.get_correlations()}


@router.get("/api/incidents/runbook/{namespace}/{pod}")
def incidents_runbook_pod(namespace: str, pod: str):
    rb = incident_runbook.get_runbook_for_pod(namespace, pod)
    if not rb:
        return JSONResponse({"error": f"No runbook for {namespace}/{pod}"}, status_code=404)
    return rb
