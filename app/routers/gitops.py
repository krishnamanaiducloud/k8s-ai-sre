"""GitOps and ArgoCD endpoints."""

import asyncio

from fastapi import APIRouter, Request

from executor import executor as _executor

import argocd_client


router = APIRouter(tags=["gitops"])


@router.post("/api/gitops/webhook")
async def gitops_webhook(request: Request):
    """Receive ArgoCD / Flux sync notifications."""
    payload = await request.json()
    result = argocd_client.process_argocd_webhook(payload)
    return result


@router.get("/api/gitops/status")
def gitops_status():
    return argocd_client.get_status()


@router.get("/api/gitops/applications")
async def gitops_applications():
    loop = asyncio.get_event_loop()
    apps = await loop.run_in_executor(_executor, argocd_client.list_applications)
    return {"applications": apps}


@router.get("/api/gitops/deployments")
def gitops_deployments(app_name: str | None = None, limit: int = 50):
    return {"deployments": argocd_client.get_deployment_timeline(app_name, limit)}


@router.get("/api/gitops/incidents/{incident_id}/deployments")
def incident_deployments(incident_id: int):
    return {"deployments": argocd_client.get_deployments_for_incident(incident_id)}
