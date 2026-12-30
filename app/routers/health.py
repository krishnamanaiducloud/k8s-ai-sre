"""Health and readiness endpoints."""

import os

from fastapi import APIRouter


router = APIRouter(tags=["health"])


def app_version() -> str:
    """Return the chart-injected application version for health/status output."""
    return os.environ.get("APP_VERSION", "dev").strip() or "dev"


@router.get("/api/health")
def health_check():
    """Lightweight health check for K8s readiness/liveness probes."""
    return {"status": "ok", "version": app_version()}
