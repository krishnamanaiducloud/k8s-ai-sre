"""OpenShift readiness and diagnostics endpoints."""

from fastapi import APIRouter

import openshift_diagnostics


router = APIRouter(tags=["openshift"])


@router.get("/api/openshift/status")
def openshift_status():
    return openshift_diagnostics.detect_openshift()


@router.get("/api/openshift/diagnostics")
def openshift_diagnostics_report(namespace: str = ""):
    return openshift_diagnostics.diagnostics(namespace=namespace)
