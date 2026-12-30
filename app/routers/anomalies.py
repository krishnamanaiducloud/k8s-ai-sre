"""Anomaly detection endpoints."""

import asyncio
import os

from fastapi import APIRouter, Depends

from auth import require_write
from executor import executor as _executor

import anomaly_detector


router = APIRouter(tags=["anomalies"])


@router.get("/api/anomalies")
def get_anomalies(active_only: bool = True, limit: int = 50):
    if active_only:
        return {"anomalies": anomaly_detector.get_active_anomalies(limit)}
    return {"anomalies": anomaly_detector.get_all_anomalies(limit)}


@router.get("/api/anomalies/summary")
def anomaly_summary():
    return anomaly_detector.get_summary()


@router.post("/api/anomalies/{anomaly_id}/resolve", dependencies=[Depends(require_write)])
def resolve_anomaly(anomaly_id: int):
    return {"resolved": anomaly_detector.resolve_anomaly(anomaly_id)}


@router.post("/api/anomalies/scan")
async def run_anomaly_scan():
    """Trigger an immediate anomaly detection cycle.
    Tries Prometheus first; falls back to kubectl-based detection."""
    prom_url = os.environ.get("PROMETHEUS_URL", "")
    loop = asyncio.get_event_loop()
    source = "prometheus"
    found = []

    if prom_url:
        try:
            found = await loop.run_in_executor(_executor, lambda: anomaly_detector.run_detection_cycle(prom_url))
        except Exception:
            found = []

    try:
        kubectl_found = await loop.run_in_executor(_executor, anomaly_detector.run_kubectl_detection_cycle)
        if kubectl_found:
            found.extend(kubectl_found)
            source = "prometheus+kubectl" if prom_url and found else "kubectl"
    except Exception:
        pass

    if not prom_url:
        source = "kubectl"

    return {"found": len(found), "anomalies": found, "source": source}
