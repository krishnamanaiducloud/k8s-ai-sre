"""Capacity and SLO forecasting endpoints."""

import asyncio

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from executor import executor as _executor

import capacity_forecast


router = APIRouter(tags=["capacity"])


@router.post("/api/capacity/analyze")
async def capacity_analyze():
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, capacity_forecast.run_analysis)
    return result


@router.get("/api/capacity/summary")
def capacity_summary():
    return capacity_forecast.get_summary()


@router.get("/api/capacity/report")
def capacity_report():
    report = capacity_forecast.get_last_analysis()
    if not report:
        return JSONResponse({"error": "No capacity analysis yet."}, status_code=404)
    return report


@router.get("/api/capacity/pools")
def capacity_pools():
    return {"pools": capacity_forecast.get_pool_projections()}


@router.get("/api/capacity/quotas")
def capacity_quotas():
    return {"quotas": capacity_forecast.get_quota_alerts()}


@router.get("/api/capacity/hpa")
def capacity_hpa():
    return {"hpa": capacity_forecast.get_hpa_suggestions()}
