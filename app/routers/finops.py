"""FinOps and cost-analysis endpoints."""

import asyncio

from fastapi import APIRouter

from executor import executor as _executor

import finops


router = APIRouter(tags=["finops"])


@router.get("/api/finops/summary")
async def finops_summary():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, finops.cluster_cost_summary)


@router.get("/api/finops/namespaces")
async def finops_namespaces():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.namespace_costs)
    return {"namespaces": data}


@router.get("/api/finops/nodes")
async def finops_nodes():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_node_costs)
    return {"nodes": data}


@router.get("/api/finops/pods")
async def finops_pods():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_pod_resources)
    return {"pods": data}


@router.get("/api/finops/overprov")
async def finops_overprov():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_overprov_pods)
    return {"overprov_pods": data}


@router.get("/api/finops/orphans")
async def finops_orphans():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_orphan_resources)
    return data


@router.get("/api/finops/rightsize")
async def finops_rightsize():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_rightsize_recommendations)
    return data


@router.get("/api/finops/spot")
async def finops_spot():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_spot_candidates)
    return data


@router.get("/api/finops/billing")
async def finops_billing():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.get_cloud_billing)
    return data


@router.get("/api/finops/report")
async def finops_full_report():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, finops.full_cost_report)
    return data
