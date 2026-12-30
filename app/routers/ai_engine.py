"""Enterprise AI Intelligence endpoints — /api/ai/* routes.

Covers: Davis-class causal AI, predictive scaler, auto-remediation engine,
golden signal correlator, smart baseline anomaly detection, intelligent alert
reducer, business impact scorer, unified entity graph (Smartscape-class),
natural language insights, and chaos resilience scorer.
"""

import asyncio
from fastapi import APIRouter, Body
from pydantic import BaseModel, Field

from executor import executor as _executor

import davis_ai_engine
import predictive_scaler
import auto_remediation_engine
import golden_signal_correlator
import smart_baseline
import intelligent_alert_reducer
import business_impact_scorer
import unified_entity_graph
import natural_language_insights
import chaos_resilience_scorer
import llm_router


class LLMRouteRequest(BaseModel):
    prompt: str = Field(..., min_length=1)
    task_type: str | None = "default"
    num_predict: int | None = None
    temperature: float | None = None


router = APIRouter(tags=["ai-engine"])


# --- Causal AI Engine (Davis-class) ---


@router.post("/api/ai/causal/analyze")
async def api_causal_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, davis_ai_engine.analyze)


@router.get("/api/ai/causal/problems")
async def api_causal_problems():
    return {"problems": davis_ai_engine.get_problems()}


@router.get("/api/ai/causal/insights")
async def api_causal_insights():
    return davis_ai_engine.get_insights()


@router.get("/api/ai/causal/summary")
async def api_causal_summary():
    return davis_ai_engine.get_summary()


# --- Predictive Scaler ---


@router.post("/api/ai/predictive-scaler/analyze")
async def api_predictive_scaler_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, predictive_scaler.analyze)


@router.get("/api/ai/predictive-scaler/predictions")
async def api_predictive_scaler_predictions():
    return {"predictions": predictive_scaler.get_predictions()}


@router.get("/api/ai/predictive-scaler/summary")
async def api_predictive_scaler_summary():
    return predictive_scaler.get_summary()


# --- Auto-Remediation Engine ---


@router.post("/api/ai/remediation/analyze")
async def api_remediation_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, auto_remediation_engine.analyze)


@router.get("/api/ai/remediation/actions")
async def api_remediation_actions():
    return {"actions": auto_remediation_engine.get_actions()}


@router.get("/api/ai/remediation/summary")
async def api_remediation_summary():
    return auto_remediation_engine.get_summary()


# --- Golden Signal Correlator ---


@router.post("/api/ai/golden-signals/analyze")
async def api_golden_signals_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, golden_signal_correlator.analyze)


@router.get("/api/ai/golden-signals/data")
async def api_golden_signals_data():
    return golden_signal_correlator.get_signals()


@router.get("/api/ai/golden-signals/correlations")
async def api_golden_signals_correlations():
    return {"correlations": golden_signal_correlator.get_correlations()}


@router.get("/api/ai/golden-signals/summary")
async def api_golden_signals_summary():
    return golden_signal_correlator.get_summary()


# --- Smart Baseline (Anomaly Detection) ---


@router.post("/api/ai/baseline/analyze")
async def api_baseline_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, smart_baseline.analyze)


@router.get("/api/ai/baseline/anomalies")
async def api_baseline_anomalies():
    return {"anomalies": smart_baseline.get_anomalies()}


@router.get("/api/ai/baseline/summary")
async def api_baseline_summary():
    return smart_baseline.get_summary()


# --- Intelligent Alert Reducer ---


@router.post("/api/ai/alerts/analyze")
async def api_alert_reduce_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, intelligent_alert_reducer.analyze)


@router.get("/api/ai/alerts/incidents")
async def api_alert_incidents():
    return {"incidents": intelligent_alert_reducer.get_incidents()}


@router.get("/api/ai/alerts/summary")
async def api_alert_reduce_summary():
    return intelligent_alert_reducer.get_summary()


# --- Business Impact Scorer ---


@router.post("/api/ai/business-impact/analyze")
async def api_business_impact_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, business_impact_scorer.analyze)


@router.get("/api/ai/business-impact/report")
async def api_business_impact_report():
    return {"report": business_impact_scorer.get_impact_report()}


@router.get("/api/ai/business-impact/summary")
async def api_business_impact_summary():
    return business_impact_scorer.get_summary()


# --- Unified Entity Graph (Smartscape-class) ---


@router.post("/api/ai/entity-graph/analyze")
async def api_entity_graph_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, unified_entity_graph.analyze)


@router.get("/api/ai/entity-graph/data")
async def api_entity_graph_data():
    return unified_entity_graph.get_graph()


@router.get("/api/ai/entity-graph/health")
async def api_entity_graph_health():
    return unified_entity_graph.get_health()


@router.get("/api/ai/entity-graph/summary")
async def api_entity_graph_summary():
    return unified_entity_graph.get_summary()


# --- Natural Language Insights ---


@router.post("/api/ai/insights/analyze")
async def api_nl_insights_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, natural_language_insights.analyze)


@router.get("/api/ai/insights/narrative")
async def api_nl_narrative():
    return {"narrative": natural_language_insights.get_narrative()}


@router.get("/api/ai/insights/list")
async def api_nl_insights_list():
    return {"insights": natural_language_insights.get_insights()}


@router.get("/api/ai/insights/summary")
async def api_nl_insights_summary():
    return natural_language_insights.get_summary()


# --- Chaos Resilience Scorer ---


@router.post("/api/ai/resilience/analyze")
async def api_resilience_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, chaos_resilience_scorer.analyze)


@router.get("/api/ai/resilience/scores")
async def api_resilience_scores():
    return {"scores": chaos_resilience_scorer.get_scores()}


@router.get("/api/ai/resilience/summary")
async def api_resilience_summary():
    return chaos_resilience_scorer.get_summary()


# --- Multi-LLM Routing ---


@router.get("/api/ai/llm/status")
async def api_llm_status():
    """Return configured LLM providers and routing flags."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, llm_router.status)


@router.post("/api/ai/llm/route")
async def api_llm_route(request: LLMRouteRequest):
    """Route a prompt to the best enabled LLM provider."""
    loop = asyncio.get_event_loop()
    kwargs = {}
    if request.num_predict is not None:
        kwargs["max_tokens"] = request.num_predict
    if request.temperature is not None:
        kwargs["temperature"] = request.temperature
    result = await loop.run_in_executor(
        _executor,
        lambda: llm_router.call_llm(
            request.prompt,
            task_type=request.task_type or "default",
            **kwargs,
        ),
    )
    selection = llm_router.select_provider(task_type=request.task_type or "default")
    return {
        "provider": selection.provider.value,
        "model": selection.model,
        "reason": selection.reason,
        "fallback_provider": selection.fallback_provider.value if selection.fallback_provider else None,
        "fallback_model": selection.fallback_model,
        "response": result,
    }
