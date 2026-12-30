"""RAG (Retrieval Augmented Generation) endpoints — /api/rag/* and /api/reactive/* routes.

Covers: RAG query, documents, status, initialize, Confluence integration,
reactive mode, MCP status, enhanced RCA, predictive forecast.
"""

import asyncio
import re
import time
from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from executor import executor as _executor

router = APIRouter(tags=["rag"])


# ═══════════════════════════════════════════════════════════════════════
# Reactive Mode
# ═══════════════════════════════════════════════════════════════════════

_reactive_mode = {"enabled": False, "auto_refresh_seconds": 30, "alerts_enabled": True}


@router.get("/api/reactive/status")
async def reactive_status():
    """Get reactive mode configuration."""
    return _reactive_mode


@router.post("/api/reactive/toggle")
async def reactive_toggle(request: Request):
    """Toggle reactive mode on/off with optional config."""
    body = await request.json()
    if "enabled" in body:
        _reactive_mode["enabled"] = bool(body["enabled"])
    if "auto_refresh_seconds" in body:
        _reactive_mode["auto_refresh_seconds"] = int(body["auto_refresh_seconds"])
    if "alerts_enabled" in body:
        _reactive_mode["alerts_enabled"] = bool(body["alerts_enabled"])
    return _reactive_mode


# ═══════════════════════════════════════════════════════════════════════
# RAG Store
# ═══════════════════════════════════════════════════════════════════════


def _normalize_rag_stats(stats):
    if not isinstance(stats, dict):
        stats = {}
    if "document_count" not in stats and "total_chunks" in stats:
        stats["document_count"] = stats["total_chunks"]
    if "document_count" not in stats:
        stats["document_count"] = 0
    return stats


def _rag_confluence_config():
    try:
        from confluence_loader import ConfluenceLoader

        loader = ConfluenceLoader()
        config = loader.config_status()
        config["scoped"] = bool(
            config.get("page_ids") or config.get("cql_configured") or config.get("spaces") or config.get("labels")
        )
        return config
    except Exception as exc:
        return {"configured": False, "error": str(exc)}


def _bundled_search(query: str, limit: int) -> dict:
    """Rank only the packaged public guides. Never read other profiles or private indexes."""
    from rag_seed import _SRE_KNOWLEDGE

    def words(text):
        return set(re.findall(r"[\w-]+", text.casefold()))

    terms = words(query) - {"and", "or", "the", "how", "to", "a", "in", "is", "for", "of"}
    ranked = []
    for doc in _SRE_KNOWLEDGE:
        title = words(doc["title"])
        labels = words(" ".join(doc.get("labels", [])))
        matched = terms & (title | labels | words(doc["text"]))
        if matched:
            score = len(matched) / len(terms)
            priority = (score, len(terms & title), len(terms & labels))
            ranked.append((priority, {**doc, "score": score}))
    ranked.sort(key=lambda row: row[0], reverse=True)
    hits = [doc for _, doc in ranked[:limit]]
    return {
        "available": False,
        "mode": "bundled-keyword",
        "message": "Keyword matches from bundled guides only. Semantic search is offline.",
        "hits": hits,
        "count": len(hits),
        "profile": "runbooks",
    }


@router.post("/api/rag/query")
async def rag_query(request: Request):
    """Query the RAG knowledge base directly."""
    import rag_store

    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or not isinstance(body.get("query", ""), str):
        raise HTTPException(status_code=400, detail="Expected an object with a text query")
    query = body.get("query", "")
    k = body.get("k", 5)
    profile = body.get("profile") or body.get("collection_profile")
    if type(k) is not int or not 1 <= k <= 100 or len(query) > 4096:
        raise HTTPException(status_code=400, detail="Use 1–100 results and up to 4096 characters")
    if profile is not None and not isinstance(profile, str):
        raise HTTPException(status_code=400, detail="Expected a profile name")
    if body.get("mode") == "bundled-keyword" and profile in (None, "runbooks"):
        return await run_in_threadpool(_bundled_search, query, k)
    if not query:
        return {"hits": [], "available": rag_store.is_available(), "profile": profile or "runbooks"}
    if not rag_store.is_available():
        return {"hits": [], "available": False, "message": "RAG store not initialized. Index documents first."}
    try:
        hits = await run_in_threadpool(rag_store.retrieve, query, k=k, profile=profile)
        return {
            "hits": hits,
            "available": True,
            "count": len(hits),
            "profile": rag_store._resolve_profile(profile)["name"],
        }
    except Exception as e:
        return {"hits": [], "available": True, "error": str(e), "profile": profile or "runbooks"}


@router.get("/api/rag/documents")
def rag_documents(limit: int = 100, profile: str | None = None):
    """List indexed RAG documents with clickable source metadata for the UI."""
    import rag_store

    if not rag_store.is_available():
        return {"available": False, "documents": [], "count": 0, "profile": profile or "runbooks"}

    try:
        documents = rag_store.list_documents(limit=max(1, min(limit, 250)), profile=profile)
        return {
            "available": True,
            "documents": documents,
            "count": len(documents),
            "profile": rag_store._resolve_profile(profile)["name"],
        }
    except Exception as exc:
        return {"available": True, "documents": [], "count": 0, "error": str(exc), "profile": profile or "runbooks"}


@router.get("/api/rag/status")
def rag_status():
    """RAG store health and stats."""
    import rag_store

    available = rag_store.is_available()
    stats = _normalize_rag_stats(rag_store.get_stats()) if available else {}
    return {
        "available": available,
        "stats": stats,
        "profiles": rag_store.get_profiles(),
        "default_profile": getattr(rag_store, "_RAG_DEFAULT_PROFILE", "runbooks"),
        "confluence": _rag_confluence_config(),
    }


@router.get("/api/rag/profiles")
async def rag_profiles():
    """Return configured RAG knowledge profiles."""
    import rag_store

    return {
        "available": rag_store.is_available(),
        "default_profile": getattr(rag_store, "_RAG_DEFAULT_PROFILE", "runbooks"),
        "profiles": rag_store.get_profiles(),
    }


@router.post("/api/rag/initialize")
def rag_initialize(profile: str | None = None):
    """Initialize the local RAG store by seeding bundled SRE/Kubernetes references."""
    import rag_store

    if not rag_store.is_available():
        return {
            "available": False,
            "initialized": False,
            "message": "RAG dependencies are not installed. Use the full image or install sentence-transformers.",
        }
    try:
        from rag_seed import seed_all_if_empty, seed_if_empty

        if profile == "all":
            indexed_by_profile = seed_all_if_empty()
            stats = _normalize_rag_stats(rag_store.get_stats())
            indexed = sum(indexed_by_profile.values())
        else:
            indexed_by_profile = None
            indexed = seed_if_empty(profile=profile)
            stats = _normalize_rag_stats(rag_store.get_stats(profile=profile))
        return {
            "available": True,
            "initialized": (stats.get("document_count") or 0) > 0,
            "indexed": indexed,
            "indexed_by_profile": indexed_by_profile,
            "profile": stats.get("profile"),
            "stats": stats,
            "message": "RAG store initialized."
            if (stats.get("document_count") or 0) > 0
            else "RAG store is available but no documents were indexed.",
        }
    except Exception as exc:
        return {
            "available": True,
            "initialized": False,
            "error": str(exc),
            "message": "RAG initialization failed. Check backend logs and RAG_STORE_PATH permissions.",
        }


@router.get("/api/rag/confluence/status")
async def rag_confluence_status():
    """Return non-secret Confluence RAG connector status."""
    import rag_store

    return {
        "available": rag_store.is_available(),
        "confluence": _rag_confluence_config(),
    }


@router.post("/api/rag/confluence/test")
async def rag_confluence_test():
    """Test Confluence credentials and base URL without indexing pages."""
    from confluence_loader import ConfluenceLoader

    loader = ConfluenceLoader()
    config = loader.config_status()
    if not config.get("configured"):
        return {
            "ok": False,
            "confluence": config,
            "message": "Set CONFLUENCE_URL, CONFLUENCE_USER, and CONFLUENCE_TOKEN before testing.",
        }

    loop = asyncio.get_event_loop()
    ok = await loop.run_in_executor(_executor, loader.test_connection)
    return {
        "ok": ok,
        "confluence": config,
        "message": "Confluence connection succeeded."
        if ok
        else "Confluence connection failed. Check URL, credentials, and page permissions.",
    }


@router.post("/api/rag/confluence/sync")
async def rag_confluence_sync():
    """Fetch configured Confluence pages and index them into the RAG vector store."""
    import rag_store
    from confluence_loader import ConfluenceLoader

    if not rag_store.is_available():
        return {
            "available": False,
            "indexed": 0,
            "message": "RAG dependencies are not installed. Build/deploy the full RAG image before syncing Confluence.",
        }

    loader = ConfluenceLoader()
    config = loader.config_status()
    scoped = bool(
        config.get("page_ids") or config.get("cql_configured") or config.get("spaces") or config.get("labels")
    )
    if not config.get("configured"):
        return {
            "available": True,
            "indexed": 0,
            "confluence": config,
            "message": "Set CONFLUENCE_URL, CONFLUENCE_USER, and CONFLUENCE_TOKEN in the deployment secret/env first.",
        }
    if not scoped:
        return {
            "available": True,
            "indexed": 0,
            "confluence": config,
            "message": "Set CONFLUENCE_PAGE_IDS, CONFLUENCE_CQL, CONFLUENCE_SPACES, or CONFLUENCE_LABELS to choose pages to index.",
        }

    loop = asyncio.get_event_loop()
    try:
        docs = await loop.run_in_executor(_executor, loader.load_all)
        if not docs:
            return {
                "available": True,
                "indexed": 0,
                "loaded": 0,
                "confluence": config,
                "stats": _normalize_rag_stats(rag_store.get_stats()),
                "message": "No Confluence page chunks were loaded. Check scopes and page permissions.",
            }
        indexed = await loop.run_in_executor(_executor, lambda: rag_store.index_documents(docs))
        stats = _normalize_rag_stats(rag_store.get_stats())
        return {
            "available": True,
            "indexed": indexed,
            "loaded": len(docs),
            "confluence": config,
            "stats": stats,
            "message": f"Indexed {indexed} Confluence chunks.",
        }
    except Exception as exc:
        return {
            "available": True,
            "indexed": 0,
            "confluence": config,
            "error": str(exc),
            "message": "Confluence sync failed. Check backend logs, credentials, scopes, and network access.",
        }


# ═══════════════════════════════════════════════════════════════════════
# Enhanced RCA
# ═══════════════════════════════════════════════════════════════════════


@router.post("/api/rca/enhanced")
async def rca_enhanced(request: Request):
    """Enhanced RCA with 5-Whys, causal chain, and visual timeline."""
    body = await request.json()
    query = body.get("query", "")
    if not query:
        return {"error": "No query provided"}
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_executor, lambda: _run_enhanced_rca(query))
    return result


def _run_enhanced_rca(query: str) -> dict:
    """Run enhanced RCA with 5-Whys analysis."""
    from agent import analyze

    start = time.time()
    raw_result = analyze(query)
    duration = time.time() - start

    rca_text = ""
    if isinstance(raw_result, str):
        if "Root Cause" in raw_result:
            rca_idx = raw_result.find("Root Cause")
            rca_text = raw_result[rca_idx:]
        else:
            rca_text = raw_result

    five_whys = _build_five_whys(rca_text, query)
    timeline = _build_rca_timeline(raw_result if isinstance(raw_result, str) else "")

    return {
        "query": query,
        "duration_seconds": round(duration, 2),
        "rca_summary": rca_text[:2000] if rca_text else "No RCA data available",
        "five_whys": five_whys,
        "timeline": timeline,
        "causal_chain": _extract_causal_chain(rca_text),
        "confidence": "high" if rca_text and len(rca_text) > 200 else "medium",
        "full_analysis": raw_result if isinstance(raw_result, str) else str(raw_result),
    }


def _build_five_whys(rca_text: str, query: str) -> list:
    """Build a 5-Whys chain from RCA analysis."""
    whys = []
    if not rca_text:
        return [{"level": 1, "question": f"Why is {query} happening?", "answer": "Insufficient data to determine"}]

    raw_lines = [line.strip() for line in rca_text.split("\n") if line.strip()]
    lines = [
        line
        for line in raw_lines
        if len(line) > 15
        and not line.startswith("#")
        and not line.startswith("---")
        and not line.startswith("_")
        and not line.startswith("```")
        and line != "---"
    ]

    causes = [
        line
        for line in lines
        if any(
            w in line.lower()
            for w in (
                "root cause",
                "because",
                "due to",
                "triggered by",
                "result of",
                "caused by",
                "reason:",
                "failure:",
                "error:",
                "crash",
            )
        )
    ]

    existing_whys = re.findall(r"\*\*Why #(\d+):\*\*\s*(.+?)(?:\n|$)", rca_text)
    existing_answers = re.findall(r"→\s*(.+?)(?:\n|$)", rca_text)

    if existing_whys and existing_answers:
        for i, ((num, q), a) in enumerate(zip(existing_whys[:5], existing_answers[:5])):
            whys.append({"level": int(num), "question": q.strip(), "answer": a.strip()})
    elif causes:
        clean_causes = [re.sub(r"^[-•*]\s*", "", c).strip() for c in causes[:5]]
        questions = [
            f"Why is {query} happening?",
            "Why is that the root cause?",
            "What underlying factor contributes?",
            "Why wasn't this prevented?",
            "What is the systemic gap?",
        ]
        for i, cause in enumerate(clean_causes[:5]):
            whys.append(
                {
                    "level": i + 1,
                    "question": questions[i] if i < len(questions) else f"Why? (Level {i + 1})",
                    "answer": cause,
                }
            )
    else:
        content_lines = [line for line in lines if not line.startswith("|") and "Unavailable" not in line][:5]
        questions = [
            f"Why is {query} happening?",
            "What is the direct cause?",
            "What is the contributing factor?",
            "Why wasn't this detected earlier?",
            "What is the prevention strategy?",
        ]
        for i, line in enumerate(content_lines):
            answer = re.sub(r"^[-•*]\s*", "", line).strip()
            if answer and len(answer) > 10:
                whys.append({"level": i + 1, "question": questions[i], "answer": answer})

    if not whys:
        whys.append(
            {
                "level": 1,
                "question": f"Why is {query} happening?",
                "answer": "Analysis requires more signal data. Run correlation first.",
            }
        )

    return whys


def _build_rca_timeline(analysis: str) -> list:
    """Extract timeline events from analysis text."""
    timeline = []
    time_patterns = re.findall(r"(\d{1,2}:\d{2}|\d+\s*(?:min|sec|hour|hr)s?\s*ago|T\d{2}:\d{2}:\d{2})", analysis)
    lines = analysis.split("\n")

    for i, line in enumerate(lines[:20]):
        if any(w in line.lower() for w in ("started", "detected", "triggered", "failed", "recovered", "restarted")):
            timeline.append(
                {
                    "order": len(timeline) + 1,
                    "event": line.strip()[:200],
                    "timestamp": time_patterns[len(timeline)]
                    if len(timeline) < len(time_patterns)
                    else f"T+{len(timeline)}",
                }
            )
    if not timeline:
        timeline.append({"order": 1, "event": "Issue detected", "timestamp": "T+0"})
        timeline.append({"order": 2, "event": "Analysis initiated", "timestamp": "T+1"})

    return timeline


def _extract_causal_chain(rca_text: str) -> list:
    """Extract causal chain from RCA text."""
    if not rca_text:
        return []
    chain = []
    lines = [line.strip() for line in rca_text.split("\n") if line.strip() and len(line.strip()) > 15]
    content = [
        line
        for line in lines
        if not line.startswith("#")
        and not line.startswith("---")
        and not line.startswith("_")
        and not line.startswith("```")
        and not line.startswith("|")
        and "Unavailable" not in line
        and "unreachable" not in line.lower()
    ]
    causal = [
        line
        for line in content
        if any(
            w in line.lower()
            for w in (
                "cause",
                "fail",
                "error",
                "trigger",
                "affect",
                "degrad",
                "overload",
                "limit",
                "exceed",
                "timeout",
                "crash",
                "oom",
                "evict",
                "pressure",
            )
        )
    ]
    source = causal if causal else content
    for i, line in enumerate(source[:7]):
        desc = re.sub(r"^[-•*]\s*", "", line).strip()
        desc = re.sub(r"\*\*(.+?)\*\*", r"\1", desc)
        if desc and len(desc) > 10:
            chain.append({"step": i + 1, "description": desc[:300]})
    return chain


# ═══════════════════════════════════════════════════════════════════════
# Predictive Forecast
# ═══════════════════════════════════════════════════════════════════════


@router.get("/api/predictive/forecast")
async def predictive_forecast():
    """Enhanced predictive forecast with multi-metric trend analysis."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, _get_predictive_forecast)


def _get_predictive_forecast() -> dict:
    """Read existing evidence only. Opening the page must not start a cluster scan."""
    import capacity_forecast
    import evidence_scoring
    import predictive_scaler

    return _forecast_from_evidence(
        evidence_scoring.get_trend(limit=2),
        capacity_forecast.get_last_analysis() or {},
        predictive_scaler.get_predictions(),
        time.time(),
    )


def _forecast_from_evidence(snapshots, capacity, predictions, now):
    """Separate observed risk, projected quantities and unsupported probabilities."""
    import math

    def valid(value, ceiling=math.inf):
        return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= ceiling

    def assessed(point):
        return (
            valid(point.get("risk_score"), 100)
            and valid(point.get("confidence_score"), 100)
            and point["confidence_score"] > 0
            and point.get("executed_checks_count", 0) > 0
        )

    # The history store returns oldest first. Do not replace an unassessed
    # latest snapshot with an older score.
    latest = snapshots[-1] if snapshots and assessed(snapshots[-1]) else None
    direction = None
    if latest and len(snapshots) > 1 and assessed(snapshots[-2]):
        delta = latest["risk_score"] - snapshots[-2]["risk_score"]
        direction = "degrading" if delta > 0 else "improving" if delta < 0 else "stable"

    rows = []
    actions = []

    def projection(metric, window, value, unit, current, source):
        trend = None
        if valid(current):
            trend = "rising" if value > current else "falling" if value < current else "stable"
        rows.append({
            "metric": metric,
            "window": window,
            "value": value,
            "unit": unit,
            "trend": trend,
            "source": source,
            "severity": None,
            "probability": None,
        })

    # Capacity analysis projects the share of allocatable resources requested
    # at its configured growth rate. This is not the probability of an outage.
    cluster = capacity.get("cluster") or {}
    for key, label, alloc in (
        ("cpu", "CPU requests", "total_cpu_alloc_m"),
        ("mem", "Memory requests", "total_mem_alloc_mi"),
    ):
        if not valid(cluster.get(alloc)) or cluster[alloc] == 0:
            continue
        for window, values in (cluster.get("projections") or {}).items():
            value = values.get(f"{key}_pct")
            if valid(value, 100):
                projection(label, window, value, "%", cluster.get(f"{key}_req_pct"), "capacity")
    for prediction in predictions:
        series = prediction.get("forecast_cpu_m") or []
        if not series or not valid(series[-1]) or not prediction.get("workload"):
            continue
        workload = f"{prediction.get('namespace', '')}/{prediction['workload']}".lstrip("/")
        projection(
            f"{workload} CPU requests", f"{len(series)} steps", series[-1], "m",
            prediction.get("current_cpu_m"), "predictive_scaler",
        )
        recommendation = prediction.get("scale_recommendation") or {}
        if recommendation.get("reason"):
            actions.append(f"{workload}: {recommendation['reason']}")

    return {
        "timestamp": now,
        "available": bool(latest or rows),
        "risk_observed_at": latest.get("timestamp") if latest else None,
        "capacity_observed_at": capacity.get("ts"),
        "overall_risk_score": latest["risk_score"] / 100 if latest else None,
        "trend_direction": direction,
        "forecasts": rows,
        "recommended_actions": actions,
        "alerts_predicted_24h": None,
        "confidence": latest["confidence_score"] / 100 if latest else None,
        "next_refresh": now + 30,
    }
