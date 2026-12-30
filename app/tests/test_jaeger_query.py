"""Jaeger query compatibility, using the same shape as OTLP-over-HTTP exports."""

import json
import sys
from datetime import datetime
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import trace_client as tc


def response(status, *rows):
    reply = requests.Response()
    reply.status_code = status
    reply._content = b"\n".join(json.dumps(row).encode() for row in rows)
    reply._content_consumed = True
    return reply


def batch(service, trace, span, parent="", error=False, duration=50):
    return {
        "result": {
            "resourceSpans": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
                "scopeSpans": [{"spans": [{
                    "traceId": trace,
                    "spanId": span,
                    "parentSpanId": parent,
                    "startTimeUnixNano": str(1_000_000 if parent else 1_500_000),
                    "endTimeUnixNano": str(1_500_000 + duration * 1_000_000),
                    "name": "GET /" + service,
                    "kind": 2,
                    "status": {"code": 2 if error else 1},
                    "attributes": [
                        {"key": "http.response.status_code", "value": {"intValue": "503" if error else "200"}},
                        {"key": "http.request.method", "value": {"stringValue": "GET"}},
                    ],
                }]}],
            }]
        }
    }


@pytest.fixture
def calls(monkeypatch):
    monkeypatch.setattr(tc, "JAEGER_URL", "http://jaeger.local/")
    history = []

    def handle(url, **kwargs):
        history.append((url, kwargs.get("params", {})))
        if url.endswith("/v3/services"):
            return response(200, {"services": ["store", "checkout"]})
        if "/api/v3/traces" in url:
            root = batch("checkout", "failure", "root", error=True, duration=1200)
            child = batch("store", "failure", "child", parent="root")
            return response(200, batch("checkout", "ok", "first"), child, root, child)
        return response(404, {})

    monkeypatch.setattr(tc.requests, "get", handle)
    return history


def test_v3_services_and_bounds(calls):
    assert tc.test_connection()["service_count"] == 2
    assert tc.get_services() == ["checkout", "store"]
    rows = tc.get_slow_traces("checkout", min_duration_ms=500, lookback_minutes=17)
    assert [t["trace_id"] for t in rows] == ["failure"]
    params = calls[-1][1]
    assert params["query.service_name"] == "checkout"
    assert params["query.duration_min"] == "0.500000s"
    start, end = (datetime.fromisoformat(params["query.start_time_" + key]) for key in ("min", "max"))
    assert start.tzinfo and (end - start).total_seconds() == 17 * 60


def test_v3_details_join_batches_and_use_parent_over_clock_order(calls):
    detail = tc.get_trace("failure")
    assert detail["trace_id"] == "failure" and detail["root_service"] == "checkout"
    assert detail["span_count"] == 2 and detail["error_count"] == 1
    child, root = sorted(detail["spans"], key=lambda s: s["span_id"])
    assert child["depth"] == 1 and child["parent_id"] == root["span_id"]
    assert root["error"] and root["http_method"] == "GET" and root["http_status"] == "503"
    assert root["duration_ms"] == 1200
    assert tc.get_trace("missing") is None


def test_v3_error_filter_applies_to_selected_service_before_limit(calls):
    assert [t["trace_id"] for t in tc.get_error_traces("checkout", limit=1)] == ["failure"]
    assert tc.get_error_traces("store") == []
    assert tc.get_slow_traces("store", min_duration_ms=500) == []


def test_v3_shared_trace_is_counted_once(calls, monkeypatch):
    stats = tc.aggregate_traces_by_service()["checkout"]
    assert stats["total_traces"] == 2 and stats["span_count"] == 3
    assert stats["error_count"] == 1
    assert stats["p95_ms"] == stats["p99_ms"] == stats["max_duration_ms"] == 1200.5
    monkeypatch.setattr(tc, "kubectl_get_services", lambda: [])
    assert tc.diagnose_tracing()["sample_trace_count"] == 2


@pytest.mark.parametrize("payload", [["store"], {"services": ["store"]}])
def test_existing_service_and_trace_endpoints_stay_compatible(calls, monkeypatch, payload):
    raw = {"traceID": "legacy", "processes": {"p": {"serviceName": "store"}}, "spans": [
        {"processID": "p", "spanID": "a", "operationName": "GET", "duration": 505000, "startTime": 1000},
    ]}

    def legacy(url, **kwargs):
        assert "/v3/" not in url
        return response(200, {"data": payload if url.endswith("/services") else [raw]})

    monkeypatch.setattr(tc.requests, "get", legacy)
    assert tc.test_connection()["service_count"] == 1
    assert tc.get_services() == ["store"]
    assert tc.get_trace("legacy")["duration_ms"] == 505
    assert tc.get_slow_traces("store")[0]["root_service"] == "store"


@pytest.mark.parametrize("status", [401, 403, 429, 503])
def test_do_not_retry_denied_or_unavailable_servers_on_v3(calls, monkeypatch, status):
    def reject(url, **kwargs):
        calls.append(url)
        return response(status, {})

    monkeypatch.setattr(tc.requests, "get", reject)
    assert not tc.test_connection()["available"]
    assert tc.get_slow_traces("checkout") == []
    assert tc.get_trace("failure") is None
    assert len(calls) == 3 and not any("/v3/" in url for url in calls)


def test_no_partial_result_after_stream_error(calls, monkeypatch):
    stream = response(200, batch("checkout", "one", "a"), {"error": {"httpCode": 500}})
    with pytest.raises(ValueError, match="stream error"):
        tc._jaeger_v3_traces(stream)


def test_namespace_filter_does_not_make_ambiguous_trace_names_unique(calls, monkeypatch):
    inventory = [{"service": f"{ns}/api", "name": "api", "namespace": ns} for ns in ("one", "two")]
    monkeypatch.setattr(tc, "kubectl_discover_topology", lambda: inventory)
    monkeypatch.setattr(tc, "_kubectl_json", lambda *a, **kw: {"items": []})
    monkeypatch.setattr(tc, "aggregate_traces_by_service", lambda **kw: {
        "api": {"total_traces": 20}, "api.one.svc": {"total_traces": 3}
    })
    assert tc.kubectl_build_traces("one")[0]["trace_count"] == 3
    assert tc.kubectl_build_traces("two")[0]["trace_count"] == 0


def test_namespaced_search_respects_registered_service_with_no_matches(calls, monkeypatch):
    monkeypatch.setattr(tc, "_jaeger_get_services", lambda: ["checkout", "qa/checkout"])
    assert tc.get_error_traces("qa/checkout") == []
    assert tc.get_slow_traces("qa/checkout") == []
    assert {params.get("query.service_name") for _, params in calls if "query.service_name" in params} == {"qa/checkout"}


def test_only_unique_kubernetes_service_can_use_unqualified_alias(calls, monkeypatch):
    monkeypatch.setattr(tc, "kubectl_get_services", lambda: ["prod/checkout", "qa/checkout"])
    assert tc.get_error_traces("prod/checkout") == []
    monkeypatch.setattr(tc, "kubectl_get_services", lambda: ["qa/checkout"])
    assert tc.get_error_traces("prod/checkout") == []
    assert [t["trace_id"] for t in tc.get_error_traces("qa/checkout")] == ["failure"]


def test_qualified_alias_takes_priority_over_bare_name(calls, monkeypatch):
    attempts = []

    def search(service, **kwargs):
        attempts.append(service)
        if service == "checkout.qa.svc":
            return tc._jaeger_v3_traces(response(200, batch(service, "trace", "span", duration=800)))
        return []

    monkeypatch.setattr(tc, "_jaeger_get_services", lambda: ["checkout", "checkout.qa.svc"])
    monkeypatch.setattr(tc, "_jaeger_get_traces", search)
    result = tc.find_bottleneck("qa/checkout")
    assert attempts == ["qa/checkout", "checkout.qa.svc"]
    assert result["bottleneck_service"] == "checkout.qa.svc"
    assert result["sample_trace_id"] == "trace"


def test_legacy_string_error_tags_agree_with_trace_summary():
    raw = {
        "traceID": "legacy",
        "spans": [
            {"spanID": "a", "tags": [{"key": "error", "value": "false"}]},
            {"spanID": "b", "tags": [{"key": "error", "value": "true"}]},
        ],
    }
    trace = tc._normalize_jaeger_trace(raw)
    assert trace["spans"][0]["error"] is False
    assert trace["spans"][1]["error"] is True
    assert trace["has_errors"] and trace["error_count"] == 1


def test_bottleneck_excludes_parent_and_siblings_in_distributed_trace(calls, monkeypatch):
    def search(url, **kwargs):
        if "/v3/" not in url:
            return response(404, {})
        return response(
            200,
            batch("gateway", "longest", "parent", duration=4000),
            batch("store", "longest", "child", parent="parent", duration=600),
            batch("payment", "longest", "other", parent="parent", duration=3000),
            batch("store", "slowest-store", "root", duration=1200),
        )

    monkeypatch.setattr(tc.requests, "get", search)
    result = tc.find_bottleneck("store")
    assert result["bottleneck_operation"] == "GET /store"
    assert result["sample_trace_id"] == "slowest-store"
    assert result["sample_count"] == 2
    assert result["p99_ms"] == 1200


def test_bottleneck_separates_shared_operation_names_and_uses_nearest_rank(calls, monkeypatch):
    rows = [
        {
            "trace_id": str(i),
            "spans": [
                {"span_id": "a", "operation": "GET", "service": "store", "duration_ms": i},
                {"span_id": "b", "parent_id": "a", "operation": "GET", "service": "db", "duration_ms": 1},
            ],
        }
        for i in range(1, 101)
    ]
    monkeypatch.setattr(tc, "get_slow_traces", lambda *a, **kw: rows)
    result = tc.find_bottleneck("store")
    assert result["sample_count"] == 100
    assert result["p99_ms"] == 99
    assert result["avg_duration_ms"] == 50.5
