from __future__ import annotations

import os
import sys


_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)


import visualization_studio as studio
from intent_router import detect_intent


def test_catalog_exposes_builder_surface():
    catalog = studio.catalog()
    assert catalog["tool"]["name"] == "visualization_studio"
    assert "kubernetes" in catalog["data_sources"]
    assert "prometheus" in catalog["data_sources"]
    assert "scatter-plot" in catalog["chart_types"]
    assert "forecast" in catalog["formulas"]
    assert "openshift-route-graph" in catalog["topology_types"]
    assert "kubernetes-capacity" in catalog["templates"]


def test_build_custom_visualization_with_formula():
    result = studio.build(
        {
            "data_source": "kubernetes",
            "metric": "memory_usage",
            "chart_type": "bar",
            "aggregation": "sum",
            "group_by": "namespace",
            "formula": "sum()",
            "use_ai": False,
        }
    )

    assert result["ok"] is True
    assert result["renderer"]["kind"] == "bar"
    assert result["rows"]
    assert result["metadata"]["query"]["metric"] == "memory_usage"
    assert "drilldown" in result


def test_ai_topology_correlation_forecast_and_export():
    ai = studio.ai({"prompt": "Create OpenShift Route topology.", "use_ai": False})
    corr = studio.build({"mode": "correlation", "metric_x": "cpu_usage", "metric_y": "memory_usage"})
    forecast = studio.build({"mode": "forecast", "metric": "pod_count", "data_source": "predictive"})
    exported = studio.export({"format": "csv", "result": corr})

    assert ai["renderer"]["kind"] == "graph"
    assert ai["definition"]["topology_type"] == "openshift-route-graph"
    assert corr["renderer"]["kind"] == "scatter"
    assert corr["rows"]
    assert forecast["summary"]["forecast"] is True
    assert exported["format"] == "csv"
    assert "label" in exported["content"].splitlines()[0]


def test_saved_dashboard_round_trip(tmp_path, monkeypatch):
    store = tmp_path / "dashboards.json"
    monkeypatch.setenv("VIZ_STUDIO_STORE", str(store))
    saved = studio.save_dashboard(
        {
            "dashboard": {
                "title": "Test Dashboard",
                "owner": "tester",
                "widgets": [{"definition": {"title": "Widget"}}],
                "tags": ["test"],
            }
        }
    )

    assert saved["ok"] is True
    assert studio.list_saved()["dashboards"][0]["title"] == "Test Dashboard"
    deleted = studio.delete_dashboard(saved["dashboard"]["id"])
    assert deleted["dashboards"] == []


def test_intent_router_detects_visualization_studio():
    assert detect_intent("Create a heatmap of pod restarts")["primary"] == "visualization_studio"
    assert detect_intent("CPU vs Memory correlation chart")["primary"] == "visualization_studio"
