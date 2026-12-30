"""Regression coverage for compact and wide kubectl discovery tables."""

import sys
from pathlib import Path

import pytest

_APP = str(Path(__file__).resolve().parents[1])
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import k8s_resource_browser as browser


def test_failed_discovery_is_distinct_from_an_empty_namespace(monkeypatch):
    monkeypatch.setattr(browser.kubectl_tool, "run_json", lambda *a, **kw: None)
    with pytest.raises(RuntimeError, match="Unable to list resources"):
        browser.list_resources("pods")
    monkeypatch.setattr(browser.kubectl_tool, "run_json", lambda *a, **kw: {"items": []})
    assert browser.list_resources("pods", namespace="empty")["total"] == 0


@pytest.mark.parametrize("resource,other", [("pods", "Running"), ("persistentvolumeclaims", "Bound")])
def test_pending_resource_filter_precedes_limit(monkeypatch, resource, other):
    items = [
        {"metadata": {"name": name}, "status": {"phase": phase}}
        for name, phase in [("a", other), ("b", "Pending"), ("c", "Pending")]
    ]
    monkeypatch.setattr(browser.kubectl_tool, "run_json", lambda *a, **kw: {"items": items})
    page = browser.list_resources(resource, status="Pending", limit=1)
    assert page["total"] == 2 and page["truncated"]
    assert [row["name"] for row in page["items"]] == ["b"]


def discover(monkeypatch, raw):
    def run_text(args, **kwargs):
        assert args[:2] == ["api-resources", "--verbs=list"]
        return raw

    monkeypatch.setattr(browser.kubectl_tool, "run_text", run_text)
    result = browser.list_resource_kinds()
    assert result["count"] == len(result["kinds"])
    return result["kinds"]


def test_wide_discovery_handles_optional_columns_and_aliases(monkeypatch):
    rows = discover(
        monkeypatch,
        """NAME SHORTNAMES APIVERSION NAMESPACED KIND VERBS CATEGORIES
nodes                       no         v1                        false  Node  create,delete,get,list,watch
pods                        po         v1                        true   Pod   create,delete,get,list,watch all
customresourcedefinitions    crd,crds   apiextensions.k8s.io/v1   false  CustomResourceDefinition get,list api-extensions
widgets                                shop.example.com/v1beta1  true   Widget get,list shop,all
""",
    )
    assert [row["name"] for row in rows] == ["pods", "widgets", "customresourcedefinitions", "nodes"]
    assert rows[0] == {"name": "pods", "kind": "Pod", "apiVersion": "v1", "namespaced": True, "shortnames": ["po"]}
    assert rows[1] == {
        "name": "widgets",
        "kind": "Widget",
        "apiVersion": "shop.example.com/v1beta1",
        "namespaced": True,
        "shortnames": [],
    }
    assert rows[2]["shortnames"] == ["crd", "crds"]
    assert rows[2]["kind"] == "CustomResourceDefinition"
    assert rows[2]["namespaced"] is False
    assert rows[3] == {"name": "nodes", "kind": "Node", "apiVersion": "v1", "namespaced": False, "shortnames": ["no"]}


def test_headerless_discovery_preserves_first_row_and_duplicate_resource_names(monkeypatch):
    rows = discover(
        monkeypatch,
        "events ev v1 true Event get,list\n"
        "events ev events.k8s.io/v1 true Event get,list\n"
        "Warning: server returned a partial result\n"
        "secrets v1 true Secret\n",
    )
    assert [(r["name"], r["apiVersion"]) for r in rows] == [
        ("events", "v1"),
        ("events", "events.k8s.io/v1"),
        ("secrets", "v1"),
    ]
    assert rows[-1]["shortnames"] == []


@pytest.mark.parametrize(
    "raw", [None, "", "NAME SHORTNAMES APIVERSION NAMESPACED KIND\ninvalid row with missing scope"]
)
def test_empty_or_invalid_discovery_retains_builtin_fallback(monkeypatch, raw):
    kinds = discover(monkeypatch, raw)
    assert len(kinds) == 7
    assert {r["name"] for r in kinds if not r["namespaced"]} == {"nodes", "namespaces"}
    assert {r["name"] for r in kinds if r["namespaced"]} == {"pods", "deployments", "services", "configmaps", "secrets"}
