from __future__ import annotations

import os
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import backstage_catalog


def _item(kind: str, name: str, namespace: str = "ai", labels: dict | None = None, spec: dict | None = None):
    return {
        "kind": kind,
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": labels or {},
            "annotations": {},
        },
        "spec": spec or {},
        "status": {"readyReplicas": 1, "availableReplicas": 1},
    }


def test_local_catalog_builds_entities_and_prompt_pack():
    original = backstage_catalog._kubectl_items

    def fake_items(resource: str, *, namespaced: bool, errors: list[str], optional: bool = False):
        if resource == "namespaces":
            return [{"metadata": {"name": "ai", "labels": {}, "annotations": {}}}]
        if resource == "deployments":
            return [
                _item(
                    "Deployment",
                    "api",
                    labels={
                        "app": "api",
                        "team": "platform",
                        "app.kubernetes.io/name": "api",
                        "app.kubernetes.io/part-of": "sre",
                    },
                    spec={"replicas": 1},
                )
            ]
        if resource == "services":
            return [
                _item("Service", "api", spec={"selector": {"app": "api"}, "ports": [{"port": 8000}]}),
                _item("Service", "orphan", spec={"selector": {"app": "missing"}, "ports": [{"port": 80}]}),
            ]
        return []

    try:
        backstage_catalog._kubectl_items = fake_items
        payload = backstage_catalog.build_catalog()
    finally:
        backstage_catalog._kubectl_items = original

    assert payload["schema"] == "backstage-local-catalog.v1"
    assert payload["stats"]["components"] == 1
    assert payload["stats"]["resources"] == 2
    assert payload["stats"]["service_selector_mismatches"] == 1
    assert payload["stats"]["prompt_templates"] >= 10
    assert any(entity["name"] == "api" and entity["kind"] == "Component" for entity in payload["entities"])
    assert any(prompt["id"] == "reactive-rca" for prompt in payload["prompt_pack"])


def test_inventory_readers_overlap_but_keep_errors_in_resource_order(monkeypatch):
    first_wave = threading.Barrier(3, timeout=4)
    release = threading.Event()
    calls = {}

    def fake_items(resource, *, namespaced, errors, optional=False):
        calls[resource] = (namespaced, optional)
        if resource in {"namespaces", "deployments", "statefulsets"}:
            first_wave.wait()
        if resource == "namespaces":
            assert release.wait(4)
        if not optional:
            errors.append(resource)
        if resource == "deployments":
            release.set()
        return []

    monkeypatch.setattr(backstage_catalog, "_kubectl_items", fake_items)
    report = backstage_catalog.build_catalog()
    assert report["errors"] == ["namespaces", "deployments", "statefulsets", "daemonsets", "services", "ingresses"]
    assert len(calls) == 7
    assert calls["namespaces"] == (False, False)
    assert calls["routes.route.openshift.io"] == (True, True)
    assert all(calls[name] == (True, False) for name in report["errors"][1:])


if __name__ == "__main__":
    test_local_catalog_builds_entities_and_prompt_pack()
    print("PASS test_backstage_catalog")
