"""Exercise remote agent ingestion and Kubernetes onboarding without real credentials."""
import json
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import api
import multi_cluster as mc


@pytest.fixture(autouse=True)
def registry(monkeypatch, tmp_path):
    monkeypatch.setattr(mc, "_agent_file", tmp_path / "agents.json")
    monkeypatch.setattr(mc, "_cluster_file", tmp_path / "clusters.json")
    monkeypatch.setattr(mc, "_registered_clusters", [])
    monkeypatch.setattr(mc, "_remote_agents", {})
    monkeypatch.setattr(mc, "_remote_signals", {})
    monkeypatch.setattr(mc, "_get_cluster_contexts", lambda: ["lab"])
    monkeypatch.setattr(mc, "_get_current_context", lambda: "lab")
    monkeypatch.setattr(mc, "_kubectl_json", lambda *a, **kw: {"items": []})
    monkeypatch.setenv("REMOTE_AGENT_TOKEN", "test-only")
    monkeypatch.delenv("MULTI_CLUSTER_ALLOWED_SERVERS", raising=False)
    monkeypatch.delenv("MULTI_CLUSTER_KUBECONFIG_DIR", raising=False)


def test_agent_auth(monkeypatch):
    assert mc.verify_agent_token("test-only")
    assert not mc.verify_agent_token("wrong")
    monkeypatch.delenv("REMOTE_AGENT_TOKEN")
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("INSECURE_DEMO_MODE", "true")
    assert not mc.verify_agent_token("")
    monkeypatch.setenv("AUTH_ENABLED", "false")
    assert mc.verify_agent_token("")
    monkeypatch.setenv("INSECURE_DEMO_MODE", "false")
    assert not mc.verify_agent_token("")


@pytest.mark.parametrize("action", ["register", "heartbeat", "push-signals"])
def test_agent_api(action):
    client = TestClient(api.app)
    url = "/api/remote-agent/" + action
    assert client.post(url, json={}).status_code == 401
    auth = {"Authorization": "Bearer test-only"}
    for data in ([], {}, {"agent_id": []}):
        assert client.post(url, headers=auth, json=data).status_code == 400
    assert client.post(url, headers=auth, content="{").status_code == 400
    assert client.post(url, headers=auth, json={"agent_id": "one"}).status_code == 200
    assert mc._load_agents()["one"]["agent_id"] == "one"


def test_agent_lifecycle(monkeypatch):
    body = {"agent_id": "a", "cluster_name": "edge", "tenant": "team-a"}
    assert mc.register_remote_agent(body)["registered"]
    assert mc.receive_heartbeat({"agent_id": "a"})["ok"]
    assert "error" in mc.receive_agent_signals(dict(body, signals=[None]))
    data = dict(body, reachable=True, signals=[{"type": "ready"}], nodes=[{}])
    assert mc.receive_agent_signals(data)["signal_count"] == 1
    assert mc.get_all_remote_cluster_health()[0]["node_count"] == 1
    assert mc.get_remote_agents()[0]["has_signals"]
    assert mc.get_available_contexts()[-1]["source"] == "remote_agent"
    assert mc.get_all_remote_signals()[0]["source_cluster"] == "edge"
    assert "source_cluster" not in mc.get_remote_agent_signals("a")["signals"][0]
    assert "signals" not in mc._load_agents()["a"]
    monkeypatch.setattr(mc, "_stale_seconds", -1)
    assert mc.get_remote_agents()[0]["stale"]
    assert mc.remove_remote_agent("a")["removed"]
    assert not mc.get_remote_agents() and not mc.get_all_remote_signals() and not mc._load_agents()
    assert "error" in mc.remove_remote_agent("a")


def test_manifest_uses_structured_values():
    params = {"cluster_name": "lab\n---\nkind: Pod", "agent_token": "demo: !", "namespace": "qa"}
    response = TestClient(api.app).post("/api/multi-cluster/install-manifest", json=params)
    assert response.status_code == 200
    docs = list(yaml.safe_load_all(response.json()["manifest"]))
    assert len(docs) == 7
    objects = {d["kind"]: d for d in docs}
    assert objects["Secret"]["stringData"]["AGENT_TOKEN"] == "demo: !"
    assert objects["ConfigMap"]["data"]["CLUSTER_NAME"] == params["cluster_name"]
    assert objects["ClusterRoleBinding"]["subjects"][0]["namespace"] == "qa"
    assert objects["Deployment"]["spec"]["template"]["spec"]["containers"][0]["image"].endswith("-hardened")
    assert "secrets" not in str(objects["ClusterRole"]["rules"])


def test_context_registry():
    assert mc.register_cluster("local", "lab", tenant="dev")["registered"]
    assert "error" in mc.register_cluster("duplicate", "lab")
    assert "error" in mc.register_cluster("external", "ctx", kubeconfig_path="untrusted")
    assert mc.update_cluster("lab", {"tenant": "qa"})["updated"]
    assert mc.get_clusters_by_tenant("qa") == mc._load_clusters()
    assert mc.get_all_tenants()[0]["count"] == 1
    assert mc.validate_cluster_onboarding("lab")["checks"]
    assert mc.remove_cluster("lab")["removed"]
    assert not mc._load_clusters()


def test_static_import_scoped_and_removed(monkeypatch, tmp_path):
    endpoint = "https://test.invalid"
    assert "error" in mc.register_cluster_from_api("qa", endpoint, "placeholder")
    monkeypatch.setenv("MULTI_CLUSTER_KUBECONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("MULTI_CLUSTER_ALLOWED_SERVERS", endpoint)
    assert "error" in mc.register_cluster_from_api("qa", endpoint, "test", insecure_skip_tls_verify=True)
    result = mc.register_cluster_from_api("qa", endpoint, "placeholder")
    assert result["registered"] and "placeholder" not in json.dumps(result)
    path = mc._imported_file(result["cluster"])
    raw = path.read_text()
    assert str(path) in mc._context_args("qa", "lab")
    assert mc.remove_cluster("qa")["removed"] and not path.exists()
    doc = json.loads(raw)
    doc["users"][0]["user"]["exec"] = {"command": "untrusted"}
    assert "error" in mc.register_cluster_from_kubeconfig("qa", json.dumps(doc))
    assert mc.register_cluster_from_kubeconfig("qa", raw)["registered"]
    assert mc.remove_cluster("qa")["removed"]
