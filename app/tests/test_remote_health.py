"""Check worker progress independently of whether the central service is available."""

import json
from pathlib import Path
import sys

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import remote_agent as agent
import remote_health as probe


@pytest.fixture
def clock(tmp_path, monkeypatch):
    monkeypatch.setenv("REMOTE_HEALTH_DIR", str(tmp_path))
    monkeypatch.setenv("COLLECT_INTERVAL", "60")
    monkeypatch.setenv("HEARTBEAT_INTERVAL", "30")
    now = [1000.0]
    # Patch this module only. Pytest also uses the system monotonic clock.
    monkeypatch.setattr(probe, "time", type("Clock", (), {"monotonic": lambda: now[0]}))
    return now


def test_startup_outage_recovery_and_stalled_heartbeat(clock):
    assert not probe.healthy("live")
    probe.record("heartbeat", False)
    probe.record("collection", False)
    assert probe.healthy("live") and not probe.healthy("ready")
    probe.record("heartbeat", True)
    assert not probe.healthy("ready")
    probe.record("collection", True)
    assert probe.healthy("ready")
    clock[0] += 121
    probe.record("collection", True)
    assert not probe.healthy("ready") and not probe.healthy("live")
    probe.record("heartbeat", False)
    assert not probe.healthy("ready") and probe.healthy("live")
    probe.record("heartbeat", True)
    assert probe.healthy("ready")


def test_stalled_collection_honors_configured_interval(clock, monkeypatch):
    monkeypatch.setenv("COLLECT_INTERVAL", "600")
    probe.record("collection", True)
    clock[0] += 601
    probe.record("heartbeat", True)
    assert probe.healthy("ready")
    clock[0] += 240
    probe.record("heartbeat", True)
    assert not probe.healthy("live")


@pytest.mark.parametrize("data", ["", "{}", "[9999, true]", "[0, true]", "[1000, 1]", "[NaN, true]", "null"])
def test_invalid_progress_is_never_healthy(data, clock, tmp_path):
    probe.record("heartbeat", True)
    (tmp_path / "collection").write_text(data, encoding="utf-8")
    assert not probe.healthy("ready") and not probe.healthy("live")


@pytest.mark.parametrize("outcome", ["accepted", "unreachable", "rejected", "exception"])
def test_delivery_state_tracks_real_worker_results(clock, monkeypatch, tmp_path, outcome):
    class LoopEnd(Exception):
        pass

    def finish(_):
        raise LoopEnd()

    def deliver(*args):
        if outcome == "exception":
            raise TimeoutError()
        return outcome == "accepted"

    monkeypatch.setattr(agent, "time", type("Pause", (), {"sleep": finish}))
    monkeypatch.setattr(agent, "collect_cluster_health", lambda: {"reachable": outcome != "unreachable"})
    monkeypatch.setattr(agent, "push_signals", deliver)
    monkeypatch.setattr(agent, "send_heartbeat", deliver)
    for worker in (agent._collect_loop, agent._heartbeat_loop):
        with pytest.raises(LoopEnd):
            worker()
    assert probe.healthy("live")
    assert probe.healthy("ready") == (outcome == "accepted")
    assert {p.name for p in tmp_path.iterdir()} == {"heartbeat", "collection"}
    for path in tmp_path.iterdir():
        assert json.loads(path.read_text()) == [clock[0], outcome == "accepted"]


def test_restart_invalidates_old_success_before_registering(clock, monkeypatch):
    probe.record("heartbeat", True)
    probe.record("collection", True)
    monkeypatch.setattr(agent, "CLUSTER_NAME", "local")

    def registering():
        assert probe.healthy("live") and not probe.healthy("ready")
        raise SystemExit(0)

    monkeypatch.setattr(agent, "register_agent", registering)
    with pytest.raises(SystemExit) as stopped:
        agent.main()
    assert stopped.value.code == 0


def test_manifest_probes_match_packaged_commands():
    path = Path(agent.__file__).with_name("k8s-remote-agent.yaml")
    deployment = next(d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d and d["kind"] == "Deployment")
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    for key, mode in [("livenessProbe", "live"), ("readinessProbe", "ready")]:
        assert container[key]["exec"]["command"] == ["python", "/app/remote_health.py", mode]

    pod = deployment["spec"]["template"]["spec"]
    security = pod["securityContext"]
    assert security["runAsNonRoot"] and min(security["runAsUser"], security["runAsGroup"]) > 10000
    assert security["seccompProfile"]["type"] == "RuntimeDefault"
    context = container["securityContext"]
    assert context["allowPrivilegeEscalation"] is False and context["readOnlyRootFilesystem"]
    assert context["capabilities"]["drop"] == ["ALL"]
    mount = next(m for m in container["volumeMounts"] if m["mountPath"] == "/tmp")
    assert any(v["name"] == mount["name"] and "emptyDir" in v for v in pod["volumes"])
