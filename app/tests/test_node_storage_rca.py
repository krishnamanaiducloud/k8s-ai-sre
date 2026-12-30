"""
test_node_storage_rca.py — Regression suite for node_storage_rca.py
(the 6-step node/storage correlation pipeline).

Run standalone:
    python tests/test_node_storage_rca.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

# Windows consoles default to cp1252 when stdout is redirected, which
# crashes print() on non-ASCII glyphs. Reconfigure to UTF-8 with a
# replace fallback so redirected runs always produce a complete summary.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import cluster_state
import node_storage_rca as nsr


# Helpers


def _ts(seconds_ago: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


def _seed(resource: str, items):
    cache_key = cluster_state._key(resource, None)
    entry = cluster_state._Entry(
        data={"items": items},
        fetched_at=time.time(),
        fetch_ms=0.0,
    )
    with cluster_state._global_lock:
        cluster_state._cache[cache_key] = entry


def _reset():
    cluster_state.invalidate_all()


def _pod(
    *,
    namespace="default",
    name="p",
    phase="Running",
    node="n1",
    pod_reason="",
    waiting_reason="",
    terminated_reason="",
    last_terminated_reason="",
    init_waiting_reason="",
    restart_count=0,
    age_s=10,
    pvcs=None,
    cpu_request=None,
    mem_request=None,
    sched_status=None,
    sched_reason="Unschedulable",
):
    cs = {
        "name": "main",
        "restartCount": restart_count,
        "ready": not (waiting_reason or terminated_reason),
        "state": {},
        "lastState": {},
    }
    if waiting_reason:
        cs["state"]["waiting"] = {"reason": waiting_reason, "message": f"{waiting_reason} msg"}
    if terminated_reason:
        cs["state"]["terminated"] = {
            "reason": terminated_reason,
            "message": f"{terminated_reason} msg",
            "exitCode": 137,
        }
    if last_terminated_reason:
        cs["lastState"]["terminated"] = {"reason": last_terminated_reason, "exitCode": 1}

    init_css = []
    if init_waiting_reason:
        init_css.append(
            {
                "name": "init-mount",
                "restartCount": 0,
                "ready": False,
                "state": {},
                "lastState": {"terminated": {"reason": init_waiting_reason, "exitCode": 1}},
            }
        )

    conditions = []
    if sched_status is not None:
        conditions.append({"type": "PodScheduled", "status": sched_status, "reason": sched_reason})

    spec = {"nodeName": node, "containers": [{"name": "main"}]}
    if cpu_request or mem_request:
        spec["containers"][0]["resources"] = {
            "requests": {
                **({"cpu": cpu_request} if cpu_request else {}),
                **({"memory": mem_request} if mem_request else {}),
            }
        }
    if pvcs:
        spec["volumes"] = [{"name": f"v{i}", "persistentVolumeClaim": {"claimName": pv}} for i, pv in enumerate(pvcs)]

    return {
        "metadata": {"namespace": namespace, "name": name, "creationTimestamp": _ts(age_s)},
        "spec": spec,
        "status": {
            "phase": phase,
            "reason": pod_reason,
            "message": f"{pod_reason} msg" if pod_reason else "",
            "conditions": conditions,
            "containerStatuses": [cs],
            "initContainerStatuses": init_css,
        },
    }


def _node(name, *, conditions=None, cpu_alloc="4", mem_alloc="16Gi"):
    return {
        "metadata": {"name": name},
        "status": {
            "conditions": conditions or [{"type": "Ready", "status": "True"}],
            "allocatable": {"cpu": cpu_alloc, "memory": mem_alloc},
        },
    }


def _event(reason, kind, name, ns, *, message="", count=1, component="default-scheduler"):
    return {
        "metadata": {"namespace": ns, "creationTimestamp": _ts(30)},
        "involvedObject": {"kind": kind, "name": name, "namespace": ns},
        "reason": reason,
        "type": "Warning",
        "message": message,
        "count": count,
        "firstTimestamp": _ts(30),
        "lastTimestamp": _ts(5),
        "source": {"component": component},
    }


def _pvc(name, ns, *, phase="Bound", sc="default", volume=None):
    return {
        "metadata": {"namespace": ns, "name": name},
        "spec": {"storageClassName": sc, "volumeName": volume or ""},
        "status": {"phase": phase, "message": f"{phase} msg"},
    }


def _pv(name, *, hostname=None):
    return {
        "metadata": {"name": name},
        "spec": {
            "nodeAffinity": {
                "required": {
                    "nodeSelectorTerms": [
                        {
                            "matchExpressions": [
                                {"key": "kubernetes.io/hostname", "operator": "In", "values": [hostname]}
                            ]
                        }
                    ]
                }
            }
            if hostname
            else {},
        },
    }


def _rs(name, ns, *, age_s=60, owner_kind="Deployment", owner_name="app"):
    return {
        "metadata": {
            "namespace": ns,
            "name": name,
            "creationTimestamp": _ts(age_s),
            "ownerReferences": [{"kind": owner_kind, "name": owner_name}],
        },
    }


# STEP1 — detect_symptoms


def test_step1_crashloop_caught():
    failing = nsr.detect_symptoms(
        [
            _pod(name="crasher", waiting_reason="CrashLoopBackOff", restart_count=5),
        ]
    )
    assert len(failing) == 1 and failing[0].reason == "CrashLoopBackOff"
    assert failing[0].restart_count == 5


def test_step1_oomkilled_caught():
    failing = nsr.detect_symptoms(
        [
            _pod(name="oom", terminated_reason="OOMKilled"),
        ]
    )
    assert len(failing) == 1 and failing[0].reason == "OOMKilled"


def test_step1_oomkilled_in_last_state_caught():
    # Container currently running but was OOMKilled last time — still worth surfacing.
    failing = nsr.detect_symptoms(
        [
            _pod(name="oom2", last_terminated_reason="OOMKilled"),
        ]
    )
    assert len(failing) == 1 and "OOMKilled" in failing[0].container_reasons


def test_step1_imagepull_caught():
    failing = nsr.detect_symptoms(
        [
            _pod(name="img", waiting_reason="ImagePullBackOff"),
        ]
    )
    assert len(failing) == 1 and failing[0].reason == "ImagePullBackOff"


def test_step1_stuck_pending_caught():
    failing = nsr.detect_symptoms(
        [
            _pod(
                name="pend", phase="Pending", node=None, age_s=300, sched_status="False", sched_reason="Unschedulable"
            ),
        ]
    )
    assert len(failing) == 1 and failing[0].phase == "Pending"
    assert failing[0].node is None


def test_step1_fresh_pending_ignored():
    # Young Pending pods (just scheduling) must NOT be flagged.
    failing = nsr.detect_symptoms(
        [
            _pod(name="fresh", phase="Pending", node=None, age_s=5),
        ]
    )
    assert failing == []


def test_step1_evicted_caught():
    failing = nsr.detect_symptoms(
        [
            _pod(name="ev", phase="Failed", pod_reason="Evicted"),
        ]
    )
    assert len(failing) == 1 and failing[0].reason == "Evicted"


def test_step1_healthy_ignored():
    failing = nsr.detect_symptoms(
        [
            _pod(name="ok", phase="Running"),
        ]
    )
    assert failing == []


def test_step1_init_container_failure_caught():
    failing = nsr.detect_symptoms(
        [
            _pod(name="initfail", phase="Pending", init_waiting_reason="Error", age_s=200),
        ]
    )
    assert len(failing) == 1


def test_step1_pvc_refs_extracted():
    failing = nsr.detect_symptoms(
        [
            _pod(name="has-pvc", waiting_reason="CrashLoopBackOff", pvcs=["data", "logs"]),
        ]
    )
    assert failing[0].pvc_refs == ("default/data", "default/logs")


# STEP2 — map_to_nodes


def test_step2_groups_by_node():
    fps = nsr.detect_symptoms(
        [
            _pod(name="a", node="n1", waiting_reason="CrashLoopBackOff"),
            _pod(name="b", node="n1", waiting_reason="CrashLoopBackOff"),
            _pod(name="c", node="n2", terminated_reason="OOMKilled"),
        ]
    )
    groups = nsr.map_to_nodes(fps)
    assert set(groups.keys()) == {"n1", "n2"}
    assert {fp.name for fp in groups["n1"]} == {"a", "b"}
    assert {fp.name for fp in groups["n2"]} == {"c"}


def test_step2_unscheduled_bucket():
    fps = nsr.detect_symptoms(
        [
            _pod(name="u", node=None, phase="Pending", age_s=300, sched_status="False"),
        ]
    )
    groups = nsr.map_to_nodes(fps)
    assert "<unscheduled>" in groups and len(groups["<unscheduled>"]) == 1


# STEP3 — node_conditions


def test_step3_disk_pressure_emitted():
    nodes = [
        _node(
            "n1",
            conditions=[
                {"type": "Ready", "status": "True"},
                {"type": "DiskPressure", "status": "True", "message": "running low"},
            ],
        )
    ]
    conds = nsr.node_conditions(nodes=nodes, all_pods=[])
    assert any(c.type == "DiskPressure" and c.severity == "high" for c in conds)


def test_step3_memory_pressure_emitted():
    nodes = [
        _node(
            "n1",
            conditions=[
                {"type": "Ready", "status": "True"},
                {"type": "MemoryPressure", "status": "True", "message": "oom threat"},
            ],
        )
    ]
    conds = nsr.node_conditions(nodes=nodes, all_pods=[])
    assert any(c.type == "MemoryPressure" and c.severity == "high" for c in conds)


def test_step3_pid_pressure_emitted():
    nodes = [
        _node(
            "n1",
            conditions=[
                {"type": "Ready", "status": "True"},
                {"type": "PIDPressure", "status": "True"},
            ],
        )
    ]
    conds = nsr.node_conditions(nodes=nodes, all_pods=[])
    assert any(c.type == "PIDPressure" for c in conds)


def test_step3_not_ready_is_critical():
    nodes = [
        _node(
            "n1",
            conditions=[
                {"type": "Ready", "status": "False", "message": "kubelet down"},
            ],
        )
    ]
    conds = nsr.node_conditions(nodes=nodes, all_pods=[])
    assert any(c.type == "NotReady" and c.severity == "critical" for c in conds)


def test_step3_cpu_saturation_fires():
    # 4 cores allocatable, 4 pods requesting 1 core each → 100% saturation.
    nodes = [_node("n1", cpu_alloc="4")]
    pods = [_pod(name=f"p{i}", node="n1", phase="Running", cpu_request="1") for i in range(4)]
    conds = nsr.node_conditions(nodes=nodes, all_pods=pods)
    sat = [c for c in conds if c.type == "CpuSaturation"]
    assert sat and sat[0].severity in ("high", "critical")


def test_step3_memory_saturation_fires():
    nodes = [_node("n1", mem_alloc="4Gi")]
    pods = [_pod(name=f"p{i}", node="n1", phase="Running", mem_request="1Gi") for i in range(4)]
    conds = nsr.node_conditions(nodes=nodes, all_pods=pods)
    sat = [c for c in conds if c.type == "MemSaturation"]
    assert sat and sat[0].severity in ("high", "critical")


def test_step3_only_filter():
    nodes = [
        _node("n1", conditions=[{"type": "DiskPressure", "status": "True"}]),
        _node("n2", conditions=[{"type": "DiskPressure", "status": "True"}]),
    ]
    conds = nsr.node_conditions(nodes=nodes, only={"n1"}, all_pods=[])
    assert {c.node for c in conds} == {"n1"}


# STEP4 — storage_issues


def test_step4_pvc_pending_flagged():
    failing = nsr.detect_symptoms(
        [
            _pod(name="pvc-pod", phase="Pending", node=None, age_s=300, pvcs=["data"]),
        ]
    )
    pvcs = [_pvc("data", "default", phase="Pending", sc="slow")]
    out = nsr.storage_issues(failing, pvcs=pvcs, events=[], pvs=[])
    assert any(s.pvc_name == "data" and s.phase == "Pending" and s.reason == "Pending" for s in out)
    assert any(s.storage_class == "slow" for s in out)


def test_step4_missing_pvc_is_lost():
    failing = nsr.detect_symptoms(
        [
            _pod(name="lost", waiting_reason="CrashLoopBackOff", pvcs=["ghost"]),
        ]
    )
    out = nsr.storage_issues(failing, pvcs=[], events=[], pvs=[])
    assert any(s.pvc_name == "ghost" and s.reason == "Lost" for s in out)


def test_step4_failedmount_event_linked():
    failing = nsr.detect_symptoms(
        [
            _pod(name="stuck", phase="Pending", waiting_reason="ContainerCreating", age_s=300, pvcs=["data"]),
        ]
    )
    events = [_event("FailedMount", "Pod", "stuck", "default", message="MountVolume.SetUp failed")]
    pvcs = [_pvc("data", "default", phase="Bound", sc="default")]
    out = nsr.storage_issues(failing, pvcs=pvcs, events=events, pvs=[])
    assert any(s.reason == "FailedMount" and s.pod_entity == "default/Pod/stuck" for s in out)


def test_step4_failedmount_via_pvc_link():
    # Event targets the PVC object, not the pod — we still want to link it
    # back to the failing pod that mounts that PVC.
    failing = nsr.detect_symptoms(
        [
            _pod(name="p", phase="Pending", waiting_reason="ContainerCreating", age_s=300, pvcs=["data"]),
        ]
    )
    events = [_event("FailedAttachVolume", "PersistentVolumeClaim", "data", "default", message="attach timed out")]
    pvcs = [_pvc("data", "default", phase="Bound")]
    out = nsr.storage_issues(failing, pvcs=pvcs, events=events, pvs=[])
    assert any(s.reason == "FailedAttachVolume" and s.pod_entity == "default/Pod/p" for s in out)


def test_step4_node_affinity_conflict():
    # Pod is on n2, but the PV's node-affinity requires n1 only.
    failing = nsr.detect_symptoms(
        [
            _pod(name="p", node="n2", waiting_reason="CrashLoopBackOff", pvcs=["data"]),
        ]
    )
    pvcs = [_pvc("data", "default", phase="Bound", volume="pv-1")]
    pvs = [_pv("pv-1", hostname="n1")]
    out = nsr.storage_issues(failing, pvcs=pvcs, events=[], pvs=pvs)
    assert any(s.reason == "NodeAffinityConflict" and s.node == "n2" for s in out)


def test_step4_matching_affinity_is_ok():
    failing = nsr.detect_symptoms(
        [
            _pod(name="p", node="n1", waiting_reason="CrashLoopBackOff", pvcs=["data"]),
        ]
    )
    pvcs = [_pvc("data", "default", phase="Bound", volume="pv-1")]
    pvs = [_pv("pv-1", hostname="n1")]
    out = nsr.storage_issues(failing, pvcs=pvcs, events=[], pvs=pvs)
    assert not any(s.reason == "NodeAffinityConflict" for s in out)


# STEP5 — correlate_events


def test_step5_failedscheduling_category():
    failing = nsr.detect_symptoms(
        [
            _pod(name="p", phase="Pending", node=None, age_s=300, sched_status="False"),
        ]
    )
    events = [_event("FailedScheduling", "Pod", "p", "default", message="0/3 nodes match")]
    out = nsr.correlate_events(failing, events=events)
    assert any(e.category == "scheduling" for e in out)


def test_step5_eviction_category():
    failing = nsr.detect_symptoms(
        [
            _pod(name="ev", phase="Failed", pod_reason="Evicted"),
        ]
    )
    events = [_event("Evicted", "Pod", "ev", "default", message="low on resource")]
    out = nsr.correlate_events(failing, events=events)
    assert any(e.category == "eviction" for e in out)


def test_step5_image_failed_with_msg():
    failing = nsr.detect_symptoms(
        [
            _pod(name="img", waiting_reason="ImagePullBackOff"),
        ]
    )
    # "Failed" is ambiguous — only categorised as image if the message says so.
    events = [_event("Failed", "Pod", "img", "default", message="Failed to pull image: unauthorized")]
    out = nsr.correlate_events(failing, events=events)
    assert any(e.category == "image" for e in out)


def test_step5_storage_events_kept():
    failing = nsr.detect_symptoms(
        [
            _pod(name="p", phase="Pending", waiting_reason="ContainerCreating", age_s=300, pvcs=["data"]),
        ]
    )
    events = [_event("FailedMount", "Pod", "p", "default", message="MountVolume failed")]
    out = nsr.correlate_events(failing, events=events)
    assert any(e.category == "storage" for e in out)


def test_step5_ignores_events_for_healthy_pods():
    failing = nsr.detect_symptoms(
        [
            _pod(name="sick", waiting_reason="CrashLoopBackOff"),
        ]
    )
    events = [_event("FailedScheduling", "Pod", "healthy-pod", "default")]
    out = nsr.correlate_events(failing, events=events)
    assert out == []


# STEP6 — detect_patterns


def test_step6_multi_pod_same_node():
    fps = nsr.detect_symptoms(
        [
            _pod(name="a", node="n1", waiting_reason="CrashLoopBackOff"),
            _pod(name="b", node="n1", terminated_reason="OOMKilled"),
            _pod(name="c", node="n2", waiting_reason="CrashLoopBackOff"),
        ]
    )
    pats = nsr.detect_patterns(fps, [], [], [], replicasets=[], pvcs=[])
    mpn = [p for p in pats if p.kind == "multi_pod_same_node"]
    assert len(mpn) == 1 and mpn[0].evidence["node"] == "n1"
    assert mpn[0].evidence["pod_count"] == 2


def test_step6_shared_storage_class():
    fps = nsr.detect_symptoms(
        [
            _pod(name="a", waiting_reason="CrashLoopBackOff", pvcs=["data-a"]),
            _pod(name="b", waiting_reason="CrashLoopBackOff", pvcs=["data-b"]),
        ]
    )
    pvcs = [
        _pvc("data-a", "default", sc="gp3"),
        _pvc("data-b", "default", sc="gp3"),
    ]
    pats = nsr.detect_patterns(fps, [], [], [], replicasets=[], pvcs=pvcs)
    sc = [p for p in pats if p.kind == "shared_storage_class"]
    assert len(sc) == 1 and sc[0].evidence["storage_class"] == "gp3"


def test_step6_post_deploy_regression():
    # Pods and RS both created within the last 5 minutes.
    fps = nsr.detect_symptoms(
        [
            _pod(name="new", waiting_reason="CrashLoopBackOff", age_s=60),
        ]
    )
    rs = [_rs("app-abc123", "default", age_s=120)]
    pats = nsr.detect_patterns(fps, [], [], [], replicasets=rs, pvcs=[])
    pd = [p for p in pats if p.kind == "post_deploy_regression"]
    assert len(pd) == 1
    assert len(pd[0].evidence["recent_pods"]) == 1
    assert len(pd[0].evidence["rollouts"]) == 1


def test_step6_post_deploy_not_flagged_when_old():
    fps = nsr.detect_symptoms(
        [
            _pod(name="new", waiting_reason="CrashLoopBackOff", age_s=60),
        ]
    )
    rs = [_rs("app-old", "default", age_s=10_000)]  # old rollout
    pats = nsr.detect_patterns(fps, [], [], [], replicasets=rs, pvcs=[])
    assert not any(p.kind == "post_deploy_regression" for p in pats)


# End-to-end— run_scan() verdicts


def test_e2e_node_pressure_verdict():
    _reset()
    _seed(
        "pods",
        [
            _pod(name="a", node="n1", waiting_reason="CrashLoopBackOff"),
            _pod(name="b", node="n1", terminated_reason="OOMKilled"),
        ],
    )
    _seed(
        "nodes",
        [
            _node(
                "n1",
                conditions=[
                    {"type": "Ready", "status": "True"},
                    {"type": "MemoryPressure", "status": "True", "message": "low"},
                ],
            )
        ],
    )
    _seed("events", [])
    _seed("pvc", [])
    _seed("pv", [])
    _seed("replicasets", [])

    incidents = nsr.run_scan()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.root_cause == "NodePressure"
    assert inc.confidence >= 0.8
    assert any(nc.type == "MemoryPressure" for nc in inc.node_conditions)
    assert len(inc.failing_pods) == 2
    assert any(p.kind == "multi_pod_same_node" for p in inc.patterns)


def test_e2e_storage_failure_verdict():
    _reset()
    _seed(
        "pods",
        [
            _pod(name="a", node="n1", phase="Pending", waiting_reason="ContainerCreating", age_s=300, pvcs=["data-a"]),
            _pod(name="b", node="n2", phase="Pending", waiting_reason="ContainerCreating", age_s=300, pvcs=["data-b"]),
        ],
    )
    _seed("nodes", [_node("n1"), _node("n2")])
    _seed(
        "events",
        [
            _event("FailedMount", "Pod", "a", "default", message="mount timed out"),
            _event("FailedMount", "Pod", "b", "default", message="mount timed out"),
        ],
    )
    _seed(
        "pvc",
        [
            _pvc("data-a", "default", phase="Bound", sc="ceph"),
            _pvc("data-b", "default", phase="Bound", sc="ceph"),
        ],
    )
    _seed("pv", [])
    _seed("replicasets", [])

    incidents = nsr.run_scan()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.root_cause == "StorageFailure"
    assert any(s.reason == "FailedMount" for s in inc.storage_issues)
    assert any(p.kind == "shared_storage_class" for p in inc.patterns)


def test_e2e_image_registry_verdict():
    _reset()
    _seed(
        "pods",
        [
            _pod(name="img1", node="n1", waiting_reason="ImagePullBackOff"),
        ],
    )
    _seed("nodes", [_node("n1")])
    _seed("events", [])
    _seed("pvc", [])
    _seed("pv", [])
    _seed("replicasets", [])

    incidents = nsr.run_scan()
    assert incidents and incidents[0].root_cause == "ImageRegistry"


def test_e2e_isolated_failure_verdict():
    _reset()
    _seed(
        "pods",
        [
            _pod(name="solo", node="n1", waiting_reason="CrashLoopBackOff"),
        ],
    )
    _seed("nodes", [_node("n1")])
    _seed("events", [])
    _seed("pvc", [])
    _seed("pv", [])
    _seed("replicasets", [])

    incidents = nsr.run_scan()
    assert incidents and incidents[0].root_cause == "IsolatedFailure"


def test_e2e_stable_incident_id():
    _reset()
    _seed("pods", [_pod(name="a", node="n1", waiting_reason="CrashLoopBackOff")])
    _seed("nodes", [_node("n1")])
    _seed("events", [])
    _seed("pvc", [])
    _seed("pv", [])
    _seed("replicasets", [])

    id1 = nsr.run_scan()[0].id
    id2 = nsr.run_scan()[0].id
    assert id1 == id2


def test_e2e_empty_cluster_is_empty():
    _reset()
    _seed("pods", [])
    _seed("nodes", [])
    _seed("events", [])
    _seed("pvc", [])
    _seed("pv", [])
    _seed("replicasets", [])

    assert nsr.run_scan() == []


def test_e2e_json_serialisable():
    _reset()
    _seed("pods", [_pod(name="a", node="n1", waiting_reason="CrashLoopBackOff")])
    _seed("nodes", [_node("n1", conditions=[{"type": "DiskPressure", "status": "True"}])])
    _seed("events", [])
    _seed("pvc", [])
    _seed("pv", [])
    _seed("replicasets", [])

    dicts = nsr.to_dict(nsr.run_scan())
    # Round-trip through json — must not raise.
    payload = json.dumps(dicts)
    assert "failing_pods" in payload
    assert "node_conditions" in payload
    assert "recommended_actions" in payload


# Standalonerunner


def _run_all():
    tests = [
        # STEP 1
        ("step1 crashloop", test_step1_crashloop_caught),
        ("step1 oomkilled", test_step1_oomkilled_caught),
        ("step1 oomkilled last state", test_step1_oomkilled_in_last_state_caught),
        ("step1 imagepull", test_step1_imagepull_caught),
        ("step1 stuck pending", test_step1_stuck_pending_caught),
        ("step1 fresh pending ignored", test_step1_fresh_pending_ignored),
        ("step1 evicted", test_step1_evicted_caught),
        ("step1 healthy ignored", test_step1_healthy_ignored),
        ("step1 init container fail", test_step1_init_container_failure_caught),
        ("step1 pvc refs", test_step1_pvc_refs_extracted),
        # STEP 2
        ("step2 groups by node", test_step2_groups_by_node),
        ("step2 unscheduled bucket", test_step2_unscheduled_bucket),
        # STEP 3
        ("step3 disk pressure", test_step3_disk_pressure_emitted),
        ("step3 memory pressure", test_step3_memory_pressure_emitted),
        ("step3 pid pressure", test_step3_pid_pressure_emitted),
        ("step3 not ready is critical", test_step3_not_ready_is_critical),
        ("step3 cpu saturation", test_step3_cpu_saturation_fires),
        ("step3 memory saturation", test_step3_memory_saturation_fires),
        ("step3 only filter", test_step3_only_filter),
        # STEP 4
        ("step4 pvc pending", test_step4_pvc_pending_flagged),
        ("step4 missing pvc -> lost", test_step4_missing_pvc_is_lost),
        ("step4 failedmount via pod", test_step4_failedmount_event_linked),
        ("step4 failedmount via pvc", test_step4_failedmount_via_pvc_link),
        ("step4 node affinity conflict", test_step4_node_affinity_conflict),
        ("step4 matching affinity ok", test_step4_matching_affinity_is_ok),
        # STEP 5
        ("step5 scheduling category", test_step5_failedscheduling_category),
        ("step5 eviction category", test_step5_eviction_category),
        ("step5 image category", test_step5_image_failed_with_msg),
        ("step5 storage category", test_step5_storage_events_kept),
        ("step5 ignores healthy pods", test_step5_ignores_events_for_healthy_pods),
        # STEP 6
        ("step6 multi-pod same node", test_step6_multi_pod_same_node),
        ("step6 shared storage class", test_step6_shared_storage_class),
        ("step6 post-deploy regression", test_step6_post_deploy_regression),
        ("step6 post-deploy old skipped", test_step6_post_deploy_not_flagged_when_old),
        # End-to-end
        ("e2e NodePressure", test_e2e_node_pressure_verdict),
        ("e2e StorageFailure", test_e2e_storage_failure_verdict),
        ("e2e ImageRegistry", test_e2e_image_registry_verdict),
        ("e2e IsolatedFailure", test_e2e_isolated_failure_verdict),
        ("e2e stable id", test_e2e_stable_incident_id),
        ("e2e empty cluster", test_e2e_empty_cluster_is_empty),
        ("e2e JSON round-trip", test_e2e_json_serialisable),
    ]
    passed = failed = 0
    for label, fn in tests:
        try:
            fn()
            print(f"  PASS  {label}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {label}\n        {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR {label}\n        {type(e).__name__}: {e}")
            import traceback

            traceback.print_exc()
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(_run_all())
