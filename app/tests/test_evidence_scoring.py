from __future__ import annotations

import os
import sys


_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import evidence_scoring
from executive_history import SQLiteExecutiveTrendStore
from executive_models import CheckResult, PARTIALLY_ASSESSED, PASSED


def _pod(name="api-1", ns="default", image="ghcr.io/acme/api:1.2.3", phase="Running"):
    return {
        "metadata": {"namespace": ns, "name": name, "labels": {"app.kubernetes.io/name": "api"}},
        "spec": {
            "containers": [
                {
                    "name": "api",
                    "image": image,
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "128Mi"},
                        "limits": {"cpu": "500m", "memory": "256Mi"},
                    },
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                }
            ],
            "serviceAccountName": "api",
            "automountServiceAccountToken": False,
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
        },
        "status": {"phase": phase, "containerStatuses": [{"name": "api", "restartCount": 0, "state": {"running": {}}}]},
    }


def _node(name="node-a"):
    return {
        "metadata": {"name": name},
        "status": {
            "conditions": [
                {"type": "Ready", "status": "True"},
                {"type": "DiskPressure", "status": "False"},
                {"type": "MemoryPressure", "status": "False"},
                {"type": "PIDPressure", "status": "False"},
            ]
        },
    }


def _add_check(ctx, domain, check_id, name, executed=True, status=PASSED):
    ctx.checks.append(CheckResult(check_id, name, domain, status, executed, command=f"kubectl {name}"))


def _healthy_collect(ctx, hot_nodes=False):
    for domain, check_id, name in [
        ("reliability", "k8s.pods", "Pods"),
        ("reliability", "k8s.nodes", "Nodes"),
        ("reliability", "k8s.deployments", "Deployments"),
        ("reliability", "k8s.statefulsets", "StatefulSets"),
        ("reliability", "k8s.daemonsets", "DaemonSets"),
        ("reliability", "k8s.jobs", "Jobs"),
        ("reliability", "k8s.events", "Events"),
        ("reliability", "k8s.pvc", "PersistentVolumeClaims"),
        ("security", "rbac.roles", "RBAC Roles"),
        ("security", "rbac.rolebindings", "RBAC RoleBindings"),
        ("security", "rbac.clusterroles", "RBAC ClusterRoles"),
        ("security", "rbac.clusterrolebindings", "RBAC ClusterRoleBindings"),
        ("security", "rbac.serviceaccounts", "ServiceAccounts"),
        ("security", "security.networkpolicies", "NetworkPolicies"),
        ("capacity", "capacity.hpa", "HorizontalPodAutoscalers"),
        ("capacity", "capacity.top_nodes", "kubectl top nodes"),
        ("capacity", "capacity.top_pods", "kubectl top pods"),
        ("compliance", "compliance.namespaces", "Namespaces"),
        ("operations", "k8s.cronjobs", "CronJobs"),
        ("operations", "operations.replicasets", "ReplicaSets"),
        ("operations", "operations.argocd_apps", "ArgoCD Applications"),
    ]:
        _add_check(ctx, domain, check_id, name)

    ctx.raw.update(
        {
            "pods": {"items": [_pod()]},
            "nodes": {"items": [_node("node-a"), _node("node-b")]},
            "deployments": {
                "items": [
                    {
                        "kind": "Deployment",
                        "metadata": {
                            "namespace": "default",
                            "name": "api",
                            "labels": {
                                "app.kubernetes.io/name": "api",
                                "app.kubernetes.io/managed-by": "Helm",
                            },
                        },
                        "status": {"readyReplicas": 1, "replicas": 1},
                    }
                ]
            },
            "statefulsets": {"items": []},
            "daemonsets": {"items": []},
            "jobs": {"items": []},
            "cronjobs": {"items": []},
            "events": {"items": []},
            "pvcs": {"items": []},
            "hpas": {"items": []},
            "networkpolicies": {"items": [{"metadata": {"namespace": "default", "name": "default-deny"}}]},
            "namespaces": {
                "items": [
                    {
                        "metadata": {
                            "name": "default",
                            "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                        }
                    }
                ]
            },
            "roles": {"items": []},
            "rolebindings": {"items": []},
            "clusterroles": {
                "items": [
                    {
                        "metadata": {"name": "view"},
                        "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}],
                    }
                ]
            },
            "clusterrolebindings": {"items": []},
            "serviceaccounts": {"items": [{"metadata": {"namespace": "default", "name": "api"}}]},
            "replicasets": {"items": []},
            "argocd_apps": {"items": []},
            "policyreports": {"items": []},
            "clusterpolicyreports": {"items": []},
            "kyverno_clusterpolicies": {"items": []},
            "gatekeeper_templates": {"items": []},
            "top_pods_text": "default api-1 1m 20Mi",
        }
    )
    if hot_nodes:
        rows = [f"node-{i} 100m 5% 1000Mi 10%" for i in range(99)]
        rows.append("node-hot 2000m 95% 12000Mi 92%")
        ctx.raw["nodes"] = {"items": [_node(f"node-{i}") for i in range(99)] + [_node("node-hot")]}
        ctx.raw["top_nodes_text"] = "\n".join(rows)
    else:
        ctx.raw["top_nodes_text"] = "node-a 100m 5% 1000Mi 10%\nnode-b 200m 10% 2000Mi 20%"


def test_security_is_partial_not_100_when_scanners_missing(monkeypatch, tmp_path):
    store = SQLiteExecutiveTrendStore(str(tmp_path / "history.sqlite3"))
    monkeypatch.setattr(evidence_scoring, "get_store", lambda: store)
    monkeypatch.setattr(evidence_scoring, "_cluster_id", lambda ctx=None: "unit-cluster")
    monkeypatch.setattr(evidence_scoring, "_collect", _healthy_collect)
    monkeypatch.setattr(evidence_scoring.shutil, "which", lambda name: None)

    report = evidence_scoring.build_report("2026-05-16T16:00:00Z")
    security = report["domain_scores"]["security"]
    rbac = security["metrics"]["rbac_status"]

    assert security["score"] < 100
    assert security["status"] == PARTIALLY_ASSESSED
    assert rbac == PASSED
    assert any("signature" in m["name"].lower() for m in report["missing_checks"])
    assert any("vulnerability" in m["name"].lower() for m in report["missing_checks"])
    assert "RBAC scanner executed successfully" in " ".join(e["message"] for e in security["evidence"])


def test_capacity_penalizes_hot_node_even_when_average_is_low(monkeypatch, tmp_path):
    store = SQLiteExecutiveTrendStore(str(tmp_path / "history.sqlite3"))
    monkeypatch.setattr(evidence_scoring, "get_store", lambda: store)
    monkeypatch.setattr(evidence_scoring, "_cluster_id", lambda ctx=None: "unit-cluster")
    monkeypatch.setattr(evidence_scoring, "_collect", lambda ctx: _healthy_collect(ctx, hot_nodes=True))
    monkeypatch.setattr(evidence_scoring.shutil, "which", lambda name: None)

    report = evidence_scoring.build_report("2026-05-16T16:01:00Z")
    capacity = report["domain_scores"]["capacity"]

    assert capacity["metrics"]["node_distribution"]["total_nodes"] == 100
    assert capacity["metrics"]["node_distribution"]["nodes_with_metrics"] == 100
    assert capacity["metrics"]["worst_node_pressure"]["cpu_pct"] == 95
    assert capacity["metrics"]["worst_node_pressure"]["memory_pct"] == 92
    assert capacity["score"] < 100
    assert any("nodes above 90%" in p for p in capacity["penalties"])


def test_trend_uses_persisted_snapshots(monkeypatch, tmp_path):
    store = SQLiteExecutiveTrendStore(str(tmp_path / "history.sqlite3"))
    monkeypatch.setattr(evidence_scoring, "get_store", lambda: store)
    monkeypatch.setattr(evidence_scoring, "_cluster_id", lambda ctx=None: "unit-cluster")
    monkeypatch.setattr(evidence_scoring.shutil, "which", lambda name: None)

    def first(ctx):
        _healthy_collect(ctx)

    def second(ctx):
        _healthy_collect(ctx)
        pod = _pod("bad", "default")
        pod["status"] = {
            "phase": "Running",
            "containerStatuses": [
                {"name": "api", "restartCount": 42, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}
            ],
        }
        ctx.raw["pods"]["items"].append(pod)

    monkeypatch.setattr(evidence_scoring, "_collect", first)
    first_report = evidence_scoring.build_report("2026-05-16T16:02:00Z")
    assert first_report["trend_summary"]["status"] == "NOT_ENOUGH_DATA"

    monkeypatch.setattr(evidence_scoring, "_collect", second)
    second_report = evidence_scoring.build_report("2026-05-16T16:03:00Z")

    assert len(second_report["trend"]) == 2
    assert second_report["trend_summary"]["status"] == "OK"
    assert second_report["trend_explanation"]["previous_score"] == first_report["risk"]["score"]
    assert second_report["trend_explanation"]["change"] >= 0
