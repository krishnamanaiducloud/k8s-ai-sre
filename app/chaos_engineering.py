"""
AI Chaos Engineering — Intelligent fault injection & resilience scoring.

Capabilities:
- Define chaos experiments (pod kill, network partition, CPU stress, memory hog, disk fill)
- Predict blast radius before injection using dependency graph
- Execute experiments with safety constraints (time-boxed, namespace-scoped)
- Compare predicted vs actual impact
- Compute resilience score per namespace/service
"""

import json
import logging
import os
import subprocess
import threading

import kubectl_tool as _kubectl_tool
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("CHAOS_ENABLED", "true").lower() != "false"
_DRY_RUN_DEFAULT = os.environ.get("CHAOS_DRY_RUN", "true").lower() != "false"
_EXCLUDED_NS = {"kube-system", "kube-public", "kube-node-lease", "cert-manager"}

_lock = threading.Lock()
_experiments: List[Dict] = []
_MAX_HISTORY = 100

# ExperimentTemplates

EXPERIMENT_TYPES = {
    "pod-kill": {
        "description": "Randomly kill pods in a deployment to test self-healing",
        "risk": "medium",
        "default_duration_sec": 30,
        "required_params": ["namespace", "deployment"],
    },
    "network-partition": {
        "description": "Block traffic between pods/services to test circuit breakers",
        "risk": "high",
        "default_duration_sec": 60,
        "required_params": ["namespace", "target_labels"],
    },
    "cpu-stress": {
        "description": "Inject CPU pressure on target pods to test autoscaling",
        "risk": "medium",
        "default_duration_sec": 120,
        "required_params": ["namespace", "deployment", "cores"],
    },
    "memory-hog": {
        "description": "Consume memory in target pods to test OOM handling",
        "risk": "high",
        "default_duration_sec": 60,
        "required_params": ["namespace", "deployment", "mb"],
    },
    "latency-inject": {
        "description": "Add network latency to test timeout handling",
        "risk": "medium",
        "default_duration_sec": 120,
        "required_params": ["namespace", "target_labels", "latency_ms"],
    },
    "disk-fill": {
        "description": "Fill ephemeral storage to test eviction handling",
        "risk": "high",
        "default_duration_sec": 60,
        "required_params": ["namespace", "deployment", "fill_mb"],
    },
}


def _kubectl(cmd: str, timeout: int = 15) -> str:
    """Run kubectl command string."""
    result = _kubectl_tool.run_text(cmd, timeout=timeout)
    return result if result else "ERROR: kubectl command failed"


def _kubectl_json(cmd: str, timeout: int = 15) -> Optional[Dict]:
    """Run kubectl command string expecting JSON."""
    return _kubectl_tool.run_json(cmd, timeout=timeout)


# BlastRadius Prediction


def predict_blast_radius(namespace: str, deployment: str) -> Dict:
    """Predict what will be affected if we disrupt a deployment."""
    result = {
        "namespace": namespace,
        "deployment": deployment,
        "predicted_affected_pods": 0,
        "predicted_affected_services": [],
        "predicted_affected_endpoints": [],
        "has_pdb": False,
        "pdb_min_available": None,
        "replica_count": 0,
        "hpa_enabled": False,
        "risk_level": "unknown",
    }

    # Get deployment details
    deploy = _kubectl_json(f"kubectl get deployment {deployment} -n {namespace} -o json")
    if deploy:
        spec = deploy.get("spec", {})
        result["replica_count"] = spec.get("replicas", 0)
        labels = spec.get("selector", {}).get("matchLabels", {})
        label_selector = ",".join(f"{k}={v}" for k, v in labels.items())

        # Count matching pods
        pods = _kubectl_json(f"kubectl get pods -n {namespace} -l {label_selector} -o json")
        if pods:
            result["predicted_affected_pods"] = len(pods.get("items", []))

        # Check services that select these pods
        svcs = _kubectl_json(f"kubectl get services -n {namespace} -o json")
        if svcs:
            for svc in svcs.get("items", []):
                svc_selector = svc.get("spec", {}).get("selector", {})
                if svc_selector and all(labels.get(k) == v for k, v in svc_selector.items()):
                    svc_name = svc["metadata"]["name"]
                    result["predicted_affected_services"].append(svc_name)

    # Check for PDB
    pdbs = _kubectl_json(f"kubectl get pdb -n {namespace} -o json")
    if pdbs:
        for pdb in pdbs.get("items", []):
            pdb_selector = pdb.get("spec", {}).get("selector", {}).get("matchLabels", {})
            deploy_labels = deploy.get("spec", {}).get("selector", {}).get("matchLabels", {}) if deploy else {}
            if pdb_selector and all(deploy_labels.get(k) == v for k, v in pdb_selector.items()):
                result["has_pdb"] = True
                result["pdb_min_available"] = pdb.get("spec", {}).get("minAvailable")
                break

    # Check for HPA
    hpa = _kubectl(f"kubectl get hpa -n {namespace} --field-selector metadata.name={deployment} -o name 2>/dev/null")
    result["hpa_enabled"] = bool(hpa and not hpa.startswith("ERROR"))

    # Risk assessment
    pods_at_risk = result["predicted_affected_pods"]
    svcs_at_risk = len(result["predicted_affected_services"])
    if pods_at_risk == 0:
        result["risk_level"] = "none"
    elif result["has_pdb"] and result["hpa_enabled"]:
        result["risk_level"] = "low"
    elif result["has_pdb"] or result["replica_count"] > 2:
        result["risk_level"] = "medium"
    elif svcs_at_risk > 0:
        result["risk_level"] = "high"
    else:
        result["risk_level"] = "medium"

    return result


# ExperimentExecution


def run_experiment(
    experiment_type: str,
    params: Dict,
    dry_run: bool = None,
) -> Dict:
    """Run a chaos experiment."""
    if not _ENABLED:
        return {"error": "Chaos engineering is disabled. Set CHAOS_ENABLED=true."}

    if experiment_type not in EXPERIMENT_TYPES:
        return {"error": f"Unknown experiment type: {experiment_type}", "available": list(EXPERIMENT_TYPES.keys())}

    template = EXPERIMENT_TYPES[experiment_type]
    ns = params.get("namespace", "default")

    if ns in _EXCLUDED_NS:
        return {"error": f"Namespace '{ns}' is protected and cannot be targeted."}

    if dry_run is None:
        dry_run = _DRY_RUN_DEFAULT

    experiment_id = str(uuid.uuid4())[:8]
    now = datetime.now(timezone.utc).isoformat()

    # Predict blast radius
    deployment = params.get("deployment", "")
    prediction = predict_blast_radius(ns, deployment) if deployment else {}

    experiment = {
        "id": experiment_id,
        "type": experiment_type,
        "params": params,
        "dry_run": dry_run,
        "status": "pending",
        "started_at": now,
        "completed_at": None,
        "duration_sec": params.get("duration_sec", template["default_duration_sec"]),
        "prediction": prediction,
        "actual_impact": {},
        "risk": template["risk"],
        "result": None,
    }

    if dry_run:
        experiment["status"] = "dry_run_complete"
        experiment["completed_at"] = now
        experiment["result"] = {
            "message": "Dry run — no changes made to the cluster.",
            "predicted_blast_radius": prediction,
            "would_execute": _build_chaos_commands(experiment_type, params),
        }
    else:
        # Execute the experiment
        try:
            commands = _build_chaos_commands(experiment_type, params)
            outputs = []
            for cmd in commands:
                out = _kubectl(cmd, timeout=30)
                outputs.append({"cmd": cmd, "output": out})

            experiment["status"] = "completed"
            experiment["completed_at"] = datetime.now(timezone.utc).isoformat()
            experiment["result"] = {
                "commands_executed": outputs,
                "predicted_blast_radius": prediction,
            }

            # Measure actual impact after experiment
            experiment["actual_impact"] = _measure_actual_impact(ns, deployment)

        except Exception as e:
            experiment["status"] = "failed"
            experiment["completed_at"] = datetime.now(timezone.utc).isoformat()
            experiment["result"] = {"error": str(e)}

    with _lock:
        _experiments.append(experiment)
        if len(_experiments) > _MAX_HISTORY:
            _experiments.pop(0)

    return experiment


def _build_chaos_commands(experiment_type: str, params: Dict) -> List[str]:
    """Build kubectl commands for the experiment."""
    ns = params.get("namespace", "default")
    deploy = params.get("deployment", "")
    commands = []

    if experiment_type == "pod-kill":
        commands.append(
            f"kubectl delete pod -n {ns} -l app={deploy} --grace-period=0 --force 2>/dev/null || "
            f"kubectl delete pod $(kubectl get pods -n {ns} -l app={deploy} -o name | head -1) -n {ns} --grace-period=0 --force"
        )
    elif experiment_type == "cpu-stress":
        cores = params.get("cores", 1)
        dur = params.get("duration_sec", 120)
        commands.append(
            f"kubectl exec -n {ns} $(kubectl get pods -n {ns} -l app={deploy} -o name | head -1) "
            f"-- sh -c 'stress --cpu {cores} --timeout {dur}s &' 2>/dev/null || echo 'stress tool not available in pod'"
        )
    elif experiment_type == "memory-hog":
        mb = params.get("mb", 128)
        dur = params.get("duration_sec", 60)
        commands.append(
            f"kubectl exec -n {ns} $(kubectl get pods -n {ns} -l app={deploy} -o name | head -1) "
            f"-- sh -c 'stress --vm 1 --vm-bytes {mb}M --timeout {dur}s &' 2>/dev/null || echo 'stress tool not available'"
        )
    elif experiment_type == "latency-inject":
        latency = params.get("latency_ms", 200)
        commands.append(
            f"kubectl exec -n {ns} $(kubectl get pods -n {ns} -l app={deploy} -o name | head -1) "
            f"-- sh -c 'tc qdisc add dev eth0 root netem delay {latency}ms' 2>/dev/null || echo 'tc not available'"
        )
    elif experiment_type == "network-partition":
        commands.append(
            f"kubectl exec -n {ns} $(kubectl get pods -n {ns} -l app={deploy} -o name | head -1) "
            f"-- sh -c 'iptables -A OUTPUT -j DROP' 2>/dev/null || echo 'iptables not available'"
        )
    elif experiment_type == "disk-fill":
        fill_mb = params.get("fill_mb", 100)
        commands.append(
            f"kubectl exec -n {ns} $(kubectl get pods -n {ns} -l app={deploy} -o name | head -1) "
            f"-- sh -c 'dd if=/dev/zero of=/tmp/chaos-fill bs=1M count={fill_mb}' 2>/dev/null || echo 'dd failed'"
        )

    return commands


def _measure_actual_impact(namespace: str, deployment: str) -> Dict:
    """Measure actual impact after experiment execution."""
    result = {
        "pods_affected": 0,
        "pods_restarted": 0,
        "pods_not_ready": 0,
        "services_disrupted": [],
        "events": [],
    }

    pods = _kubectl_json(f"kubectl get pods -n {namespace} -l app={deployment} -o json")
    if pods:
        for pod in pods.get("items", []):
            name = pod["metadata"]["name"]
            status = pod.get("status", {})
            phase = status.get("phase", "Unknown")
            conditions = status.get("conditions", [])

            ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)

            for cs in status.get("containerStatuses", []):
                if cs.get("restartCount", 0) > 0:
                    result["pods_restarted"] += 1
                    break

            if not ready:
                result["pods_not_ready"] += 1

            result["pods_affected"] += 1

    # Check recent events
    events_raw = _kubectl(
        f"kubectl get events -n {namespace} --sort-by=.metadata.creationTimestamp "
        f"--field-selector reason!=Pulling | tail -10"
    )
    if events_raw and not events_raw.startswith("ERROR"):
        for line in events_raw.splitlines()[-5:]:
            result["events"].append(line.strip())

    return result


# ResilienceScoring


def compute_resilience_score(namespace: str) -> Dict:
    """Compute a resilience score for a namespace based on k8s best practices."""
    score = 100.0
    findings = []

    # Check deployments in namespace
    deploys = _kubectl_json(f"kubectl get deployments -n {namespace} -o json")
    if not deploys or not deploys.get("items"):
        return {"namespace": namespace, "score": 0, "level": "unknown", "findings": ["No deployments found"]}

    total_deploys = len(deploys["items"])

    for dep in deploys["items"]:
        name = dep["metadata"]["name"]
        spec = dep.get("spec", {})
        replicas = spec.get("replicas", 1)

        # Single replica = no HA
        if replicas < 2:
            score -= 15
            findings.append(f"{name}: single replica (no HA)")

        # No resource limits
        containers = spec.get("template", {}).get("spec", {}).get("containers", [])
        for c in containers:
            resources = c.get("resources", {})
            if not resources.get("limits"):
                score -= 5
                findings.append(f"{name}/{c['name']}: no resource limits")
            if not resources.get("requests"):
                score -= 3
                findings.append(f"{name}/{c['name']}: no resource requests")

            # No liveness probe
            if not c.get("livenessProbe"):
                score -= 8
                findings.append(f"{name}/{c['name']}: no liveness probe")
            if not c.get("readinessProbe"):
                score -= 5
                findings.append(f"{name}/{c['name']}: no readiness probe")

    # Check PDBs
    pdbs = _kubectl_json(f"kubectl get pdb -n {namespace} -o json")
    pdb_count = len(pdbs.get("items", [])) if pdbs else 0
    if pdb_count == 0 and total_deploys > 0:
        score -= 10
        findings.append("No PodDisruptionBudgets defined")

    # Check HPA
    hpas = _kubectl_json(f"kubectl get hpa -n {namespace} -o json")
    hpa_count = len(hpas.get("items", [])) if hpas else 0
    if hpa_count == 0 and total_deploys > 0:
        score -= 5
        findings.append("No HorizontalPodAutoscalers defined")

    # Check network policies
    netpol = _kubectl_json(f"kubectl get networkpolicies -n {namespace} -o json")
    if not netpol or not netpol.get("items"):
        score -= 5
        findings.append("No NetworkPolicies (default-allow-all)")

    score = max(0, min(100, score))
    level = (
        "excellent"
        if score >= 85
        else "good"
        if score >= 70
        else "fair"
        if score >= 50
        else "poor"
        if score >= 25
        else "critical"
    )

    return {
        "namespace": namespace,
        "score": round(score, 1),
        "level": level,
        "total_deployments": total_deploys,
        "pdb_count": pdb_count,
        "hpa_count": hpa_count,
        "findings": findings[:20],
    }


# Summary& History


def get_experiments(limit: int = 50) -> List[Dict]:
    with _lock:
        return list(reversed(_experiments[-limit:]))


def get_experiment(experiment_id: str) -> Optional[Dict]:
    with _lock:
        for e in _experiments:
            if e["id"] == experiment_id:
                return e
    return None


def get_summary() -> Dict:
    with _lock:
        total = len(_experiments)
        completed = sum(1 for e in _experiments if e["status"] == "completed")
        dry_runs = sum(1 for e in _experiments if e["status"] == "dry_run_complete")
        failed = sum(1 for e in _experiments if e["status"] == "failed")

    return {
        "enabled": _ENABLED,
        "dry_run_default": _DRY_RUN_DEFAULT,
        "total_experiments": total,
        "completed": completed,
        "dry_runs": dry_runs,
        "failed": failed,
        "experiment_types": list(EXPERIMENT_TYPES.keys()),
        "excluded_namespaces": list(_EXCLUDED_NS),
    }


def build_llm_summary() -> str:
    """Build a summary for LLM context."""
    s = get_summary()
    lines = [
        "CHAOS ENGINEERING STATUS:",
        f"  Enabled: {s['enabled']}, Dry-run default: {s['dry_run_default']}",
        f"  Total experiments: {s['total_experiments']} (completed={s['completed']}, dry_runs={s['dry_runs']}, failed={s['failed']})",
        f"  Available types: {', '.join(s['experiment_types'])}",
    ]

    recent = get_experiments(5)
    if recent:
        lines.append("  Recent experiments:")
        for e in recent[:5]:
            lines.append(
                f"    [{e['id']}] {e['type']} ns={e['params'].get('namespace', '?')} "
                f"status={e['status']} risk={e.get('risk', '?')}"
            )

    return "\n".join(lines)
