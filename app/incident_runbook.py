"""
Incident Correlation & Runbook Agent for K8s AI SRE platform.

Capabilities:
  - Watch for recurring CrashLoopBackOff, OOMKilled, eviction patterns.
  - Correlate failures with recent deployments (git commit → deploy → failure chain).
  - Auto-generate runbooks for top recurring failure patterns.
  - Surface actionable remediation: memory adjustment, kubectl patch commands.
  - Track incident frequency and severity over time.

Environment variables:
  INCIDENT_RUNBOOK_ENABLED   true/false  (default: true)
  INCIDENT_IGNORED_NS        comma-sep   (default: kube-system,kube-public,kube-node-lease)
  INCIDENT_LOOKBACK_HOURS    int         (default: 72)
"""

import json
import logging
import math
import os
import re
import subprocess
import threading
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Set, Tuple

import k8s_resources as _k8s_res
import kubectl_tool as _kubectl_tool

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("INCIDENT_RUNBOOK_ENABLED", "true").lower() != "false"
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("INCIDENT_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)
_LOOKBACK_HOURS = int(os.environ.get("INCIDENT_LOOKBACK_HOURS", "72"))

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None


# kubectlhelpers


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=timeout)


def _kubectl_text(args: List[str], timeout: int = 30) -> str:
    """Run kubectl returning raw stdout."""
    return _kubectl_tool.run_text(args, timeout=timeout) or ""


# DataGatherers


def _get_pods() -> List[Dict]:
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        return []
    return [p for p in data.get("items", []) if p.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


def _get_events() -> List[Dict]:
    data = _kubectl_json(["get", "events", "-A", "-o", "json"])
    if not data:
        return []
    return [e for e in data.get("items", []) if e.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


def _get_replicasets() -> List[Dict]:
    data = _kubectl_json(["get", "replicasets", "-A", "-o", "json"])
    if not data:
        return []
    return data.get("items", [])


def _get_deployments() -> List[Dict]:
    data = _kubectl_json(["get", "deployments", "-A", "-o", "json"])
    if not data:
        return []
    return [d for d in data.get("items", []) if d.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


# FailurePattern Detection


def _detect_crashloop_pods(pods: List[Dict]) -> List[Dict]:
    """Detect pods in CrashLoopBackOff state with restart counts."""
    results = []
    for pod in pods:
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        status = pod.get("status", {})
        phase = status.get("phase", "")

        for cs in status.get("containerStatuses", []):
            restart_count = cs.get("restartCount", 0)
            container = cs.get("name", "")
            image = cs.get("image", "")
            state = cs.get("state", {})
            last_state = cs.get("lastState", {})

            # Check for CrashLoopBackOff
            waiting = state.get("waiting", {})
            reason = waiting.get("reason", "")
            is_crashloop = reason == "CrashLoopBackOff"

            # Check for terminated states
            terminated = state.get("terminated", {}) or last_state.get("terminated", {})
            term_reason = terminated.get("reason", "")
            exit_code = terminated.get("exitCode", 0)

            if is_crashloop or restart_count >= 3:
                # Get owner reference
                owner = _get_pod_owner(pod)

                results.append(
                    {
                        "namespace": ns,
                        "pod": name,
                        "container": container,
                        "image": image,
                        "restart_count": restart_count,
                        "is_crashloop": is_crashloop,
                        "reason": reason or term_reason or "Unknown",
                        "exit_code": exit_code,
                        "phase": phase,
                        "owner": owner,
                        "pattern": "CrashLoopBackOff" if is_crashloop else "HighRestarts",
                    }
                )

    results.sort(key=lambda x: -x["restart_count"])
    return results


def _detect_oomkilled_pods(pods: List[Dict]) -> List[Dict]:
    """Detect pods that have been OOMKilled."""
    results = []
    for pod in pods:
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        spec = pod.get("spec", {})

        for cs in pod.get("status", {}).get("containerStatuses", []):
            container = cs.get("name", "")
            image = cs.get("image", "")
            restart_count = cs.get("restartCount", 0)
            last_state = cs.get("lastState", {})
            current_state = cs.get("state", {})

            # Check terminated states for OOMKilled
            for state_dict in [current_state, last_state]:
                terminated = state_dict.get("terminated", {})
                if terminated.get("reason") == "OOMKilled" or terminated.get("exitCode") == 137:
                    # Get resource requests/limits
                    resources = _get_container_resources(spec, container)
                    owner = _get_pod_owner(pod)

                    results.append(
                        {
                            "namespace": ns,
                            "pod": name,
                            "container": container,
                            "image": image,
                            "restart_count": restart_count,
                            "reason": "OOMKilled",
                            "exit_code": 137,
                            "memory_request": resources.get("memory_request", ""),
                            "memory_limit": resources.get("memory_limit", ""),
                            "cpu_request": resources.get("cpu_request", ""),
                            "cpu_limit": resources.get("cpu_limit", ""),
                            "owner": owner,
                            "pattern": "OOMKilled",
                        }
                    )
                    break  # one entry per container

    results.sort(key=lambda x: -x["restart_count"])
    return results


def _detect_evicted_pods(pods: List[Dict], events: List[Dict]) -> List[Dict]:
    """Detect evicted pods from events and pod status."""
    results = []
    seen = set()

    # From pod status
    for pod in pods:
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        status = pod.get("status", {})

        if status.get("phase") == "Failed" and status.get("reason") == "Evicted":
            key = f"{ns}/{name}"
            if key not in seen:
                seen.add(key)
                results.append(
                    {
                        "namespace": ns,
                        "pod": name,
                        "reason": "Evicted",
                        "message": status.get("message", ""),
                        "owner": _get_pod_owner(pod),
                        "pattern": "Eviction",
                    }
                )

    # From events
    for ev in events:
        involved = ev.get("involvedObject", {})
        if involved.get("kind") != "Pod":
            continue
        reason = ev.get("reason", "")
        if reason not in ("Evicted", "Preempting", "EvictionThresholdMet"):
            continue

        ns = ev.get("metadata", {}).get("namespace", "")
        pod_name = involved.get("name", "")
        key = f"{ns}/{pod_name}"
        if key not in seen:
            seen.add(key)
            results.append(
                {
                    "namespace": ns,
                    "pod": pod_name,
                    "reason": reason,
                    "message": ev.get("message", ""),
                    "owner": {"kind": "unknown", "name": ""},
                    "pattern": "Eviction",
                }
            )

    return results


def _detect_image_pull_failures(pods: List[Dict]) -> List[Dict]:
    """Detect pods with ImagePullBackOff or ErrImagePull."""
    results = []
    for pod in pods:
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")

        for cs in pod.get("status", {}).get("containerStatuses", []):
            waiting = cs.get("state", {}).get("waiting", {})
            reason = waiting.get("reason", "")
            if reason in ("ImagePullBackOff", "ErrImagePull", "ErrImageNeverPull"):
                results.append(
                    {
                        "namespace": ns,
                        "pod": name,
                        "container": cs.get("name", ""),
                        "image": cs.get("image", ""),
                        "reason": reason,
                        "message": waiting.get("message", ""),
                        "owner": _get_pod_owner(pod),
                        "pattern": "ImagePullFailure",
                    }
                )

    return results


# Helpers


def _get_pod_owner(pod: Dict) -> Dict:
    """Get the owner reference for a pod."""
    owners = pod.get("metadata", {}).get("ownerReferences", [])
    if owners:
        o = owners[0]
        return {"kind": o.get("kind", ""), "name": o.get("name", "")}
    return {"kind": "none", "name": ""}


def _get_container_resources(spec: Dict, container_name: str) -> Dict:
    """Get resource requests/limits for a container."""
    for c in spec.get("containers", []):
        if c.get("name") == container_name:
            resources = c.get("resources", {})
            requests = resources.get("requests", {})
            limits = resources.get("limits", {})
            return {
                "memory_request": requests.get("memory", ""),
                "memory_limit": limits.get("memory", ""),
                "cpu_request": requests.get("cpu", ""),
                "cpu_limit": limits.get("cpu", ""),
            }
    return {}


def _parse_memory(mem_str: str) -> Optional[int]:
    """Parse Kubernetes memory string to bytes. Returns None on failure."""
    if not mem_str:
        return None
    mem_str = mem_str.strip()
    if not mem_str:
        return None
    # Standard K8s suffixes
    result = _k8s_res.parse_mem_bytes(mem_str)
    if result > 0:
        return int(result)
    # Legacy: lowercase m/g/t treated as decimal (1000-based)
    _lc_mult = {"m": 1000**2, "g": 1000**3, "t": 1000**4}
    for suf, mult in _lc_mult.items():
        if mem_str.endswith(suf):
            try:
                return int(float(mem_str[:-1]) * mult)
            except ValueError:
                return None
    # Bare "0" is valid (result was 0.0 above)
    try:
        v = int(mem_str)
        return v
    except ValueError:
        return None


def _format_memory(bytes_val: int) -> str:
    """Format bytes to human-readable Kubernetes memory string."""
    if bytes_val >= 1024**3:
        return f"{bytes_val / 1024**3:.0f}Gi"
    if bytes_val >= 1024**2:
        return f"{bytes_val / 1024**2:.0f}Mi"
    if bytes_val >= 1024:
        return f"{bytes_val / 1024:.0f}Ki"
    return f"{bytes_val}"


# DeploymentCorrelation


def _correlate_deployments(incidents: List[Dict], deployments: List[Dict], replicasets: List[Dict]) -> List[Dict]:
    """Correlate failure incidents with recent deployments."""
    correlations = []

    # Build deployment timeline by namespace
    deploy_map: Dict[str, List[Dict]] = defaultdict(list)
    for dep in deployments:
        dep_meta = dep.get("metadata", {})
        ns = dep_meta.get("namespace", "")
        name = dep_meta.get("name", "")
        annotations = dep_meta.get("annotations", {})
        revision = annotations.get("deployment.kubernetes.io/revision", "")

        # Get conditions for last update time
        conditions = dep.get("status", {}).get("conditions", [])
        last_update = ""
        for cond in conditions:
            if cond.get("type") == "Progressing":
                last_update = cond.get("lastUpdateTime", "")
                break

        # Check associated replicasets for revision history
        rs_history = []
        for rs in replicasets:
            rs_owners = rs.get("metadata", {}).get("ownerReferences", [])
            for owner in rs_owners:
                if owner.get("kind") == "Deployment" and owner.get("name") == name:
                    rs_ns = rs.get("metadata", {}).get("namespace", "")
                    if rs_ns == ns:
                        rs_revision = (
                            rs.get("metadata", {}).get("annotations", {}).get("deployment.kubernetes.io/revision", "")
                        )
                        rs_history.append(
                            {
                                "name": rs.get("metadata", {}).get("name", ""),
                                "revision": rs_revision,
                                "replicas": rs.get("status", {}).get("replicas", 0),
                                "ready": rs.get("status", {}).get("readyReplicas", 0),
                                "created": rs.get("metadata", {}).get("creationTimestamp", ""),
                            }
                        )

        rs_history.sort(key=lambda x: x.get("created", ""), reverse=True)

        deploy_map[ns].append(
            {
                "name": name,
                "namespace": ns,
                "revision": revision,
                "last_update": last_update,
                "image": _get_deployment_image(dep),
                "replicas": dep.get("status", {}).get("replicas", 0),
                "ready": dep.get("status", {}).get("readyReplicas", 0),
                "available": dep.get("status", {}).get("availableReplicas", 0),
                "rs_history": rs_history[:5],
            }
        )

    # Match incidents to deployments
    for inc in incidents:
        ns = inc.get("namespace", "")
        owner = inc.get("owner", {})
        owner_name = owner.get("name", "")

        # Try to find the deployment that owns this pod
        matching_deploy = None
        for dep in deploy_map.get(ns, []):
            # Direct match: owner is a ReplicaSet owned by this Deployment
            for rs in dep.get("rs_history", []):
                if owner_name == rs["name"] or owner_name.startswith(dep["name"]):
                    matching_deploy = dep
                    break
            if matching_deploy:
                break
            # Name prefix match
            if owner_name.startswith(dep["name"]):
                matching_deploy = dep
                break

        if matching_deploy:
            correlations.append(
                {
                    "incident": {
                        "namespace": inc["namespace"],
                        "pod": inc.get("pod", ""),
                        "pattern": inc.get("pattern", ""),
                        "reason": inc.get("reason", ""),
                        "restart_count": inc.get("restart_count", 0),
                    },
                    "deployment": {
                        "name": matching_deploy["name"],
                        "namespace": matching_deploy["namespace"],
                        "revision": matching_deploy["revision"],
                        "last_update": matching_deploy["last_update"],
                        "image": matching_deploy["image"],
                    },
                    "likely_cause": _infer_cause(inc, matching_deploy),
                }
            )

    return correlations


def _get_deployment_image(dep: Dict) -> str:
    """Get primary image from deployment spec."""
    containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
    if containers:
        return containers[0].get("image", "")
    return ""


def _infer_cause(incident: Dict, deployment: Dict) -> str:
    """Infer the likely cause of the incident based on pattern + deployment context."""
    pattern = incident.get("pattern", "")
    if pattern == "OOMKilled":
        return "Memory limit exceeded — likely needs higher memory request/limit after recent deployment"
    if pattern == "CrashLoopBackOff":
        return "Application crash after deployment — check logs, config, or image compatibility"
    if pattern == "ImagePullFailure":
        img = incident.get("image", "")
        return f"Image pull failed for {img} — check registry auth, image tag exists"
    if pattern == "Eviction":
        return "Pod evicted due to resource pressure — node may be overcommitted"
    return "Unknown failure pattern"


# RunbookGeneration


def _generate_runbook(incident: Dict) -> Dict:
    """Auto-generate a runbook for a specific failure pattern."""
    pattern = incident.get("pattern", "")
    ns = incident.get("namespace", "")
    pod = incident.get("pod", "")
    container = incident.get("container", "")
    owner = incident.get("owner", {})
    owner_kind = owner.get("kind", "")
    owner_name = owner.get("name", "")

    runbook = {
        "pattern": pattern,
        "namespace": ns,
        "pod": pod,
        "severity": "high",
        "title": "",
        "summary": "",
        "diagnosis_steps": [],
        "remediation_steps": [],
        "kubectl_commands": [],
        "prevention": [],
    }

    if pattern == "OOMKilled":
        restart_count = incident.get("restart_count", 0)
        mem_limit = incident.get("memory_limit", "")
        mem_request = incident.get("memory_request", "")

        # Calculate recommended memory
        rec_limit, rec_request = _recommend_memory(mem_limit, mem_request)

        runbook["title"] = f"OOMKilled: {ns}/{pod}"
        runbook["severity"] = "critical" if restart_count >= 10 else "high"
        runbook["summary"] = (
            f"Pod {ns}/{pod} container '{container}' has been OOMKilled "
            f"{restart_count} times. Current memory limit: {mem_limit or 'none'}, "
            f"request: {mem_request or 'none'}. "
            f"Recommended: limit={rec_limit}, request={rec_request}."
        )
        runbook["diagnosis_steps"] = [
            f"Check current memory usage: kubectl top pod {pod} -n {ns}",
            f"Review container logs for memory leaks: kubectl logs {pod} -n {ns} -c {container} --tail=100",
            f"Check pod events: kubectl describe pod {pod} -n {ns}",
            "Review application heap/memory profiling if available",
        ]
        runbook["remediation_steps"] = [
            f"Increase memory limit from {mem_limit or 'none'} to {rec_limit}",
            f"Increase memory request from {mem_request or 'none'} to {rec_request}",
            "If using a Deployment/StatefulSet, patch the resource spec",
            "Monitor after patch to verify stability",
        ]

        # Build kubectl patch commands
        if owner_kind == "ReplicaSet":
            # Find the Deployment name (strip RS hash suffix)
            deploy_name = "-".join(owner_name.rsplit("-", 1)[:-1]) if "-" in owner_name else owner_name
            runbook["kubectl_commands"] = [
                "# Check current memory usage",
                f"kubectl top pod {pod} -n {ns}",
                "",
                "# Patch deployment to increase memory",
                f"kubectl patch deployment {deploy_name} -n {ns} --type='json' -p='["
                f'  {{"op": "replace", "path": "/spec/template/spec/containers/0/resources/limits/memory", "value": "{rec_limit}"}},'
                f'  {{"op": "replace", "path": "/spec/template/spec/containers/0/resources/requests/memory", "value": "{rec_request}"}}'
                f"]'",
                "",
                "# Verify rollout",
                f"kubectl rollout status deployment/{deploy_name} -n {ns} --timeout=120s",
            ]
        elif owner_kind == "StatefulSet":
            runbook["kubectl_commands"] = [
                f"kubectl top pod {pod} -n {ns}",
                f"kubectl patch statefulset {owner_name} -n {ns} --type='json' -p='["
                f'  {{"op": "replace", "path": "/spec/template/spec/containers/0/resources/limits/memory", "value": "{rec_limit}"}},'
                f'  {{"op": "replace", "path": "/spec/template/spec/containers/0/resources/requests/memory", "value": "{rec_request}"}}'
                f"]'",
            ]
        else:
            runbook["kubectl_commands"] = [
                f"kubectl top pod {pod} -n {ns}",
                f"kubectl describe pod {pod} -n {ns}",
                f"# Manual edit required for owner kind: {owner_kind}",
            ]

        runbook["prevention"] = [
            "Set up VPA (Vertical Pod Autoscaler) for automatic memory tuning",
            "Add memory monitoring alerts (e.g., container_memory_usage_bytes > 80% of limit)",
            "Review application for memory leaks using profiling tools",
            "Consider setting memory request = 80% of limit to avoid OOM under burst",
        ]

    elif pattern == "CrashLoopBackOff" or pattern == "HighRestarts":
        restart_count = incident.get("restart_count", 0)
        exit_code = incident.get("exit_code", 0)

        runbook["title"] = f"CrashLoopBackOff: {ns}/{pod}"
        runbook["severity"] = "critical" if restart_count >= 20 else "high" if restart_count >= 5 else "medium"
        runbook["summary"] = (
            f"Pod {ns}/{pod} container '{container}' is in CrashLoopBackOff with "
            f"{restart_count} restarts. Exit code: {exit_code}. "
            f"{'Exit code 137 = OOMKilled. ' if exit_code == 137 else ''}"
            f"{'Exit code 1 = Application error. ' if exit_code == 1 else ''}"
            f"{'Exit code 143 = SIGTERM (graceful shutdown failed). ' if exit_code == 143 else ''}"
        )
        runbook["diagnosis_steps"] = [
            f"Check container logs: kubectl logs {pod} -n {ns} -c {container} --tail=200",
            f"Check previous container logs: kubectl logs {pod} -n {ns} -c {container} --previous --tail=200",
            f"Describe pod for events: kubectl describe pod {pod} -n {ns}",
            f"Check if config/secrets changed: kubectl get configmap,secret -n {ns}",
            f"Verify image exists and is pullable: kubectl get pod {pod} -n {ns} -o jsonpath='{{.spec.containers[0].image}}'",
        ]
        runbook["remediation_steps"] = [
            "Review logs for application startup errors",
            "Verify environment variables and config maps are correct",
            "Check if the image tag was recently updated",
            "Verify health check endpoints (liveness/readiness probes)",
            "Roll back to previous known-good revision if needed",
        ]

        if owner_kind == "ReplicaSet":
            deploy_name = "-".join(owner_name.rsplit("-", 1)[:-1]) if "-" in owner_name else owner_name
            runbook["kubectl_commands"] = [
                "# Get logs from crashing container",
                f"kubectl logs {pod} -n {ns} -c {container} --previous --tail=200",
                "",
                "# Check deployment rollout history",
                f"kubectl rollout history deployment/{deploy_name} -n {ns}",
                "",
                "# Roll back to previous revision",
                f"kubectl rollout undo deployment/{deploy_name} -n {ns}",
                "",
                "# Verify rollout status",
                f"kubectl rollout status deployment/{deploy_name} -n {ns} --timeout=120s",
            ]
        else:
            runbook["kubectl_commands"] = [
                f"kubectl logs {pod} -n {ns} -c {container} --previous --tail=200",
                f"kubectl describe pod {pod} -n {ns}",
            ]

        runbook["prevention"] = [
            "Implement proper health checks (liveness/readiness probes)",
            "Use init containers for dependency checks",
            "Set up deployment rollback on failure policies",
            "Add pre-deployment smoke tests in CI/CD pipeline",
        ]

    elif pattern == "Eviction":
        runbook["title"] = f"Eviction: {ns}/{pod}"
        runbook["severity"] = "high"
        message = incident.get("message", "")
        runbook["summary"] = (
            f"Pod {ns}/{pod} was evicted. {message}. "
            f"This typically indicates node resource pressure (memory, disk, or PID)."
        )
        runbook["diagnosis_steps"] = [
            "Check node conditions: kubectl get nodes -o wide",
            "Check node resource pressure: kubectl describe node <node-name>",
            f"Check events in namespace: kubectl get events -n {ns} --sort-by=.lastTimestamp",
            "Check disk usage on nodes: kubectl top nodes",
        ]
        runbook["remediation_steps"] = [
            "Set appropriate resource requests to aid scheduler decisions",
            "Add PriorityClasses to protect critical workloads from eviction",
            "Scale the cluster or add nodes if resource pressure is systemic",
            "Clean up unused PVCs, images, and completed Jobs on nodes",
        ]
        runbook["kubectl_commands"] = [
            "# Check node resource usage",
            "kubectl top nodes",
            "",
            "# Check events for eviction details",
            f"kubectl get events -n {ns} --sort-by=.lastTimestamp | head -20",
            "",
            "# Check node conditions",
            'kubectl get nodes -o custom-columns=\'NAME:.metadata.name,MEMORY_PRESSURE:.status.conditions[?(@.type=="MemoryPressure")].status,DISK_PRESSURE:.status.conditions[?(@.type=="DiskPressure")].status\'',
        ]
        runbook["prevention"] = [
            "Set PriorityClass for critical workloads (system-cluster-critical / system-node-critical)",
            "Implement resource quotas per namespace",
            "Set up monitoring alerts for node memory/disk pressure",
            "Use pod disruption budgets to limit concurrent evictions",
        ]

    elif pattern == "ImagePullFailure":
        image = incident.get("image", "")
        runbook["title"] = f"ImagePullFailure: {ns}/{pod}"
        runbook["severity"] = "high"
        runbook["summary"] = (
            f"Pod {ns}/{pod} cannot pull image '{image}'. "
            f"Reason: {incident.get('reason', '')}. {incident.get('message', '')}"
        )
        runbook["diagnosis_steps"] = [
            f"Verify image exists: docker pull {image} (or use crane/skopeo)",
            f"Check imagePullSecrets: kubectl get pod {pod} -n {ns} -o jsonpath='{{.spec.imagePullSecrets}}'",
            f"Verify registry credentials: kubectl get secrets -n {ns} -o name | grep docker",
            f"Check events: kubectl describe pod {pod} -n {ns}",
        ]
        runbook["remediation_steps"] = [
            "Verify the image tag exists in the registry",
            "Check/recreate imagePullSecret if registry requires auth",
            "Verify network connectivity from nodes to the registry",
            "Check if the registry has rate limits (Docker Hub: 100 pulls/6h for anon)",
        ]
        runbook["kubectl_commands"] = [
            "# Check pull secrets on pod",
            f"kubectl get pod {pod} -n {ns} -o jsonpath='{{.spec.imagePullSecrets}}'",
            "",
            "# Create/update imagePullSecret",
            f"kubectl create secret docker-registry regcred -n {ns} \\",
            "  --docker-server=<registry> --docker-username=<user> --docker-password=<pass>",
            "",
            "# Restart pod to retry pull",
            f"kubectl delete pod {pod} -n {ns}",
        ]
        runbook["prevention"] = [
            "Pin image digests instead of mutable tags",
            "Mirror critical images to a private registry",
            "Set up imagePullSecrets at the ServiceAccount level",
            "Implement admission webhook to reject images without digest",
        ]

    return runbook


def _recommend_memory(current_limit: str, current_request: str) -> Tuple[str, str]:
    """Calculate recommended memory based on current settings and OOMKilled status."""
    limit_bytes = _parse_memory(current_limit)
    request_bytes = _parse_memory(current_request)

    if limit_bytes:
        # Increase by 50%, round up to nearest 64Mi
        new_limit = int(math.ceil(limit_bytes * 1.5 / (64 * 1024**2)) * (64 * 1024**2))
        new_request = int(new_limit * 0.8)
    elif request_bytes:
        new_limit = int(math.ceil(request_bytes * 2.0 / (64 * 1024**2)) * (64 * 1024**2))
        new_request = int(new_limit * 0.8)
    else:
        # No resources set — suggest 256Mi limit, 200Mi request
        new_limit = 256 * 1024**2
        new_request = 200 * 1024**2

    return _format_memory(new_limit), _format_memory(new_request)


# EventFrequency Analysis


def _analyze_event_frequency(events: List[Dict]) -> List[Dict]:
    """Analyze event frequency to find recurring patterns."""
    pattern_counts: Dict[str, Dict] = defaultdict(
        lambda: {
            "count": 0,
            "pods": set(),
            "namespaces": set(),
            "last_seen": "",
            "first_seen": "",
            "messages": [],
        }
    )

    warning_reasons = {
        "BackOff",
        "CrashLoopBackOff",
        "Failed",
        "FailedScheduling",
        "FailedMount",
        "FailedAttachVolume",
        "Unhealthy",
        "Evicted",
        "OOMKilling",
        "SystemOOM",
        "FreeDiskSpaceFailed",
        "ImagePullBackOff",
        "ErrImagePull",
        "NodeNotReady",
    }

    for ev in events:
        reason = ev.get("reason", "")
        if reason not in warning_reasons and ev.get("type", "") != "Warning":
            continue

        ns = ev.get("metadata", {}).get("namespace", "")
        involved = ev.get("involvedObject", {})
        pod_name = involved.get("name", "")
        count = ev.get("count", 1)
        last_ts = ev.get("lastTimestamp", "")
        first_ts = ev.get("firstTimestamp", "")
        message = ev.get("message", "")

        key = f"{reason}:{ns}"
        entry = pattern_counts[key]
        entry["count"] += count
        entry["pods"].add(pod_name)
        entry["namespaces"].add(ns)
        if last_ts > entry["last_seen"]:
            entry["last_seen"] = last_ts
        if not entry["first_seen"] or (first_ts and first_ts < entry["first_seen"]):
            entry["first_seen"] = first_ts
        if len(entry["messages"]) < 3 and message:
            entry["messages"].append(message[:200])

    results = []
    for key, data in pattern_counts.items():
        reason, ns = key.split(":", 1)
        results.append(
            {
                "reason": reason,
                "namespace": ns,
                "event_count": data["count"],
                "pod_count": len(data["pods"]),
                "pods": sorted(data["pods"])[:10],
                "last_seen": data["last_seen"],
                "first_seen": data["first_seen"],
                "messages": data["messages"],
                "severity": "critical" if data["count"] >= 50 else "high" if data["count"] >= 20 else "medium",
            }
        )

    results.sort(key=lambda x: -x["event_count"])
    return results[:30]


# MainAnalysis


def run_analysis() -> Dict:
    """Full incident correlation and runbook generation."""
    global _last_analysis

    now = datetime.now(timezone.utc).isoformat()

    # Gather data
    pods = _get_pods()
    events = _get_events()
    deployments = _get_deployments()
    replicasets = _get_replicasets()

    # Detect failure patterns
    crashloops = _detect_crashloop_pods(pods)
    oomkilled = _detect_oomkilled_pods(pods)
    evictions = _detect_evicted_pods(pods, events)
    image_pulls = _detect_image_pull_failures(pods)

    # All incidents combined
    all_incidents = crashloops + oomkilled + evictions + image_pulls

    # Correlate with deployments
    correlations = _correlate_deployments(all_incidents, deployments, replicasets)

    # Event frequency analysis
    event_patterns = _analyze_event_frequency(events)

    # Generate runbooks for top incidents
    runbooks = []
    seen_pods = set()
    for inc in all_incidents:
        key = f"{inc.get('namespace', '')}/{inc.get('pod', '')}/{inc.get('pattern', '')}"
        if key not in seen_pods:
            seen_pods.add(key)
            runbook = _generate_runbook(inc)
            if runbook.get("title"):
                runbooks.append(runbook)

    # Sort runbooks by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    runbooks.sort(key=lambda x: (sev_order.get(x["severity"], 9), -len(x.get("kubectl_commands", []))))

    # Stats
    analysis = {
        "ts": now,
        "total_pods": len(pods),
        "total_events": len(events),
        "crashloop_count": len(crashloops),
        "oomkilled_count": len(oomkilled),
        "eviction_count": len(evictions),
        "image_pull_failure_count": len(image_pulls),
        "total_incidents": len(all_incidents),
        "deployment_correlations": len(correlations),
        "runbook_count": len(runbooks),
        "crashloops": crashloops[:50],
        "oomkilled": oomkilled[:50],
        "evictions": evictions[:50],
        "image_pull_failures": image_pulls[:50],
        "correlations": correlations[:50],
        "event_patterns": event_patterns,
        "runbooks": runbooks[:30],
    }

    with _lock:
        _last_analysis = analysis

    log.info(
        "incident_runbook: analysis complete — %d incidents (%d crashloop, %d oom, "
        "%d eviction, %d imgpull), %d correlations, %d runbooks",
        len(all_incidents),
        len(crashloops),
        len(oomkilled),
        len(evictions),
        len(image_pulls),
        len(correlations),
        len(runbooks),
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "total_pods": a["total_pods"],
        "total_incidents": a["total_incidents"],
        "crashloop_count": a["crashloop_count"],
        "oomkilled_count": a["oomkilled_count"],
        "eviction_count": a["eviction_count"],
        "image_pull_failure_count": a["image_pull_failure_count"],
        "deployment_correlations": a["deployment_correlations"],
        "runbook_count": a["runbook_count"],
        "event_pattern_count": len(a.get("event_patterns", [])),
    }


def get_runbooks() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("runbooks", [])


def get_correlations() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("correlations", [])


def get_runbook_for_pod(namespace: str, pod: str) -> Optional[Dict]:
    """Get runbook for a specific pod."""
    if not _last_analysis:
        return None
    for rb in _last_analysis.get("runbooks", []):
        if rb.get("namespace") == namespace and rb.get("pod") == pod:
            return rb
    return None


# LLMSummary


def build_llm_summary() -> str:
    """Build LLM-injectable incident and runbook narrative."""
    a = _last_analysis
    if not a:
        return "INCIDENT RUNBOOK: No analysis data available. Run an incident analysis first."

    lines = [
        f"INCIDENT CORRELATION & RUNBOOK ANALYSIS — {a['ts'][:16]}",
        "",
        "SUMMARY:",
        f"  Total pods: {a['total_pods']}",
        f"  Total incidents: {a['total_incidents']}",
        f"  CrashLoopBackOff: {a['crashloop_count']}",
        f"  OOMKilled: {a['oomkilled_count']}",
        f"  Evictions: {a['eviction_count']}",
        f"  Image pull failures: {a['image_pull_failure_count']}",
        f"  Deployment correlations: {a['deployment_correlations']}",
        f"  Auto-generated runbooks: {a['runbook_count']}",
    ]

    # OOMKilled detail
    oom = a.get("oomkilled", [])
    if oom:
        lines.append(f"\nOOMKILLED PODS ({len(oom)}):")
        for o in oom[:10]:
            lines.append(
                f"  {o['namespace']}/{o['pod']} container='{o['container']}' "
                f"restarts={o['restart_count']} "
                f"limit={o.get('memory_limit', 'none')} request={o.get('memory_request', 'none')}"
            )

    # CrashLoops
    cl = a.get("crashloops", [])
    if cl:
        lines.append(f"\nCRASHLOOPBACKOFF PODS ({len(cl)}):")
        for c in cl[:10]:
            lines.append(
                f"  {c['namespace']}/{c['pod']} restarts={c['restart_count']} "
                f"exit_code={c.get('exit_code', 0)} reason={c.get('reason', '')}"
            )

    # Deployment correlations
    corr = a.get("correlations", [])
    if corr:
        lines.append(f"\nDEPLOYMENT CORRELATIONS ({len(corr)}):")
        for c in corr[:10]:
            inc = c["incident"]
            dep = c["deployment"]
            lines.append(
                f"  {inc['namespace']}/{inc['pod']} ({inc['pattern']}) ← "
                f"deployment/{dep['name']} rev={dep['revision']} image={dep['image']}"
            )
            lines.append(f"    Likely cause: {c['likely_cause']}")

    # Top event patterns
    ep = a.get("event_patterns", [])
    if ep:
        lines.append(f"\nRECURRING EVENT PATTERNS ({len(ep)}):")
        for e in ep[:10]:
            lines.append(
                f"  [{e['severity'].upper()}] {e['reason']} in {e['namespace']}: "
                f"{e['event_count']} events, {e['pod_count']} pods"
            )

    # Runbooks (abbreviated)
    rbs = a.get("runbooks", [])
    if rbs:
        lines.append(f"\nAUTO-GENERATED RUNBOOKS ({len(rbs)}):")
        for rb in rbs[:8]:
            lines.append(f"  [{rb['severity'].upper()}] {rb['title']}")
            lines.append(f"    {rb['summary'][:200]}")
            if rb.get("kubectl_commands"):
                # Show the main patch command
                for cmd in rb["kubectl_commands"]:
                    if "patch" in cmd or "rollout undo" in cmd:
                        lines.append(f"    → {cmd}")
                        break

    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
