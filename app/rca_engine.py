"""
Deterministic RCA Engine - Pattern-based root cause analysis
Extracts exact RCA from pod status, events, and logs without inference.
"""

import re
from typing import Dict, List, Optional

# Re-exported so historical callers `from rca_engine import correlate_trace_to_pod`
# keep working; canonical definition lives in rca_correlator to avoid drift.
from rca_correlator import correlate_trace_to_pod  # noqa: F401


def derive_rca(pod_data: Dict) -> str:
    """Extract deterministic RCA from pod status, events, and logs."""
    if not pod_data:
        return "Unknown"

    status = pod_data.get("status", "").lower()
    reason = pod_data.get("reason", "").lower()
    message = pod_data.get("message", "").lower()
    logs = pod_data.get("logs", "").lower()
    events = pod_data.get("events", "").lower()

    # Priority 1: Explicit failure states
    if "oomkilled" in reason or "oom kill" in events:
        return "OOMKilled - memory exhaustion"

    if "imagepullbackoff" in status or "errimagepull" in reason:
        return "ImagePull failure - registry or image issue"

    if "crashloopbackoff" in status:
        # Check for specific crash patterns
        if "connection refused" in logs:
            return "Application crash - dependency connection failure"
        if "timeout" in logs:
            return "Application crash - operation timeout"
        if "exit code" in logs:
            # Extract exit code for more precision
            exit_codes = re.findall(r"exit code (\d+)", logs)
            if exit_codes:
                code = exit_codes[0]
                if code == "137":
                    return "Application crash - SIGKILL (likely OOM)"
                elif code == "1":
                    return "Application crash - general error"
                elif code == "125":
                    return "Application crash - container failed to start"
        return "Application crash - container error"

    # Priority 2: Scheduling issues
    if "pending" in status:
        if "unschedulable" in reason:
            return "Unschedulable - resource constraints"
        if "containercreating" in status:
            if "image" in message or "pull" in message:
                return "ContainerCreating - image pull issue"
            if "volume" in message:
                return "ContainerCreating - volume mount issue"
        return "Pending - scheduling or resource issue"

    # Priority 3: Volume issues
    if "failedmount" in reason or "unable to attach" in message or "unable to mount" in events:
        if "permission denied" in events:
            return "Volume mount failure - permission denied"
        if "timeout" in events:
            return "Volume mount failure - timeout"
        if "no space" in events:
            return "Volume mount failure - insufficient space"
        return "Volume mount failure - storage issue"

    # Priority 4: Network issues
    if "network" in message or "connection" in logs:
        if "connection refused" in logs:
            return "Network connectivity - connection refused"
        if "timeout" in logs:
            return "Network connectivity - timeout"
        if "dns" in logs:
            return "Network connectivity - DNS resolution"
        return "Network connectivity issue"

    # Priority 5: Probe failures
    if "liveness probe failed" in events or "readiness probe failed" in events:
        return "Health check failure - probe misconfiguration"

    # Priority 6: Certificate issues
    if "certificate" in events or "tls" in events or "ssl" in events:
        if "expired" in events:
            return "Certificate failure - expired certificate"
        if "unknown ca" in events:
            return "Certificate failure - unknown certificate authority"
        return "Certificate failure - TLS/SSL issue"

    # Priority 7: Resource constraints
    if "resource" in message or "limit" in events:
        if "cpu" in events:
            return "Resource constraint - CPU limit"
        if "memory" in events:
            return "Resource constraint - memory limit"
        return "Resource constraint - resource limit"

    # Priority 8: Security issues
    if "forbidden" in reason or "unauthorized" in events:
        return "Security issue - RBAC/permission denied"

    # Default case
    if "error" in reason or "error" in status:
        return "Generic error - needs investigation"

    if "running" in status and not reason:
        return "Running - no failure detected"

    return "Unknown - insufficient data"


def extract_log_patterns(logs: str) -> List[str]:
    """Extract structured error patterns from logs."""
    if not logs:
        return []

    patterns = []
    logs_lower = logs.lower()

    # Memory patterns
    if "out of memory" in logs_lower or "oom" in logs_lower:
        patterns.append("OOMKilled")

    # Network patterns
    if "connection refused" in logs_lower:
        patterns.append("connection_refused")
    if "timeout" in logs_lower:
        patterns.append("timeout")
    if "dns" in logs_lower:
        patterns.append("dns_issue")

    # Application patterns
    if "panic" in logs_lower:
        patterns.append("application_panic")
    if "fatal" in logs_lower:
        patterns.append("fatal_error")
    if "exception" in logs_lower:
        patterns.append("exception")

    # Database patterns
    if "database" in logs_lower and ("connection" in logs_lower or "failed" in logs_lower):
        patterns.append("database_connection")

    # HTTP patterns
    if "5" in logs_lower and ("00" in logs_lower or "02" in logs_lower or "03" in logs_lower):
        patterns.append("http_server_error")

    # Filesystem patterns
    if "no space left" in logs_lower or "disk full" in logs_lower:
        patterns.append("disk_full")
    if "permission denied" in logs_lower:
        patterns.append("permission_denied")

    return patterns


def extract_event_patterns(events: str) -> List[str]:
    """Extract structured patterns from kubectl events."""
    if not events:
        return []

    patterns = []
    events_lower = events.lower()

    # Kubernetes event patterns
    if "pulling image" in events_lower:
        patterns.append("image_pulling")
    if "failed to pull image" in events_lower:
        patterns.append("image_pull_failed")
    if "killing" in events_lower and "oom" in events_lower:
        patterns.append("oom_killing")
    if "back-off" in events_lower:
        patterns.append("restart_backoff")
    if "failedmount" in events_lower:
        patterns.append("volume_mount_failed")
    if "unschedulable" in events_lower:
        patterns.append("unschedulable")
    if "node" in events_lower and ("notready" in events_lower or "failed" in events_lower):
        patterns.append("node_issue")

    return patterns


def calculate_rca_confidence(pod_data: Dict) -> float:
    """Calculate confidence score for deterministic RCA."""
    if not pod_data:
        return 0.0

    rca = derive_rca(pod_data)

    # High confidence patterns
    if "OOMKilled" in rca:
        return 0.95
    if "ImagePull" in rca:
        return 0.90
    if "Unschedulable" in rca:
        return 0.85

    # Medium confidence patterns
    if "Application crash" in rca:
        return 0.75
    if "Volume mount" in rca:
        return 0.70
    if "Network" in rca:
        return 0.65

    # Low confidence patterns
    if "Generic error" in rca:
        return 0.40
    if "Unknown" in rca:
        return 0.10

    return 0.50


def build_rca_summary(failing_pods: List[Dict]) -> List[Dict]:
    """Build comprehensive RCA summary for all failing pods."""
    rca_summary = []

    for pod in failing_pods:
        # Extract patterns from logs and events
        log_patterns = extract_log_patterns(pod.get("logs", ""))
        event_patterns = extract_event_patterns(pod.get("events", ""))

        # Build enriched pod data for RCA
        enriched_pod = {
            "pod": pod.get("pod", "unknown"),
            "namespace": pod.get("namespace", "unknown"),
            "status": pod.get("status", "unknown"),
            "reason": pod.get("reason", ""),
            "restarts": pod.get("restarts", 0),
            "age": pod.get("age", ""),
            "deterministic_rca": derive_rca(pod),
            "rca_confidence": calculate_rca_confidence(pod),
            "log_patterns": log_patterns,
            "event_patterns": event_patterns,
        }

        rca_summary.append(enriched_pod)

    return rca_summary


def enrich_with_metrics(rca_summary: List[Dict], metrics: Dict) -> List[Dict]:
    """Enrich RCA summary with Prometheus metrics correlation."""
    if not rca_summary or not metrics:
        return rca_summary

    for pod in rca_summary:
        pod_name = pod["pod"]
        namespace = pod["namespace"]

        # Find pod-specific metrics
        pod_metrics = find_pod_metrics(metrics, pod_name, namespace)

        # Add metrics to pod data
        pod["cpu_usage"] = pod_metrics.get("cpu_usage")
        pod["memory_usage"] = pod_metrics.get("memory_usage")
        pod["disk_usage"] = pod_metrics.get("disk_usage")
        pod["network_errors"] = pod_metrics.get("network_errors")

        # Validate RCA with metrics
        rca = pod["deterministic_rca"]
        if "OOMKilled" in rca and pod["memory_usage"]:
            if pod["memory_usage"] > 90:
                pod["rca_validation"] = "Memory spike confirmed"
                pod["rca_confidence"] = min(0.98, pod["rca_confidence"] + 0.1)
            elif pod["memory_usage"] > 80:
                pod["rca_validation"] = "Memory pressure detected"
                pod["rca_confidence"] = min(0.95, pod["rca_confidence"] + 0.05)

        if "CPU" in rca and pod["cpu_usage"]:
            if pod["cpu_usage"] > 90:
                pod["rca_validation"] = "CPU spike confirmed"
                pod["rca_confidence"] = min(0.98, pod["rca_confidence"] + 0.1)

        if "Network" in rca and pod["network_errors"]:
            if pod["network_errors"] > 10:
                pod["rca_validation"] = "Network errors confirmed"
                pod["rca_confidence"] = min(0.95, pod["rca_confidence"] + 0.05)

    return rca_summary


def find_pod_metrics(metrics: Dict, pod_name: str, namespace: str) -> Dict:
    """Find metrics for specific pod."""
    pod_metrics = {}

    # Look for pod metrics in various metric collections
    pod_cpu = metrics.get("pod_cpu_percent", {})
    pod_memory = metrics.get("pod_memory_percent", {})

    # Try exact match first
    key = f"{namespace}/{pod_name}"
    if key in pod_cpu:
        pod_metrics["cpu_usage"] = pod_cpu[key]
    if key in pod_memory:
        pod_metrics["memory_usage"] = pod_memory[key]

    # Try pod name only (namespace might be missing)
    if pod_name in pod_cpu:
        pod_metrics["cpu_usage"] = pod_cpu[pod_name]
    if pod_name in pod_memory:
        pod_metrics["memory_usage"] = pod_memory[pod_name]

    # Network errors
    network_errors = metrics.get("pod_network_errors", {})
    if key in network_errors:
        pod_metrics["network_errors"] = network_errors[key]
    elif pod_name in network_errors:
        pod_metrics["network_errors"] = network_errors[pod_name]

    return pod_metrics


def detect_timeline_spike(timeline: List[float], window_size: int = 5, threshold: float = 2.0) -> Dict:
    """Detect spikes in timeline data."""
    if len(timeline) < window_size:
        return {"spike_detected": False, "reason": "Insufficient data"}

    # Calculate rolling average
    spikes = []
    for i in range(window_size, len(timeline)):
        window = timeline[i - window_size : i]
        current = timeline[i]
        avg = sum(window) / len(window)

        if current > avg * threshold:
            spikes.append({"timestamp_index": i, "value": current, "average": avg, "spike_factor": current / avg})

    if spikes:
        return {
            "spike_detected": True,
            "spike_count": len(spikes),
            "max_spike": max(spikes, key=lambda x: x["spike_factor"]),
            "spikes": spikes[-3:],  # Last 3 spikes
        }

    return {"spike_detected": False}


def detect_deployment_regression(deployment_history: Dict) -> Dict:
    """Detect if this is a first deployment vs regression."""
    if not deployment_history:
        return {"type": "unknown", "reason": "No deployment history"}

    revisions = deployment_history.get("revisions", [])
    if not revisions:
        return {"type": "unknown", "reason": "No revision data"}

    # Check if only one revision
    if len(revisions) <= 1:
        return {"type": "first_deployment", "reason": "Only one revision found", "revision_count": len(revisions)}

    # Check for recent rollout
    recent_rollout = deployment_history.get("recent_rollout", {})
    if recent_rollout.get("status") == "failed":
        return {
            "type": "deployment_failure",
            "reason": "Recent rollout failed",
            "revision_count": len(revisions),
            "failed_revision": recent_rollout.get("revision"),
        }

    # Check if previous was successful
    previous_successful = any(r.get("status") == "successful" for r in revisions[:-1])
    current_failing = any(r.get("status") == "failed" for r in revisions[-1:])

    if previous_successful and current_failing:
        return {
            "type": "regression",
            "reason": "Previous deployment successful, current failing",
            "revision_count": len(revisions),
            "last_successful": next((r for r in reversed(revisions[:-1]) if r.get("status") == "successful"), None),
        }

    return {
        "type": "ongoing_issue",
        "reason": "Issue persists across multiple deployments",
        "revision_count": len(revisions),
    }


def correlate_rcas(rca_summary: List[Dict]) -> Dict:
    """Correlate RCAs across pods to identify cluster-wide issues."""
    if not rca_summary:
        return {}

    # Count RCA patterns
    rca_counts = {}
    for pod in rca_summary:
        rca = pod["deterministic_rca"]
        rca_counts[rca] = rca_counts.get(rca, 0) + 1

    # Find most common RCA
    most_common = max(rca_counts.items(), key=lambda x: x[1]) if rca_counts else ("Unknown", 0)

    # Check for namespace clustering
    namespace_issues = {}
    for pod in rca_summary:
        ns = pod["namespace"]
        rca = pod["deterministic_rca"]
        if ns not in namespace_issues:
            namespace_issues[ns] = {}
        namespace_issues[ns][rca] = namespace_issues[ns].get(rca, 0) + 1

    # Check for node clustering
    node_issues = {}
    for pod in rca_summary:
        node = pod.get("node", "unknown")
        rca = pod["deterministic_rca"]
        if node not in node_issues:
            node_issues[node] = {}
        node_issues[node][rca] = node_issues[node].get(rca, 0) + 1

    return {
        "most_common_rca": most_common[0],
        "most_common_count": most_common[1],
        "rca_distribution": rca_counts,
        "namespace_correlation": namespace_issues,
        "node_correlation": node_issues,
        "total_failing_pods": len(rca_summary),
        "high_confidence_rcas": len([p for p in rca_summary if p["rca_confidence"] > 0.8]),
        "validated_rcas": len([p for p in rca_summary if p.get("rca_validation")]),
    }


def cross_signal_correlation(rca_summary: List[Dict], metrics: Dict, synthetic_data: Dict, traces: List[Dict]) -> Dict:
    """Correlate signals across logs, events, metrics, synthetic, and traces."""
    correlation = {
        "unified_signals": [],
        "cross_signal_validation": {},
        "dominant_failure_pattern": None,
        "affected_services": set(),
        "timeline_evidence": {},
    }

    # Process each pod for cross-signal validation
    for pod in rca_summary:
        pod_name = pod["pod"]
        namespace = pod["namespace"]
        rca = pod["deterministic_rca"]

        unified_signal = {
            "pod": pod_name,
            "namespace": namespace,
            "rca": rca,
            "confidence": pod["rca_confidence"],
            "signals": {},
        }

        # Add log patterns
        if pod.get("log_patterns"):
            unified_signal["signals"]["logs"] = pod["log_patterns"]

        # Add event patterns
        if pod.get("event_patterns"):
            unified_signal["signals"]["events"] = pod["event_patterns"]

        # Add metrics validation
        if pod.get("rca_validation"):
            unified_signal["signals"]["metrics"] = pod["rca_validation"]

        # Add synthetic failures
        synthetic_failures = synthetic_data.get("failing_probes", [])
        for probe in synthetic_failures:
            if pod_name in probe.get("url", "") or namespace in probe.get("url", ""):
                unified_signal["signals"]["synthetic"] = probe.get("status", "failed")
                correlation["affected_services"].add(probe.get("service", "unknown"))

        # Add trace evidence
        relevant_traces = [t for t in traces if correlate_trace_to_pod(t, pod_name)]
        if relevant_traces:
            unified_signal["signals"]["traces"] = {
                "count": len(relevant_traces),
                "avg_duration": sum(t.get("duration_ms", 0) for t in relevant_traces) / len(relevant_traces),
                "error_count": sum(t.get("error_count", 0) for t in relevant_traces),
            }

        correlation["unified_signals"].append(unified_signal)

    # Identify dominant failure pattern
    signal_counts = {}
    for signal in correlation["unified_signals"]:
        rca = signal["rca"]
        signal_counts[rca] = signal_counts.get(rca, 0) + 1

    if signal_counts:
        correlation["dominant_failure_pattern"] = max(signal_counts.items(), key=lambda x: x[1])

    correlation["affected_services"] = list(correlation["affected_services"])

    return correlation


def derive_remediation_action(pod_rca: Dict) -> Dict:
    """Derive specific remediation action based on deterministic RCA."""
    rca = pod_rca.get("deterministic_rca", "")
    confidence = pod_rca.get("rca_confidence", 0.0)

    # Only suggest actions for high-confidence RCAs
    if confidence < 0.7:
        return {
            "action": "manual_investigation",
            "reason": f"Low confidence ({confidence:.2f}) - requires human review",
            "automation_safe": False,
        }

    # OOMKilled actions
    if "OOMKilled" in rca:
        memory_usage = pod_rca.get("memory_usage", 0)
        if memory_usage and memory_usage > 95:
            return {
                "action": "increase_memory_limit",
                "reason": f"Memory usage at {memory_usage}% - immediate increase required",
                "automation_safe": True,
                "suggested_increase": "50%",
            }
        elif memory_usage and memory_usage > 85:
            return {
                "action": "optimize_memory_usage",
                "reason": f"Memory usage at {memory_usage}% - investigate memory leaks",
                "automation_safe": False,
            }
        return {
            "action": "increase_memory_limit",
            "reason": "OOMKilled detected - memory limit too low",
            "automation_safe": True,
            "suggested_increase": "25%",
        }

    # ImagePull failures
    if "ImagePull" in rca:
        return {
            "action": "check_image_registry",
            "reason": "Image pull failure - registry or image issue",
            "automation_safe": False,
            "manual_steps": ["Verify image exists in registry", "Check image pull secrets", "Validate image tag"],
        }

    # Application crashes
    if "Application crash" in rca:
        if "dependency" in rca:
            return {
                "action": "check_dependencies",
                "reason": "Application crash due to dependency failure",
                "automation_safe": False,
            }
        return {"action": "restart_pod", "reason": "Application crash - restart pod", "automation_safe": True}

    # Volume mount failures
    if "Volume mount" in rca:
        return {
            "action": "check_storage",
            "reason": "Volume mount failure - storage issue",
            "automation_safe": False,
            "manual_steps": ["Check PVC status", "Verify storage class", "Inspect node storage"],
        }

    # Network issues
    if "Network" in rca:
        return {"action": "check_network_policy", "reason": "Network connectivity issue", "automation_safe": False}

    # Resource constraints
    if "Unschedulable" in rca:
        return {
            "action": "check_resources",
            "reason": "Unschedulable - resource constraints",
            "automation_safe": False,
            "manual_steps": ["Check node resources", "Verify resource requests/limits", "Consider adding nodes"],
        }

    # Default
    return {"action": "manual_investigation", "reason": f"Unknown RCA pattern: {rca}", "automation_safe": False}


# correlate_trace_to_pod now lives in rca_correlator (imported at top of this
# file for backward-compat re-export).
