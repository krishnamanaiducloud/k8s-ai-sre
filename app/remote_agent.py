"""
Remote Agent Collector — Lightweight collector deployed on each remote cluster.

Runs as a standalone pod (or DaemonSet) inside the target cluster.
Collects signals locally via kubectl (in-cluster ServiceAccount) and
pushes them to the central AI SRE agent over HTTPS.

Architecture:
    [Remote Cluster A]                     [Central Agent]
    ┌┐                     ┌┐
    │ remote_agent.py│── POST /signals ──→ │ api.py (receiver)  │
    │  (in-cluster)  │── POST /heartbeat → │ multi_cluster.py   │
    └┘                     │ correlation_engine  │
                                           └┘

Usage:
    # Set env vars and run
    export CENTRAL_AGENT_URL=http://central-agent.example.com:8000
    export AGENT_TOKEN=<token-from-central>
    export CLUSTER_NAME=prod-us-east-1
    export CLUSTER_REGION=us-east-1
    export CLUSTER_TENANT=platform-team
    export COLLECT_INTERVAL=60
    python remote_agent.py

    # Or deploy as a Kubernetes Deployment (see k8s-remote-agent.yaml)
"""

import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Configuration

CENTRAL_AGENT_URL = os.environ.get("CENTRAL_AGENT_URL", "http://localhost:8000")
AGENT_TOKEN = os.environ.get("AGENT_TOKEN", "")
CLUSTER_NAME = os.environ.get("CLUSTER_NAME", "")
CLUSTER_CONTEXT = os.environ.get("CLUSTER_CONTEXT", "")
CLUSTER_TENANT = os.environ.get("CLUSTER_TENANT", "")
CLUSTER_ENVIRONMENT = os.environ.get("CLUSTER_ENVIRONMENT", "")
CLUSTER_REGION = os.environ.get("CLUSTER_REGION", "")
COLLECT_INTERVAL = int(os.environ.get("COLLECT_INTERVAL", "60"))
HEARTBEAT_INTERVAL = int(os.environ.get("HEARTBEAT_INTERVAL", "30"))
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("remote-agent")

AGENT_ID = os.environ.get("AGENT_ID", str(uuid.uuid4())[:12])
AGENT_VERSION = os.environ.get("REMOTE_AGENT_VERSION", "1.0.0")

# HTTPClient

try:
    import requests

    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

try:
    import urllib.request
    import urllib.error
except ImportError:
    pass


def _post(path: str, payload: Dict, timeout: int = 30) -> Optional[Dict]:
    """POST JSON to the central agent."""
    url = f"{CENTRAL_AGENT_URL.rstrip('/')}{path}"
    headers = {"Content-Type": "application/json"}
    if AGENT_TOKEN:
        headers["Authorization"] = f"Bearer {AGENT_TOKEN}"

    body = json.dumps(payload).encode("utf-8")

    if _HAS_REQUESTS:
        try:
            r = requests.post(url, json=payload, headers=headers, timeout=timeout)
            r.raise_for_status()
            return r.json()
        except Exception as e:
            log.warning("POST %s failed: %s", path, e)
            return None
    else:
        # Fallback to urllib (no external deps)
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            log.warning("POST %s failed: %s", path, e)
            return None


# kubectlhelpers


def _kubectl_json(args: List[str], timeout: int = 10) -> Optional[Dict]:
    """Run kubectl and return parsed JSON."""
    ctx_args = ["--context", CLUSTER_CONTEXT] if CLUSTER_CONTEXT else []
    try:
        r = subprocess.run(
            ["kubectl"] + args + ctx_args,
            capture_output=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if r.returncode == 0 and r.stdout.strip():
            return json.loads(r.stdout)
    except Exception as e:
        log.debug("kubectl %s failed: %s", " ".join(args[:3]), e)
    return None


def _kubectl_text(args: List[str], timeout: int = 10) -> str:
    """Run kubectl and return raw stdout text."""
    ctx_args = ["--context", CLUSTER_CONTEXT] if CLUSTER_CONTEXT else []
    try:
        r = subprocess.run(
            ["kubectl"] + args + ctx_args,
            capture_output=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if r.returncode == 0:
            return r.stdout or ""
    except Exception:
        pass
    return ""


# SignalCollectors


def collect_cluster_health() -> Dict:
    """Collect full cluster health snapshot."""
    now = datetime.now(timezone.utc).isoformat()
    health: Dict[str, Any] = {
        "agent_id": AGENT_ID,
        "cluster_name": CLUSTER_NAME,
        "cluster_context": CLUSTER_CONTEXT,
        "tenant": CLUSTER_TENANT,
        "environment": CLUSTER_ENVIRONMENT,
        "region": CLUSTER_REGION,
        "collected_at": now,
        "nodes": [],
        "pods_summary": {},
        "events": [],
        "signals": [],
        "hpa": [],
        "pvcs": [],
        "jobs": [],
        "ingresses": [],
        "endpoints_health": [],
        "resource_quotas": [],
        "node_resources": [],
        "certificates": [],
    }

    # Nodes
    data = _kubectl_json(["get", "nodes", "-o", "json"])
    if not data:
        log.warning("Cannot reach cluster — kubectl get nodes failed")
        health["reachable"] = False
        return health
    health["reachable"] = True

    for node in data.get("items", []):
        name = node.get("metadata", {}).get("name", "")
        conditions = {}
        for cond in node.get("status", {}).get("conditions", []):
            conditions[cond.get("type", "")] = cond.get("status", "")
        alloc = node.get("status", {}).get("allocatable", {})
        health["nodes"].append(
            {
                "name": name,
                "conditions": conditions,
                "allocatable_cpu": alloc.get("cpu", ""),
                "allocatable_memory": alloc.get("memory", ""),
                "allocatable_pods": alloc.get("pods", ""),
            }
        )

        # Node-level signals
        if conditions.get("Ready") != "True":
            health["signals"].append(
                {
                    "signal_type": "k8s_event",
                    "entity_type": "node",
                    "entity_name": name,
                    "namespace": "",
                    "severity": "CRITICAL",
                    "description": f"Node {name} NotReady",
                    "timestamp": now,
                    "node": name,
                }
            )
        for ctype in ("MemoryPressure", "DiskPressure", "PIDPressure"):
            if conditions.get(ctype) == "True":
                health["signals"].append(
                    {
                        "signal_type": "k8s_event",
                        "entity_type": "node",
                        "entity_name": name,
                        "namespace": "",
                        "severity": "HIGH",
                        "description": f"Node {name} {ctype}",
                        "timestamp": now,
                        "node": name,
                    }
                )

    # Noderesource usage (kubectl top)
    top_output = _kubectl_text(["top", "nodes", "--no-headers"])
    for line in top_output.strip().splitlines():
        parts = line.split()
        if len(parts) >= 5:
            name = parts[0]
            cpu_pct = parts[2].replace("%", "")
            mem_pct = parts[4].replace("%", "")
            try:
                cpu_val, mem_val = int(cpu_pct), int(mem_pct)
            except ValueError:
                continue
            health["node_resources"].append(
                {
                    "name": name,
                    "cpu_pct": cpu_val,
                    "mem_pct": mem_val,
                }
            )
            if cpu_val >= 90:
                health["signals"].append(
                    {
                        "signal_type": "node_resource",
                        "entity_type": "node",
                        "entity_name": name,
                        "namespace": "",
                        "severity": "CRITICAL",
                        "description": f"Node {name} CPU saturated: {cpu_val}%",
                        "timestamp": now,
                        "node": name,
                        "raw_data": {"cpu_pct": cpu_val, "mem_pct": mem_val},
                    }
                )
            if mem_val >= 90:
                health["signals"].append(
                    {
                        "signal_type": "node_resource",
                        "entity_type": "node",
                        "entity_name": name,
                        "namespace": "",
                        "severity": "CRITICAL",
                        "description": f"Node {name} memory saturated: {mem_val}%",
                        "timestamp": now,
                        "node": name,
                        "raw_data": {"cpu_pct": cpu_val, "mem_pct": mem_val},
                    }
                )

    # Pods
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    pod_total = pod_running = pod_failed = crashloops = oomkilled = 0
    if data:
        for pod in data.get("items", []):
            pod_total += 1
            meta = pod.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            phase = pod.get("status", {}).get("phase", "")
            node = pod.get("spec", {}).get("nodeName", "")

            if phase == "Running":
                pod_running += 1
            elif phase == "Failed":
                pod_failed += 1

            if phase == "Pending":
                health["signals"].append(
                    {
                        "signal_type": "k8s_event",
                        "entity_type": "pod",
                        "entity_name": name,
                        "namespace": ns,
                        "severity": "HIGH",
                        "description": f"Pod {ns}/{name} stuck in Pending",
                        "timestamp": now,
                        "node": node,
                    }
                )

            for cs in pod.get("status", {}).get("containerStatuses", []):
                waiting = cs.get("state", {}).get("waiting", {})
                reason = waiting.get("reason", "")

                if reason == "CrashLoopBackOff":
                    crashloops += 1
                    health["signals"].append(
                        {
                            "signal_type": "k8s_event",
                            "entity_type": "pod",
                            "entity_name": name,
                            "namespace": ns,
                            "severity": "HIGH",
                            "description": f"CrashLoopBackOff: {ns}/{name} (restarts={cs.get('restartCount', 0)})",
                            "timestamp": now,
                            "node": node,
                        }
                    )
                elif reason in ("ImagePullBackOff", "ErrImagePull"):
                    health["signals"].append(
                        {
                            "signal_type": "k8s_event",
                            "entity_type": "pod",
                            "entity_name": name,
                            "namespace": ns,
                            "severity": "HIGH",
                            "description": f"ImagePull failure: {ns}/{name} — {waiting.get('message', '')[:100]}",
                            "timestamp": now,
                            "node": node,
                        }
                    )

                # OOMKilled check
                for st in [cs.get("state", {}), cs.get("lastState", {})]:
                    term = st.get("terminated", {})
                    if term.get("reason") == "OOMKilled" or term.get("exitCode") == 137:
                        oomkilled += 1
                        health["signals"].append(
                            {
                                "signal_type": "k8s_event",
                                "entity_type": "pod",
                                "entity_name": name,
                                "namespace": ns,
                                "severity": "CRITICAL",
                                "description": f"OOMKilled: {ns}/{name}",
                                "timestamp": now,
                                "node": node,
                            }
                        )
                        break

    health["pods_summary"] = {
        "total": pod_total,
        "running": pod_running,
        "failed": pod_failed,
        "crashloops": crashloops,
        "oomkilled": oomkilled,
    }

    # Events(warnings)
    data = _kubectl_json(
        ["get", "events", "-A", "--field-selector", "type!=Normal", "--sort-by=.lastTimestamp", "-o", "json"]
    )
    if data:
        for ev in data.get("items", [])[-50:]:
            meta = ev.get("metadata", {})
            ns = meta.get("namespace", "")
            involved = ev.get("involvedObject", {})
            reason = ev.get("reason", "")
            message = ev.get("message", "")
            ts = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
            health["events"].append(
                {
                    "namespace": ns,
                    "reason": reason,
                    "message": message[:200],
                    "object_kind": involved.get("kind", ""),
                    "object_name": involved.get("name", ""),
                    "timestamp": ts,
                    "count": ev.get("count", 1),
                }
            )

    # HPAs
    data = _kubectl_json(["get", "hpa", "-A", "-o", "json"])
    if data:
        for hpa in data.get("items", []):
            meta = hpa.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            status = hpa.get("status", {})
            spec = hpa.get("spec", {})
            current = status.get("currentReplicas", 0)
            max_rep = spec.get("maxReplicas", 0)
            health["hpa"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "current": current,
                    "desired": status.get("desiredReplicas", 0),
                    "min": spec.get("minReplicas", 0),
                    "max": max_rep,
                    "target": spec.get("scaleTargetRef", {}).get("name", ""),
                }
            )
            if max_rep > 0 and current >= max_rep:
                health["signals"].append(
                    {
                        "signal_type": "metric_anomaly",
                        "entity_type": "hpa",
                        "entity_name": name,
                        "namespace": ns,
                        "severity": "HIGH",
                        "description": f"HPA {name} at max replicas ({max_rep})",
                        "timestamp": now,
                    }
                )

    # PVCs
    data = _kubectl_json(["get", "pvc", "-A", "-o", "json"])
    if data:
        for pvc in data.get("items", []):
            meta = pvc.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            phase = pvc.get("status", {}).get("phase", "")
            health["pvcs"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "phase": phase,
                    "storage_class": pvc.get("spec", {}).get("storageClassName", ""),
                    "capacity": pvc.get("status", {}).get("capacity", {}).get("storage", ""),
                }
            )
            if phase in ("Pending", "Lost"):
                sev = "CRITICAL" if phase == "Lost" else "HIGH"
                health["signals"].append(
                    {
                        "signal_type": "k8s_event",
                        "entity_type": "pvc",
                        "entity_name": name,
                        "namespace": ns,
                        "severity": sev,
                        "description": f"PVC {name} in {phase} state",
                        "timestamp": now,
                    }
                )

    # Endpointshealth
    data = _kubectl_json(["get", "endpoints", "-A", "-o", "json"])
    if data:
        for ep in data.get("items", []):
            meta = ep.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            if ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            subsets = ep.get("subsets", [])
            ready = sum(len(s.get("addresses", [])) for s in subsets)
            not_ready = sum(len(s.get("notReadyAddresses", [])) for s in subsets)
            health["endpoints_health"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "ready": ready,
                    "not_ready": not_ready,
                }
            )
            if ready == 0 and not_ready == 0:
                health["signals"].append(
                    {
                        "signal_type": "network_error",
                        "entity_type": "service",
                        "entity_name": name,
                        "namespace": ns,
                        "severity": "HIGH",
                        "description": f"Service {ns}/{name} has no endpoints — traffic blackholed",
                        "timestamp": now,
                    }
                )

    # ResourceQuotas
    data = _kubectl_json(["get", "resourcequota", "-A", "-o", "json"])
    if data:
        for rq in data.get("items", []):
            meta = rq.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            hard = rq.get("status", {}).get("hard", {})
            used = rq.get("status", {}).get("used", {})
            health["resource_quotas"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "hard": hard,
                    "used": used,
                }
            )

    # Jobs
    data = _kubectl_json(["get", "jobs", "-A", "-o", "json"])
    if data:
        for job in data.get("items", []):
            meta = job.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            status = job.get("status", {})
            for cond in status.get("conditions", []):
                if cond.get("type") == "Failed" and cond.get("status") == "True":
                    health["signals"].append(
                        {
                            "signal_type": "job_failure",
                            "entity_type": "job",
                            "entity_name": name,
                            "namespace": ns,
                            "severity": "HIGH",
                            "description": f"Job {name} failed: {cond.get('reason', '')}",
                            "timestamp": now,
                        }
                    )

    # Ingresses
    data = _kubectl_json(["get", "ingress", "-A", "-o", "json"])
    if data:
        for ing in data.get("items", []):
            meta = ing.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            spec = ing.get("spec", {})
            status = ing.get("status", {})
            lb = status.get("loadBalancer", {}).get("ingress", [])
            health["ingresses"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "class": spec.get("ingressClassName", ""),
                    "has_lb": len(lb) > 0,
                    "tls_hosts": [t.get("hosts", []) for t in spec.get("tls", [])],
                }
            )

    # Certificates(cert-manager)
    data = _kubectl_json(["get", "certificates.cert-manager.io", "-A", "-o", "json"])
    if data:
        for cert in data.get("items", []):
            meta = cert.get("metadata", {})
            ns, name = meta.get("namespace", ""), meta.get("name", "")
            cert_status = cert.get("status", {})
            not_after = cert_status.get("notAfter", "")
            ready = any(
                c.get("type") == "Ready" and c.get("status") == "True" for c in cert_status.get("conditions", [])
            )
            health["certificates"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "ready": ready,
                    "not_after": not_after,
                }
            )
            if not_after:
                try:
                    exp = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                    days = (exp - datetime.now(timezone.utc)).days
                    if days < 0:
                        health["signals"].append(
                            {
                                "signal_type": "cert_expiry",
                                "entity_type": "certificate",
                                "entity_name": name,
                                "namespace": ns,
                                "severity": "CRITICAL",
                                "description": f"Certificate {ns}/{name} EXPIRED {abs(days)} days ago",
                                "timestamp": now,
                            }
                        )
                    elif days <= 7:
                        health["signals"].append(
                            {
                                "signal_type": "cert_expiry",
                                "entity_type": "certificate",
                                "entity_name": name,
                                "namespace": ns,
                                "severity": "HIGH",
                                "description": f"Certificate {ns}/{name} expires in {days} days",
                                "timestamp": now,
                            }
                        )
                except (ValueError, TypeError):
                    pass

    health["signal_count"] = len(health["signals"])
    log.info(
        "Collected %d signals, %d nodes, %d pods from %s",
        health["signal_count"],
        len(health["nodes"]),
        pod_total,
        CLUSTER_NAME,
    )
    return health


# Pushto Central Agent


def push_signals(health: Dict) -> bool:
    """Push collected signals to the central agent."""
    result = _post("/api/remote-agent/push-signals", health)
    if result and not result.get("error"):
        log.info("Pushed %d signals to central agent", health.get("signal_count", 0))
        return True
    log.warning("Failed to push signals to central agent")
    return False


def send_heartbeat() -> bool:
    """Send heartbeat to central agent."""
    payload = {
        "agent_id": AGENT_ID,
        "cluster_name": CLUSTER_NAME,
        "cluster_context": CLUSTER_CONTEXT,
        "tenant": CLUSTER_TENANT,
        "environment": CLUSTER_ENVIRONMENT,
        "region": CLUSTER_REGION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": AGENT_VERSION,
    }
    result = _post("/api/remote-agent/heartbeat", payload)
    if result and not result.get("error"):
        return True
    return False


def register_agent() -> bool:
    """Register this agent with the central agent."""
    payload = {
        "agent_id": AGENT_ID,
        "cluster_name": CLUSTER_NAME,
        "cluster_context": CLUSTER_CONTEXT,
        "tenant": CLUSTER_TENANT,
        "environment": CLUSTER_ENVIRONMENT,
        "region": CLUSTER_REGION,
        "api_server": os.environ.get("KUBERNETES_SERVICE_HOST", ""),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": AGENT_VERSION,
        "collect_interval": COLLECT_INTERVAL,
    }
    result = _post("/api/remote-agent/register", payload)
    if result and not result.get("error"):
        log.info("Agent registered successfully: %s", AGENT_ID)
        return True
    log.warning("Agent registration failed")
    return False


# MainLoop


def _progress(worker: str, delivered: bool) -> None:
    # Preserve standalone, single-file operation outside the container.
    if os.environ.get("REMOTE_HEALTH_DIR"):
        from remote_health import record

        record(worker, delivered)


def _heartbeat_loop():
    """Background thread for heartbeats."""
    while True:
        delivered = False
        try:
            delivered = send_heartbeat()
        except Exception as e:
            log.warning("Heartbeat error: %s", e)
        _progress("heartbeat", delivered)
        time.sleep(HEARTBEAT_INTERVAL)


def _collect_loop():
    """Main collection loop."""
    while True:
        delivered = False
        try:
            health = collect_cluster_health()
            if health.get("reachable"):
                delivered = push_signals(health)
            else:
                log.warning("Cluster not reachable — skipping push")
        except Exception as e:
            log.error("Collection error: %s", e)
        _progress("collection", delivered)
        time.sleep(COLLECT_INTERVAL)


def main():
    """Entry point for standalone remote agent."""
    if not CLUSTER_NAME:
        log.error("CLUSTER_NAME env var is required")
        sys.exit(1)
    if not CENTRAL_AGENT_URL:
        log.error("CENTRAL_AGENT_URL env var is required")
        sys.exit(1)

    if min(HEARTBEAT_INTERVAL, COLLECT_INTERVAL) <= 0:
        log.error("HEARTBEAT_INTERVAL and COLLECT_INTERVAL must be positive")
        sys.exit(1)

    _progress("heartbeat", False)
    _progress("collection", False)
    log.info("=" * 60)
    log.info("AI SRE Remote Agent v%s", AGENT_VERSION)
    log.info("  Agent ID:     %s", AGENT_ID)
    log.info("  Cluster:      %s", CLUSTER_NAME)
    log.info("  Tenant:       %s", CLUSTER_TENANT or "(none)")
    log.info("  Central URL:  %s", CENTRAL_AGENT_URL)
    log.info("  Interval:     %ds collect, %ds heartbeat", COLLECT_INTERVAL, HEARTBEAT_INTERVAL)
    log.info("=" * 60)

    # Register with central agent
    register_agent()

    # Start heartbeat thread
    hb_thread = threading.Thread(target=_heartbeat_loop, daemon=True)
    hb_thread.start()

    # Start collection loop (blocks)
    _collect_loop()


if __name__ == "__main__":
    main()
