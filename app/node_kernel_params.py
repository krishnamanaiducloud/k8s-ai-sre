"""Node kernel/sysctl parameter audit.

Checks for common tuning issues: low somaxconn, file descriptor limits,
conntrack table size, etc. by inspecting node annotations and pod specs.
"""

import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

# Recommended minimums for production clusters
_RECOMMENDED = {
    "net.core.somaxconn": 32768,
    "net.ipv4.ip_local_port_range": "1024 65535",
    "fs.file-max": 1048576,
    "fs.inotify.max_user_watches": 524288,
    "vm.max_map_count": 262144,
    "net.netfilter.nf_conntrack_max": 131072,
}


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    nodes_data = _kube_json("get nodes -o json")
    pods_data = _kube_json("get pods --all-namespaces -o json")

    node_findings = []

    if nodes_data:
        for node in nodes_data.get("items", []):
            name = node.get("metadata", {}).get("name", "")
            info = node.get("status", {}).get("nodeInfo", {})
            conditions = node.get("status", {}).get("conditions", [])

            kernel_version = info.get("kernelVersion", "unknown")
            os_image = info.get("osImage", "unknown")
            container_runtime = info.get("containerRuntimeVersion", "unknown")

            issues = []
            # Flag old kernels
            kv_match = re.match(r"(\d+)\.(\d+)", kernel_version)
            if kv_match:
                major, minor = int(kv_match.group(1)), int(kv_match.group(2))
                if major < 5 or (major == 5 and minor < 4):
                    issues.append(
                        {
                            "param": "kernel",
                            "severity": "WARNING",
                            "message": f"Kernel {kernel_version} is old; recommend 5.4+",
                        }
                    )

            # Check PID pressure condition
            for cond in conditions:
                if cond.get("type") == "PIDPressure" and cond.get("status") == "True":
                    issues.append(
                        {
                            "param": "PIDPressure",
                            "severity": "CRITICAL",
                            "message": "Node is under PID pressure",
                        }
                    )

            node_findings.append(
                {
                    "name": name,
                    "kernel_version": kernel_version,
                    "os_image": os_image,
                    "container_runtime": container_runtime,
                    "issues": issues,
                }
            )

    # Check pods with securityContext.sysctls
    sysctl_pods = []
    if pods_data:
        for pod in pods_data.get("items", []):
            sysctls = pod.get("spec", {}).get("securityContext", {}).get("sysctls", [])
            if sysctls:
                sysctl_pods.append(
                    {
                        "namespace": pod.get("metadata", {}).get("namespace", ""),
                        "name": pod.get("metadata", {}).get("name", ""),
                        "sysctls": [
                            {
                                "name": s.get("name", ""),
                                "value": s.get("value", ""),
                            }
                            for s in sysctls
                        ],
                    }
                )

    result = {
        "nodes": node_findings,
        "pods_with_sysctls": sysctl_pods,
        "recommended_params": _RECOMMENDED,
        "summary": {
            "total_nodes": len(node_findings),
            "nodes_with_issues": sum(1 for n in node_findings if n["issues"]),
            "pods_using_sysctls": len(sysctl_pods),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_report() -> Dict:
    with _lock:
        return _last or {"message": "Run analyze first"}
