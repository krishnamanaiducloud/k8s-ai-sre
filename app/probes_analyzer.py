"""Probe analyzer — detect missing or misconfigured health probes.

Scans all pods/deployments for containers without liveness, readiness,
or startup probes. Flags bad timing configs (too aggressive, etc.).
"""

import json
import logging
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

_SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}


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
    deploys = _kube_json("get deployments --all-namespaces -o json")
    if not deploys:
        return {"workloads": [], "summary": {}}

    missing = []
    misconfigured = []
    total_containers = 0

    for dep in deploys.get("items", []):
        meta = dep.get("metadata", {})
        ns = meta.get("namespace", "")
        if ns in _SYSTEM_NAMESPACES:
            continue

        name = meta.get("name", "")
        containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])

        for c in containers:
            total_containers += 1
            cname = c.get("name", "")
            has_liveness = "livenessProbe" in c
            has_readiness = "readinessProbe" in c
            has_startup = "startupProbe" in c

            missing_probes = []
            if not has_readiness:
                missing_probes.append("readinessProbe")
            if not has_liveness:
                missing_probes.append("livenessProbe")

            if missing_probes:
                missing.append(
                    {
                        "namespace": ns,
                        "deployment": name,
                        "container": cname,
                        "missing": missing_probes,
                    }
                )

            # Check for bad timing
            for probe_key in ("livenessProbe", "readinessProbe"):
                probe = c.get(probe_key)
                if not probe:
                    continue
                period = probe.get("periodSeconds", 10)
                timeout = probe.get("timeoutSeconds", 1)
                initial = probe.get("initialDelaySeconds", 0)
                failure = probe.get("failureThreshold", 3)

                issues = []
                if period < 3:
                    issues.append(f"periodSeconds={period} (too aggressive)")
                if timeout > period:
                    issues.append(f"timeoutSeconds({timeout}) > periodSeconds({period})")
                if probe_key == "livenessProbe" and initial < 5 and not has_startup:
                    issues.append("initialDelaySeconds too low without startupProbe")
                if probe_key == "livenessProbe" and failure < 2:
                    issues.append(f"failureThreshold={failure} (single failure kills pod)")

                if issues:
                    misconfigured.append(
                        {
                            "namespace": ns,
                            "deployment": name,
                            "container": cname,
                            "probe": probe_key,
                            "issues": issues,
                        }
                    )

    result = {
        "missing_probes": missing[:100],
        "misconfigured_probes": misconfigured[:50],
        "summary": {
            "total_containers": total_containers,
            "missing_probe_count": len(missing),
            "misconfigured_count": len(misconfigured),
            "coverage_pct": round((total_containers - len(missing)) / total_containers * 100, 1)
            if total_containers
            else 0,
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_missing() -> List[Dict]:
    with _lock:
        return _last.get("missing_probes", []) if _last else []
