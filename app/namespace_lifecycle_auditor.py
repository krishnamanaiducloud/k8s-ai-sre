"""Namespace lifecycle auditor — detect stale/abandoned namespaces.

Identifies namespaces with no running pods, no recent resource activity,
and flags candidates for cleanup or archival.
"""

import json
import logging
import threading
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None
_STALE_DAYS = 30


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=25, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    namespaces = _kube_json("get namespaces -o json")
    pods = _kube_json("get pods --all-namespaces -o json")
    deployments = _kube_json("get deployments --all-namespaces -o json")
    events = _kube_json("get events --all-namespaces -o json")

    if not namespaces:
        return {"namespaces": [], "summary": {}}

    now = datetime.now(timezone.utc)
    system_ns = {"kube-system", "kube-public", "kube-node-lease", "default"}

    # Build pod count per namespace
    ns_pod_count: Dict[str, int] = {}
    ns_running_pods: Dict[str, int] = {}
    if pods:
        for pod in pods.get("items", []):
            ns = pod.get("metadata", {}).get("namespace", "")
            ns_pod_count[ns] = ns_pod_count.get(ns, 0) + 1
            if pod.get("status", {}).get("phase") == "Running":
                ns_running_pods[ns] = ns_running_pods.get(ns, 0) + 1

    # Deployment count per namespace
    ns_deploy_count: Dict[str, int] = {}
    if deployments:
        for dep in deployments.get("items", []):
            ns = dep.get("metadata", {}).get("namespace", "")
            ns_deploy_count[ns] = ns_deploy_count.get(ns, 0) + 1

    # Last event per namespace
    ns_last_event: Dict[str, str] = {}
    if events:
        for ev in events.get("items", []):
            ns = ev.get("metadata", {}).get("namespace", "")
            ts = ev.get("lastTimestamp") or ev.get("metadata", {}).get("creationTimestamp", "")
            if ts and (ns not in ns_last_event or ts > ns_last_event[ns]):
                ns_last_event[ns] = ts

    results = []
    stale = []
    empty = []

    for ns_obj in namespaces.get("items", []):
        name = ns_obj.get("metadata", {}).get("name", "")
        created = ns_obj.get("metadata", {}).get("creationTimestamp", "")
        labels = ns_obj.get("metadata", {}).get("labels", {})
        phase = ns_obj.get("status", {}).get("phase", "Active")

        total_pods = ns_pod_count.get(name, 0)
        running = ns_running_pods.get(name, 0)
        deploys = ns_deploy_count.get(name, 0)
        last_event = ns_last_event.get(name, "")

        # Calculate age
        age_days = None
        if created:
            try:
                ct = datetime.fromisoformat(created.replace("Z", "+00:00"))
                age_days = (now - ct).days
            except (ValueError, TypeError):
                pass

        # Determine staleness
        is_stale = False
        stale_reasons = []
        if name not in system_ns and phase == "Active":
            if total_pods == 0:
                stale_reasons.append("no pods")
            if running == 0 and total_pods > 0:
                stale_reasons.append("no running pods")
            if deploys == 0:
                stale_reasons.append("no deployments")
            if last_event:
                try:
                    ev_dt = datetime.fromisoformat(last_event.replace("Z", "+00:00"))
                    event_age = (now - ev_dt).days
                    if event_age > _STALE_DAYS:
                        stale_reasons.append(f"no events in {event_age} days")
                except (ValueError, TypeError):
                    pass
            elif age_days and age_days > _STALE_DAYS:
                stale_reasons.append(f"no events ever, {age_days} days old")

            if len(stale_reasons) >= 2:
                is_stale = True

        entry = {
            "namespace": name,
            "phase": phase,
            "age_days": age_days,
            "total_pods": total_pods,
            "running_pods": running,
            "deployments": deploys,
            "last_event": last_event,
            "is_system": name in system_ns,
            "is_stale": is_stale,
            "stale_reasons": stale_reasons,
            "labels": labels,
        }
        results.append(entry)

        if is_stale:
            stale.append(entry)
        if total_pods == 0 and name not in system_ns:
            empty.append(name)

    result = {
        "namespaces": results,
        "stale_candidates": stale,
        "empty_namespaces": empty,
        "summary": {
            "total_namespaces": len(results),
            "system_namespaces": sum(1 for r in results if r["is_system"]),
            "stale_candidates": len(stale),
            "empty_namespaces": len(empty),
            "stale_threshold_days": _STALE_DAYS,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}


def get_stale() -> List[Dict]:
    with _lock:
        return _last.get("stale_candidates", []) if _last else []
