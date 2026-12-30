"""Pod lifecycle Sankey diagram — state transition flow visualization.

Produces Sankey diagram data showing how pods flow through lifecycle
states: Pending → Running → Succeeded/Failed/Unknown with volumes
proportional to actual pod counts.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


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
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"sankey": {"nodes": [], "links": []}, "summary": {}}

    phase_counts = Counter()
    reason_counts = Counter()
    transitions = Counter()

    for pod in pods.get("items", []):
        phase = pod.get("status", {}).get("phase", "Unknown")
        phase_counts[phase] += 1

        conditions = pod.get("status", {}).get("conditions", [])
        container_statuses = pod.get("status", {}).get("containerStatuses", [])

        # Determine sub-state
        if phase == "Running":
            all_ready = all(cs.get("ready", False) for cs in container_statuses)
            if all_ready:
                transitions[("Running", "Healthy")] += 1
            else:
                # Check for specific issues
                for cs in container_statuses:
                    waiting = cs.get("state", {}).get("waiting", {})
                    reason = waiting.get("reason", "")
                    if reason == "CrashLoopBackOff":
                        transitions[("Running", "CrashLoop")] += 1
                        reason_counts["CrashLoopBackOff"] += 1
                        break
                else:
                    transitions[("Running", "Degraded")] += 1
        elif phase == "Pending":
            # Classify pending reason
            scheduled = False
            for cond in conditions:
                if cond.get("type") == "PodScheduled" and cond.get("status") == "True":
                    scheduled = True
            if scheduled:
                transitions[("Pending", "ImagePull")] += 1
            else:
                transitions[("Pending", "Unscheduled")] += 1
                reason_counts["Unschedulable"] += 1
        elif phase == "Succeeded":
            transitions[("Completed", "Succeeded")] += 1
        elif phase == "Failed":
            transitions[("Completed", "Failed")] += 1
            reason_counts["Failed"] += 1
        else:
            transitions[("Unknown", "Unknown")] += 1

    # Build Sankey nodes and links
    all_states = set()
    for src, tgt in transitions.keys():
        all_states.add(src)
        all_states.add(tgt)

    node_list = sorted(all_states)
    node_idx = {name: i for i, name in enumerate(node_list)}

    sankey_nodes = [{"name": name, "color": _state_color(name)} for name in node_list]
    sankey_links = []
    for (src, tgt), value in transitions.items():
        if value > 0:
            sankey_links.append(
                {
                    "source": node_idx[src],
                    "target": node_idx[tgt],
                    "value": value,
                    "label": f"{src} → {tgt}",
                }
            )

    sankey_links.sort(key=lambda link: -link["value"])

    result = {
        "sankey": {
            "nodes": sankey_nodes,
            "links": sankey_links,
            "chart_type": "sankey",
        },
        "phase_distribution": dict(phase_counts),
        "issue_breakdown": dict(reason_counts),
        "summary": {
            "total_pods": sum(phase_counts.values()),
            "running": phase_counts.get("Running", 0),
            "pending": phase_counts.get("Pending", 0),
            "failed": phase_counts.get("Failed", 0),
            "succeeded": phase_counts.get("Succeeded", 0),
            "crash_loops": reason_counts.get("CrashLoopBackOff", 0),
            "unschedulable": reason_counts.get("Unschedulable", 0),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def _state_color(state: str) -> str:
    colors = {
        "Pending": "#f59e0b",
        "Running": "#3b82f6",
        "Completed": "#6b7280",
        "Unknown": "#9ca3af",
        "Healthy": "#22c55e",
        "Degraded": "#f97316",
        "CrashLoop": "#ef4444",
        "ImagePull": "#eab308",
        "Unscheduled": "#dc2626",
        "Succeeded": "#10b981",
        "Failed": "#ef4444",
    }
    return colors.get(state, "#6b7280")


def get_sankey() -> Dict:
    with _lock:
        return _last.get("sankey", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
