"""Auto-discover service dependencies from env vars, ConfigMaps, and service refs.

Builds a dependency graph by scanning container env vars for service URLs,
ConfigMap references, and Secret mounts to map which services talk to which.
"""

import json
import logging
import re
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None

_SVC_URL_RE = re.compile(
    r"(?:https?://)?([a-z0-9][-a-z0-9]*(?:\.[a-z0-9][-a-z0-9]*)*\.svc(?:\.cluster\.local)?(?::\d+)?)",
    re.IGNORECASE,
)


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


def _parse_svc_ref(url: str) -> Optional[str]:
    """Extract namespace/service from a cluster-local URL."""
    parts = url.replace("http://", "").replace("https://", "").split(":")
    host = parts[0]
    segments = host.split(".")
    if len(segments) >= 2:
        return f"{segments[1]}/{segments[0]}"
    return None


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")

    if not pods:
        return {"dependencies": [], "graph": {"nodes": [], "edges": []}, "summary": {}}

    svc_set: Set[str] = set()
    if services:
        for svc in services.get("items", []):
            m = svc.get("metadata", {})
            svc_set.add(f"{m.get('namespace', '')}/{m.get('name', '')}")

    deps: Dict[str, Set[str]] = defaultdict(set)
    workload_ns: Dict[str, str] = {}

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        owners = meta.get("ownerReferences", [])
        owner = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
        # Strip replicaset hash
        owner_clean = re.sub(r"-[a-f0-9]{8,10}$", "", owner)
        source = f"{ns}/{owner_clean}"
        workload_ns[source] = ns

        for container in pod.get("spec", {}).get("containers", []):
            for env in container.get("env", []):
                val = env.get("value", "")
                for match in _SVC_URL_RE.findall(val):
                    target = _parse_svc_ref(match)
                    if target and target != source:
                        deps[source].add(target)

            # Also check envFrom configMapRef
            for ef in container.get("envFrom", []):
                cm = ef.get("configMapRef", {}).get("name", "")
                if cm:
                    deps[source].add(f"{ns}/configmap:{cm}")

    # Build graph
    nodes = {}
    edges = []
    for src, targets in deps.items():
        if src not in nodes:
            nodes[src] = {"id": src, "kind": "workload", "namespace": workload_ns.get(src, "")}
        for tgt in targets:
            if tgt not in nodes:
                kind = "configmap" if "configmap:" in tgt else "service"
                nodes[tgt] = {"id": tgt, "kind": kind, "exists": tgt in svc_set or "configmap:" in tgt}
            edges.append({"source": src, "target": tgt})

    result = {
        "dependencies": [{"source": s, "targets": sorted(t)} for s, t in deps.items()],
        "graph": {"nodes": list(nodes.values()), "edges": edges},
        "summary": {
            "workloads_with_deps": len(deps),
            "total_edges": len(edges),
            "unique_services_referenced": len(set(t for targets in deps.values() for t in targets)),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_graph() -> Dict:
    with _lock:
        return _last.get("graph", {"nodes": [], "edges": []}) if _last else {"nodes": [], "edges": []}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
