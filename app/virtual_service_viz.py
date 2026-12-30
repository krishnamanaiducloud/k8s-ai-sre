"""VirtualService visualization & usage analysis.

Discovers Istio VirtualServices, maps traffic weights, detects orphans
(VS pointing at services that don't exist), and builds a routing graph
the UI can render as a traffic-flow diagram.
"""

import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("VIRTUAL_SERVICE_VIZ_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_analysis: Optional[Dict] = None

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None


def _kubectl(cmd: str, timeout: int = 15) -> str:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=timeout, max_output=0)
            if not raw or raw.startswith("COMMAND:") or raw.strip() == "(no output)":
                return ""
            return raw
        import subprocess

        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _kubectl_json(cmd: str) -> Optional[Dict]:
    raw = _kubectl(cmd, timeout=20)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _get_all_services() -> Dict[str, Dict]:
    """Return map of ns/name -> service info for cross-ref."""
    data = _kubectl_json("get svc --all-namespaces -o json")
    if not data:
        return {}
    result = {}
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        ns = meta.get("namespace", "default")
        name = meta.get("name", "")
        key = f"{ns}/{name}"
        spec = item.get("spec", {})
        result[key] = {
            "namespace": ns,
            "name": name,
            "type": spec.get("type", "ClusterIP"),
            "ports": [{"port": p.get("port"), "protocol": p.get("protocol", "TCP")} for p in spec.get("ports", [])],
            "selector": spec.get("selector", {}),
        }
    return result


def _get_virtual_services() -> List[Dict]:
    """Fetch all Istio VirtualServices across namespaces."""
    data = _kubectl_json("get virtualservices.networking.istio.io --all-namespaces -o json")
    if not data:
        return []
    results = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        vs = {
            "namespace": meta.get("namespace", "default"),
            "name": meta.get("name", ""),
            "hosts": spec.get("hosts", []),
            "gateways": spec.get("gateways", []),
            "http_routes": [],
            "tcp_routes": [],
            "tls_routes": [],
            "creation": meta.get("creationTimestamp", ""),
        }
        # Parse HTTP routes with weights
        for route in spec.get("http", []):
            parsed = _parse_http_route(route, meta.get("namespace", "default"))
            vs["http_routes"].append(parsed)
        for route in spec.get("tcp", []):
            parsed = _parse_tcp_route(route, meta.get("namespace", "default"))
            vs["tcp_routes"].append(parsed)
        for route in spec.get("tls", []):
            parsed = _parse_tls_route(route, meta.get("namespace", "default"))
            vs["tls_routes"].append(parsed)
        results.append(vs)
    return results


def _parse_http_route(route: Dict, ns: str) -> Dict:
    """Parse a single HTTP route entry into a structured format."""
    match_rules = []
    for m in route.get("match", [{}]):
        rule = {}
        if "uri" in m:
            rule["uri"] = m["uri"]
        if "headers" in m:
            rule["headers"] = m["headers"]
        if "method" in m:
            rule["method"] = m["method"]
        match_rules.append(rule)

    destinations = []
    for dest in route.get("route", []):
        d = dest.get("destination", {})
        host = d.get("host", "")
        # Resolve short names to full ns/name
        if "." not in host:
            host_key = f"{ns}/{host}"
        else:
            parts = host.split(".")
            host_key = f"{parts[1]}/{parts[0]}" if len(parts) >= 2 else f"{ns}/{host}"
        destinations.append(
            {
                "host": d.get("host", ""),
                "host_key": host_key,
                "subset": d.get("subset", ""),
                "port": d.get("port", {}).get("number"),
                "weight": dest.get("weight", 100 if len(route.get("route", [])) == 1 else 0),
            }
        )

    return {
        "match": match_rules,
        "destinations": destinations,
        "timeout": route.get("timeout", ""),
        "retries": route.get("retries", {}),
        "fault": route.get("fault", {}),
        "mirror": route.get("mirror", {}),
        "name": route.get("name", ""),
    }


def _parse_tcp_route(route: Dict, ns: str) -> Dict:
    destinations = []
    for dest in route.get("route", []):
        d = dest.get("destination", {})
        host = d.get("host", "")
        if "." not in host:
            host_key = f"{ns}/{host}"
        else:
            parts = host.split(".")
            host_key = f"{parts[1]}/{parts[0]}" if len(parts) >= 2 else f"{ns}/{host}"
        destinations.append(
            {
                "host": d.get("host", ""),
                "host_key": host_key,
                "port": d.get("port", {}).get("number"),
                "weight": dest.get("weight", 100),
            }
        )
    return {"destinations": destinations, "match": route.get("match", [])}


def _parse_tls_route(route: Dict, ns: str) -> Dict:
    destinations = []
    for dest in route.get("route", []):
        d = dest.get("destination", {})
        host = d.get("host", "")
        if "." not in host:
            host_key = f"{ns}/{host}"
        else:
            parts = host.split(".")
            host_key = f"{parts[1]}/{parts[0]}" if len(parts) >= 2 else f"{ns}/{host}"
        destinations.append(
            {
                "host": d.get("host", ""),
                "host_key": host_key,
                "port": d.get("port", {}).get("number"),
                "weight": dest.get("weight", 100),
            }
        )
    return {"destinations": destinations, "match": route.get("match", [])}


def _get_destination_rules() -> List[Dict]:
    """Fetch DestinationRules for subset awareness."""
    data = _kubectl_json("get destinationrules.networking.istio.io --all-namespaces -o json")
    if not data:
        return []
    results = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        subsets = []
        for s in spec.get("subsets", []):
            subsets.append(
                {
                    "name": s.get("name", ""),
                    "labels": s.get("labels", {}),
                    "traffic_policy": s.get("trafficPolicy", {}),
                }
            )
        results.append(
            {
                "namespace": meta.get("namespace", "default"),
                "name": meta.get("name", ""),
                "host": spec.get("host", ""),
                "subsets": subsets,
                "traffic_policy": spec.get("trafficPolicy", {}),
            }
        )
    return results


def analyze() -> Dict:
    """Full VS analysis — traffic map, orphans, canary detection, usage graph."""
    if not _ENABLED:
        return {"enabled": False}

    services = _get_all_services()
    virtual_services = _get_virtual_services()
    dest_rules = _get_destination_rules()

    if not virtual_services:
        return {
            "enabled": True,
            "istio_detected": len(virtual_services) > 0,
            "virtual_services": [],
            "traffic_graph": {"nodes": [], "edges": []},
            "orphans": [],
            "canary_deployments": [],
            "summary": {"total_vs": 0, "total_routes": 0, "orphan_count": 0},
        }

    # Build traffic graph
    nodes = {}
    edges = []
    orphans = []
    canary_deployments = []

    for vs in virtual_services:
        vs_id = f"vs:{vs['namespace']}/{vs['name']}"
        nodes[vs_id] = {
            "id": vs_id,
            "kind": "VirtualService",
            "namespace": vs["namespace"],
            "name": vs["name"],
            "hosts": vs["hosts"],
            "gateways": vs["gateways"],
        }

        all_routes = vs["http_routes"] + vs["tcp_routes"] + vs["tls_routes"]
        for route in all_routes:
            dests = route.get("destinations", [])
            is_canary = len(dests) > 1 and any(d.get("weight", 0) < 100 for d in dests)

            if is_canary:
                canary_deployments.append(
                    {
                        "virtual_service": f"{vs['namespace']}/{vs['name']}",
                        "destinations": dests,
                    }
                )

            for dest in dests:
                host_key = dest.get("host_key", "")
                svc_id = f"svc:{host_key}"

                # Check if the target service actually exists
                if host_key not in services:
                    orphans.append(
                        {
                            "virtual_service": f"{vs['namespace']}/{vs['name']}",
                            "missing_service": host_key,
                            "subset": dest.get("subset", ""),
                            "weight": dest.get("weight", 0),
                        }
                    )

                if svc_id not in nodes:
                    svc_info = services.get(host_key, {})
                    nodes[svc_id] = {
                        "id": svc_id,
                        "kind": "Service",
                        "namespace": svc_info.get("namespace", host_key.split("/")[0] if "/" in host_key else ""),
                        "name": svc_info.get("name", host_key.split("/")[-1] if "/" in host_key else host_key),
                        "exists": host_key in services,
                    }

                edges.append(
                    {
                        "source": vs_id,
                        "target": svc_id,
                        "weight": dest.get("weight", 100),
                        "subset": dest.get("subset", ""),
                        "port": dest.get("port"),
                    }
                )

        # Gateway edges
        for gw in vs.get("gateways", []):
            if gw == "mesh":
                continue
            gw_id = f"gw:{vs['namespace']}/{gw}" if "/" not in gw else f"gw:{gw}"
            if gw_id not in nodes:
                nodes[gw_id] = {
                    "id": gw_id,
                    "kind": "Gateway",
                    "name": gw,
                }
            edges.append(
                {
                    "source": gw_id,
                    "target": vs_id,
                    "weight": 100,
                    "relation": "routes-through",
                }
            )

    total_routes = sum(
        len(vs["http_routes"]) + len(vs["tcp_routes"]) + len(vs["tls_routes"]) for vs in virtual_services
    )

    result = {
        "enabled": True,
        "istio_detected": True,
        "virtual_services": virtual_services,
        "destination_rules": dest_rules,
        "traffic_graph": {
            "nodes": list(nodes.values()),
            "edges": edges,
        },
        "orphans": orphans,
        "canary_deployments": canary_deployments,
        "summary": {
            "total_vs": len(virtual_services),
            "total_routes": total_routes,
            "total_destination_rules": len(dest_rules),
            "orphan_count": len(orphans),
            "canary_count": len(canary_deployments),
            "services_referenced": len(set(e["target"] for e in edges if e["target"].startswith("svc:"))),
            "gateways_used": len(set(e["source"] for e in edges if e["source"].startswith("gw:"))),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }

    with _lock:
        global _last_analysis
        _last_analysis = result

    return result


def get_summary() -> Dict:
    """Quick summary without full re-analysis."""
    with _lock:
        if _last_analysis:
            return _last_analysis.get("summary", {})
    return {"total_vs": 0, "message": "No analysis run yet"}


def get_traffic_graph() -> Dict:
    """Return the traffic-flow graph for UI rendering."""
    with _lock:
        if _last_analysis:
            return _last_analysis.get("traffic_graph", {"nodes": [], "edges": []})
    return {"nodes": [], "edges": []}


def get_orphans() -> List[Dict]:
    """Return VirtualServices pointing at nonexistent services."""
    with _lock:
        if _last_analysis:
            return _last_analysis.get("orphans", [])
    return []


def get_canary_status() -> List[Dict]:
    """Return detected canary/weighted routing configs."""
    with _lock:
        if _last_analysis:
            return _last_analysis.get("canary_deployments", [])
    return []


def get_report() -> Dict:
    """Full cached report."""
    with _lock:
        return _last_analysis or {"message": "Run POST /api/vs/analyze first"}
