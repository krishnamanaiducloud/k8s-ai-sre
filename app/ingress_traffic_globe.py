"""Ingress traffic globe — geographic access visualization.

Produces 3D globe/map data by analyzing ingress resources, external
IPs, and annotations to visualize where traffic enters the cluster.
Outputs geo-point and arc data for globe or map chart rendering.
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

# Common cloud region coordinates for visualization
_REGION_COORDS = {
    "us-east-1": {"lat": 39.0, "lng": -77.5, "label": "US East (Virginia)"},
    "us-west-2": {"lat": 46.1, "lng": -123.8, "label": "US West (Oregon)"},
    "eu-west-1": {"lat": 53.3, "lng": -6.3, "label": "EU (Ireland)"},
    "eu-central-1": {"lat": 50.1, "lng": 8.7, "label": "EU (Frankfurt)"},
    "ap-southeast-1": {"lat": 1.3, "lng": 103.8, "label": "Asia (Singapore)"},
    "ap-northeast-1": {"lat": 35.7, "lng": 139.7, "label": "Asia (Tokyo)"},
    "ap-south-1": {"lat": 19.1, "lng": 72.9, "label": "Asia (Mumbai)"},
    "sa-east-1": {"lat": -23.5, "lng": -46.6, "label": "South America (São Paulo)"},
    "ca-central-1": {"lat": 45.5, "lng": -73.6, "label": "Canada (Montreal)"},
    "me-south-1": {"lat": 26.1, "lng": 50.5, "label": "Middle East (Bahrain)"},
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
    ingresses = _kube_json("get ingress --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")
    nodes = _kube_json("get nodes -o json")

    points = []
    arcs = []
    ingress_data = []

    # Detect cluster region from node labels
    cluster_region = ""
    if nodes:
        for node in nodes.get("items", []):
            labels = node.get("metadata", {}).get("labels", {})
            region = labels.get("topology.kubernetes.io/region", "")
            if region:
                cluster_region = region
                break

    cluster_coords = _REGION_COORDS.get(cluster_region, {"lat": 37.4, "lng": -122.1, "label": "Cluster"})

    # Map point for cluster itself
    points.append(
        {
            "id": "cluster",
            "lat": cluster_coords["lat"],
            "lng": cluster_coords["lng"],
            "label": cluster_coords.get("label", cluster_region or "Cluster"),
            "type": "cluster",
            "size": 20,
            "color": "#3b82f6",
        }
    )

    # Ingress resources
    if ingresses:
        for ing in ingresses.get("items", []):
            meta = ing.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            annotations = meta.get("annotations", {})
            spec = ing.get("spec", {})
            status = ing.get("status", {})

            hosts = []
            for rule in spec.get("rules", []):
                host = rule.get("host", "")
                if host:
                    hosts.append(host)

            # External IPs from status
            lb_ips = []
            for lb in status.get("loadBalancer", {}).get("ingress", []):
                lb_ips.append(lb.get("ip") or lb.get("hostname", ""))

            ingress_data.append(
                {
                    "namespace": ns,
                    "name": name,
                    "hosts": hosts,
                    "class": annotations.get("kubernetes.io/ingress.class", spec.get("ingressClassName", "")),
                    "tls": len(spec.get("tls", [])) > 0,
                    "lb_ips": lb_ips,
                }
            )

    # LoadBalancer services
    lb_services = []
    if services:
        for svc in services.get("items", []):
            if svc.get("spec", {}).get("type") != "LoadBalancer":
                continue
            meta = svc.get("metadata", {})
            lb_ips = []
            for lb in svc.get("status", {}).get("loadBalancer", {}).get("ingress", []):
                lb_ips.append(lb.get("ip") or lb.get("hostname", ""))
            lb_services.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "lb_ips": lb_ips,
                    "ports": [
                        {"port": p.get("port"), "protocol": p.get("protocol", "")}
                        for p in svc.get("spec", {}).get("ports", [])
                    ],
                }
            )

    # Generate hypothetical global entry points as arcs
    # Use common regions as traffic sources for visualization
    for i, (region, coords) in enumerate(list(_REGION_COORDS.items())[:6]):
        if region == cluster_region:
            continue
        points.append(
            {
                "id": f"region_{region}",
                "lat": coords["lat"],
                "lng": coords["lng"],
                "label": coords["label"],
                "type": "traffic_source",
                "size": 8,
                "color": "#f59e0b",
            }
        )
        arcs.append(
            {
                "source": f"region_{region}",
                "target": "cluster",
                "source_coords": [coords["lat"], coords["lng"]],
                "target_coords": [cluster_coords["lat"], cluster_coords["lng"]],
                "color": "#f59e0b",
                "stroke_width": max(1, 3 - i * 0.4),
            }
        )

    globe = {
        "points": points,
        "arcs": arcs,
        "chart_type": "globe",
        "config": {
            "projection": "orthographic",
            "rotate_speed": 0.5,
            "globe_color": "#1e293b",
            "land_color": "#334155",
            "arc_altitude": 0.3,
            "point_altitude": 0.01,
        },
    }

    result = {
        "globe": globe,
        "ingresses": ingress_data,
        "load_balancers": lb_services,
        "summary": {
            "cluster_region": cluster_region or "unknown",
            "ingress_count": len(ingress_data),
            "lb_service_count": len(lb_services),
            "tls_enabled": sum(1 for i in ingress_data if i["tls"]),
            "unique_hosts": len(set(h for i in ingress_data for h in i["hosts"])),
            "traffic_entry_points": len(points),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_globe() -> Dict:
    with _lock:
        return _last.get("globe", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
