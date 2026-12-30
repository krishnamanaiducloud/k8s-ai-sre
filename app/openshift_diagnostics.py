"""OpenShift-specific diagnostics with Kubernetes-safe fallbacks."""

from __future__ import annotations

import os
from typing import Any

import kubectl_tool


def _items(args: list[str]) -> tuple[bool, list[dict[str, Any]], str]:
    data = kubectl_tool.run_json(args, timeout=20)
    if not data:
        return False, [], "unavailable or not permitted"
    return True, data.get("items", []), ""


def _names(items: list[dict[str, Any]], limit: int = 25) -> list[str]:
    return [item.get("metadata", {}).get("name", "") for item in items[:limit] if item.get("metadata", {}).get("name")]


def detect_openshift() -> dict[str, Any]:
    target = os.environ.get("K8S_PLATFORM_TARGET", "").strip().lower()
    route_api = kubectl_tool.run_text(
        ["api-resources", "--api-group", "route.openshift.io", "--no-headers"], timeout=10
    )
    operator_api = kubectl_tool.run_text(
        ["api-resources", "--api-group", "config.openshift.io", "--no-headers"], timeout=10
    )
    detected = target == "openshift" or bool(route_api.strip()) or bool(operator_api.strip())
    return {
        "detected": detected,
        "target": target or "generic",
        "route_api": bool(route_api.strip()),
        "config_api": bool(operator_api.strip()),
    }


def diagnostics(namespace: str = "") -> dict[str, Any]:
    namespace = namespace.strip()
    detection = detect_openshift()

    routes_args = ["get", "routes"]
    if namespace:
        routes_args.extend(["-n", namespace])
    else:
        routes_args.append("-A")

    routes_ok, routes, routes_error = _items(routes_args)
    scc_ok, sccs, scc_error = _items(["get", "scc"])
    co_ok, clusteroperators, co_error = _items(["get", "clusteroperators.config.openshift.io"])
    csv_ok, csvs, csv_error = _items(["get", "clusterserviceversions.operators.coreos.com", "-A"])
    sub_ok, subscriptions, sub_error = _items(["get", "subscriptions.operators.coreos.com", "-A"])
    mcp_ok, mcps, mcp_error = _items(["get", "machineconfigpools.machineconfiguration.openshift.io"])

    degraded_operators = []
    for operator in clusteroperators:
        conditions = operator.get("status", {}).get("conditions", [])
        degraded = next((c for c in conditions if c.get("type") == "Degraded"), {})
        available = next((c for c in conditions if c.get("type") == "Available"), {})
        if degraded.get("status") == "True" or available.get("status") == "False":
            degraded_operators.append(
                {
                    "name": operator.get("metadata", {}).get("name", ""),
                    "degraded": degraded.get("status", ""),
                    "available": available.get("status", ""),
                    "reason": degraded.get("reason") or available.get("reason") or "",
                }
            )

    return {
        "openshift": detection,
        "namespace": namespace or "all",
        "routes": {
            "available": routes_ok,
            "count": len(routes),
            "names": _names(routes),
            "error": routes_error,
        },
        "security_context_constraints": {
            "available": scc_ok,
            "count": len(sccs),
            "names": _names(sccs),
            "restricted_v2_present": any(item.get("metadata", {}).get("name") == "restricted-v2" for item in sccs),
            "error": scc_error,
        },
        "cluster_operators": {
            "available": co_ok,
            "count": len(clusteroperators),
            "degraded": degraded_operators,
            "error": co_error,
        },
        "olm": {
            "csv_available": csv_ok,
            "csv_count": len(csvs),
            "subscription_available": sub_ok,
            "subscription_count": len(subscriptions),
            "csv_error": csv_error,
            "subscription_error": sub_error,
        },
        "machine_config_pools": {
            "available": mcp_ok,
            "count": len(mcps),
            "names": _names(mcps),
            "error": mcp_error,
        },
    }
