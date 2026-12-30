"""Deterministic monthly cost estimator for architecture graphs."""

from __future__ import annotations

from typing import Any, Dict, List


RATES = {
    "aws": {
        "node": 95.0,
        "storage_gb": 0.10,
        "lb": 22.0,
        "db": 180.0,
        "redis": 85.0,
        "kafka": 420.0,
        "object": 23.0,
        "nat": 45.0,
    },
    "azure": {
        "node": 88.0,
        "storage_gb": 0.12,
        "lb": 20.0,
        "db": 170.0,
        "redis": 90.0,
        "kafka": 390.0,
        "object": 21.0,
        "nat": 38.0,
    },
    "gcp": {
        "node": 90.0,
        "storage_gb": 0.11,
        "lb": 19.0,
        "db": 165.0,
        "redis": 82.0,
        "kafka": 380.0,
        "object": 20.0,
        "nat": 35.0,
    },
}


def estimate(graph: Dict[str, Any], provider: str = "", assumptions: Dict[str, Any] | None = None) -> Dict[str, Any]:
    assumptions = assumptions or {}
    provider = (provider or graph.get("metadata", {}).get("cloud_provider") or "aws").lower()
    if provider not in RATES:
        provider = "aws"
    rates = RATES[provider]
    nodes = graph.get("nodes") or []
    worker_count = int(
        assumptions.get("worker_nodes") or max(3, len([n for n in nodes if n.get("category") == "app"]) or 3)
    )
    storage_gb = int(
        assumptions.get("storage_gb")
        or max(100, 100 * len([n for n in nodes if n.get("category") in ("data", "messaging", "storage")]))
    )
    lb_count = int(
        assumptions.get("load_balancers")
        or max(1, len([n for n in nodes if n.get("category") == "network" and "policy" not in n.get("type", "")]))
    )
    db_count = len(
        [
            n
            for n in nodes
            if any(
                x in (n.get("label", "") + n.get("type", "")).lower()
                for x in ("postgres", "rds", "sql", "database", "cnpg")
            )
        ]
    )
    redis_count = len([n for n in nodes if "redis" in (n.get("label", "") + n.get("type", "")).lower()])
    kafka_count = len(
        [
            n
            for n in nodes
            if any(
                x in (n.get("label", "") + n.get("type", "")).lower() for x in ("kafka", "msk", "event hub", "pub/sub")
            )
        ]
    )
    object_count = len(
        [n for n in nodes if any(x in n.get("label", "").lower() for x in ("s3", "blob", "cloud storage", "minio"))]
    )
    nat_count = len([n for n in nodes if "nat" in n.get("label", "").lower()])

    items = [
        {
            "name": "Kubernetes worker nodes",
            "quantity": worker_count,
            "unit": rates["node"],
            "monthly": worker_count * rates["node"],
        },
        {
            "name": "Persistent storage",
            "quantity": storage_gb,
            "unit": rates["storage_gb"],
            "monthly": storage_gb * rates["storage_gb"],
        },
        {
            "name": "Load balancers / ingress",
            "quantity": lb_count,
            "unit": rates["lb"],
            "monthly": lb_count * rates["lb"],
        },
    ]
    if db_count:
        items.append(
            {
                "name": "Managed/self-hosted databases",
                "quantity": db_count,
                "unit": rates["db"],
                "monthly": db_count * rates["db"],
            }
        )
    if redis_count:
        items.append(
            {
                "name": "Redis/cache services",
                "quantity": redis_count,
                "unit": rates["redis"],
                "monthly": redis_count * rates["redis"],
            }
        )
    if kafka_count:
        items.append(
            {
                "name": "Kafka/event streaming",
                "quantity": kafka_count,
                "unit": rates["kafka"],
                "monthly": kafka_count * rates["kafka"],
            }
        )
    if object_count:
        items.append(
            {
                "name": "Object storage",
                "quantity": object_count,
                "unit": rates["object"],
                "monthly": object_count * rates["object"],
            }
        )
    if nat_count:
        items.append(
            {"name": "NAT gateways", "quantity": nat_count, "unit": rates["nat"], "monthly": nat_count * rates["nat"]}
        )

    total = round(sum(i["monthly"] for i in items), 2)
    notes = [
        "This is a deterministic planning estimate, not a cloud billing API quote.",
        "Validate instance families, reserved/spot discounts, data transfer, and managed service SKUs before procurement.",
    ]
    if kafka_count:
        notes.append("Kafka costs vary heavily with broker count, retention, replication factor, and network egress.")
    if lb_count > 2:
        notes.append(
            "Multiple cloud load balancers can dominate small-environment cost; consider ingress consolidation."
        )
    return {
        "provider": provider,
        "currency": "USD",
        "monthly_total": total,
        "line_items": items,
        "assumptions": {
            "worker_nodes": worker_count,
            "storage_gb": storage_gb,
            "load_balancers": lb_count,
        },
        "notes": notes,
    }
