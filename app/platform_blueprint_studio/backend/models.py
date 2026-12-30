"""Canonical architecture graph helpers."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional


def slug(value: Any, prefix: str = "node") -> str:
    text = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    if not text:
        text = prefix
    if text[0].isdigit():
        text = f"{prefix}-{text}"
    return text[:72]


def stable_id(*parts: Any, prefix: str = "n") -> str:
    base = "-".join(slug(p, prefix) for p in parts if p not in (None, ""))
    if not base:
        base = prefix
    digest = hashlib.sha1(base.encode("utf-8")).hexdigest()[:6]
    return f"{prefix}-{base}-{digest}"[:96]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def node(
    node_id: str,
    label: str,
    node_type: str,
    category: str = "app",
    group: str = "",
    provider: str = "",
    platform: str = "",
    metadata: Optional[Dict[str, Any]] = None,
    x: int = 0,
    y: int = 0,
) -> Dict[str, Any]:
    return {
        "id": node_id,
        "label": label,
        "type": node_type,
        "category": category,
        "group": group,
        "provider": provider,
        "platform": platform,
        "metadata": metadata or {},
        "position": {"x": x, "y": y},
    }


def edge(
    source: str,
    target: str,
    label: str = "",
    edge_type: str = "depends_on",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "id": stable_id(source, target, label or edge_type, prefix="e"),
        "source": source,
        "target": target,
        "label": label,
        "type": edge_type,
        "metadata": metadata or {},
    }


def group(group_id: str, label: str, group_type: str, children: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"id": group_id, "label": label, "type": group_type, "children": children or []}


def empty_graph(**metadata: Any) -> Dict[str, Any]:
    meta = {
        "schema_version": "platform-blueprint/v1",
        "generated_at": now_iso(),
    }
    meta.update({k: v for k, v in metadata.items() if v not in (None, "")})
    return {"nodes": [], "edges": [], "groups": [], "metadata": meta}


def add_node(graph: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
    existing = {n["id"] for n in graph.setdefault("nodes", [])}
    if item["id"] not in existing:
        graph["nodes"].append(item)
    return item


def add_edge(graph: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
    existing = {e["id"] for e in graph.setdefault("edges", [])}
    if item["source"] != item["target"] and item["id"] not in existing:
        graph["edges"].append(item)
    return item


def add_group(graph: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
    existing = {g["id"] for g in graph.setdefault("groups", [])}
    if item["id"] not in existing:
        graph["groups"].append(item)
    return item


def get_node(graph: Dict[str, Any], node_id: str) -> Optional[Dict[str, Any]]:
    for item in graph.get("nodes", []):
        if item.get("id") == node_id:
            return item
    return None


def canonicalize(graph: Dict[str, Any]) -> Dict[str, Any]:
    graph = {
        "nodes": list(graph.get("nodes") or []),
        "edges": list(graph.get("edges") or []),
        "groups": list(graph.get("groups") or []),
        "metadata": dict(graph.get("metadata") or {}),
    }
    graph["metadata"].setdefault("schema_version", "platform-blueprint/v1")
    graph["metadata"].setdefault("generated_at", now_iso())
    for i, item in enumerate(graph["nodes"]):
        item.setdefault("id", stable_id(item.get("label") or i))
        item.setdefault("label", item["id"])
        item.setdefault("type", "component")
        item.setdefault("category", "app")
        item.setdefault("metadata", {})
        item.setdefault("position", {"x": 0, "y": 0})
    known = {n["id"] for n in graph["nodes"]}
    clean_edges = []
    seen = set()
    for item in graph["edges"]:
        if item.get("source") not in known or item.get("target") not in known:
            continue
        item.setdefault("type", "depends_on")
        item.setdefault("label", "")
        item.setdefault("metadata", {})
        item.setdefault("id", stable_id(item["source"], item["target"], item["type"], prefix="e"))
        if item["id"] not in seen:
            seen.add(item["id"])
            clean_edges.append(item)
    graph["edges"] = clean_edges
    return graph


def node_ids_by_category(graph: Dict[str, Any], categories: Iterable[str]) -> List[str]:
    cats = set(categories)
    return [n["id"] for n in graph.get("nodes", []) if n.get("category") in cats or n.get("type") in cats]
