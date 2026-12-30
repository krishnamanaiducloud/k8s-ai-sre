"""Architecture comparison and migration planning."""

from __future__ import annotations

from typing import Any, Dict, List


def _node_key(node: Dict[str, Any]) -> str:
    return f"{node.get('type')}::{str(node.get('label') or '').lower()}"


def compare(current: Dict[str, Any], target: Dict[str, Any]) -> Dict[str, Any]:
    current_nodes = {_node_key(n): n for n in current.get("nodes", [])}
    target_nodes = {_node_key(n): n for n in target.get("nodes", [])}
    current_edges = {(e.get("source"), e.get("target"), e.get("type")): e for e in current.get("edges", [])}
    target_edges = {(e.get("source"), e.get("target"), e.get("type")): e for e in target.get("edges", [])}

    added_nodes = [target_nodes[k] for k in sorted(set(target_nodes) - set(current_nodes))]
    removed_nodes = [current_nodes[k] for k in sorted(set(current_nodes) - set(target_nodes))]
    common = sorted(set(current_nodes) & set(target_nodes))
    changed_nodes = []
    for key in common:
        c = current_nodes[key]
        t = target_nodes[key]
        changes = {}
        for field in ("category", "provider", "platform"):
            if c.get(field) != t.get(field):
                changes[field] = {"from": c.get(field), "to": t.get(field)}
        if c.get("metadata", {}) != t.get("metadata", {}):
            changes["metadata"] = {"from": c.get("metadata", {}), "to": t.get("metadata", {})}
        if changes:
            changed_nodes.append({"current": c, "target": t, "changes": changes})

    added_edges = [target_edges[k] for k in sorted(set(target_edges) - set(current_edges))]
    removed_edges = [current_edges[k] for k in sorted(set(current_edges) - set(target_edges))]
    migration_plan: List[str] = []
    for node in added_nodes:
        migration_plan.append(f"Add {node.get('type')} `{node.get('label')}` and wire it into the platform graph.")
    for node in changed_nodes:
        migration_plan.append(f"Update `{node['target'].get('label')}`: {', '.join(node['changes'].keys())}.")
    for edge in added_edges[:10]:
        migration_plan.append(f"Create relationship {edge.get('source')} -> {edge.get('target')} ({edge.get('type')}).")
    for node in removed_nodes:
        migration_plan.append(f"Retire `{node.get('label')}` after dependency and data migration checks.")
    if not migration_plan:
        migration_plan.append("No structural migration required; validate sizing, policy, and operational metadata.")

    risk_score = min(100, len(added_nodes) * 7 + len(removed_nodes) * 9 + len(changed_nodes) * 5 + len(added_edges) * 2)
    effort_days = max(
        1, round((len(added_nodes) * 1.5 + len(changed_nodes) + len(removed_nodes) * 1.2 + len(added_edges) * 0.2), 1)
    )
    visual_diff = {
        "added_node_ids": [n.get("id") for n in added_nodes],
        "removed_node_ids": [n.get("id") for n in removed_nodes],
        "changed_node_ids": [n["target"].get("id") for n in changed_nodes],
        "added_edge_ids": [e.get("id") for e in added_edges],
        "removed_edge_ids": [e.get("id") for e in removed_edges],
    }
    return {
        "summary": {
            "added_nodes": len(added_nodes),
            "removed_nodes": len(removed_nodes),
            "changed_nodes": len(changed_nodes),
            "added_edges": len(added_edges),
            "removed_edges": len(removed_edges),
        },
        "visual_diff": visual_diff,
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "changed_nodes": changed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "migration_plan": migration_plan,
        "risk_report": {
            "risk_score": risk_score,
            "level": "high" if risk_score >= 70 else "medium" if risk_score >= 35 else "low",
            "drivers": [
                "Data/stateful changes require backup and restore validation."
                if any(n.get("category") in ("data", "messaging") for n in added_nodes + removed_nodes)
                else "",
                "Security and networking changes require policy review."
                if any(n.get("category") in ("security", "network") for n in added_nodes + removed_nodes)
                else "",
                "GitOps rollout should be staged by namespace and environment.",
            ],
        },
        "effort_estimate": {
            "engineering_days": effort_days,
            "confidence": "medium",
        },
    }
