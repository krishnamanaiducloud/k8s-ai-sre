"""RBAC permission sunburst — hierarchical role/binding visualization.

Produces sunburst chart data: Subject → Role → Resource → Verbs
to visualize who has access to what across the cluster.
"""

import json
import logging
import threading
from collections import defaultdict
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
    crbs = _kube_json("get clusterrolebindings -o json")
    crs = _kube_json("get clusterroles -o json")
    rbs = _kube_json("get rolebindings --all-namespaces -o json")

    if not crbs or not crs:
        return {"sunburst": {}, "summary": {}}

    # Build role → rules map
    role_rules: Dict[str, List[Dict]] = {}
    if crs:
        for cr in crs.get("items", []):
            name = cr.get("metadata", {}).get("name", "")
            rules = cr.get("rules", [])
            role_rules[name] = rules

    # Build subject → roles → resources hierarchy
    subject_tree: Dict[str, Dict[str, List]] = defaultdict(lambda: defaultdict(list))

    if crbs:
        for crb in crbs.get("items", []):
            role_name = crb.get("roleRef", {}).get("name", "")
            for subj in crb.get("subjects", []):
                subj_key = f"{subj.get('kind', '')}/{subj.get('namespace', '')}/{subj.get('name', '')}"
                rules = role_rules.get(role_name, [])
                for rule in rules:
                    resources = rule.get("resources", ["*"])
                    verbs = rule.get("verbs", ["*"])
                    for res in resources:
                        subject_tree[subj_key][role_name].append(
                            {
                                "resource": res,
                                "verbs": verbs,
                                "api_groups": rule.get("apiGroups", [""]),
                            }
                        )

    # Build sunburst structure
    palette = [
        "#3b82f6",
        "#10b981",
        "#f59e0b",
        "#ef4444",
        "#8b5cf6",
        "#06b6d4",
        "#ec4899",
        "#84cc16",
        "#f97316",
        "#6366f1",
    ]

    subject_children = []
    for subj, roles in list(subject_tree.items())[:30]:
        role_children = []
        for role_name, resources in roles.items():
            res_children = []
            for r in resources[:10]:
                verb_value = len(r["verbs"]) if "*" not in r["verbs"] else 10
                res_children.append(
                    {
                        "name": r["resource"],
                        "value": verb_value,
                        "verbs": r["verbs"],
                    }
                )
            role_children.append(
                {
                    "name": role_name,
                    "value": sum(c["value"] for c in res_children),
                    "children": res_children,
                }
            )
        subject_children.append(
            {
                "name": subj.split("/")[-1],
                "full_id": subj,
                "value": sum(c["value"] for c in role_children),
                "children": role_children,
            }
        )

    subject_children.sort(key=lambda s: -s["value"])

    sunburst = {
        "name": "RBAC",
        "children": subject_children[:20],
        "chart_type": "sunburst",
        "color_palette": palette,
    }

    result = {
        "sunburst": sunburst,
        "summary": {
            "total_subjects": len(subject_tree),
            "total_cluster_roles": len(role_rules),
            "subjects_with_wildcard": sum(
                1
                for roles in subject_tree.values()
                for res_list in roles.values()
                for r in res_list
                if "*" in r.get("verbs", []) or "*" in r.get("resource", "")
            ),
            "most_privileged_subject": subject_children[0]["name"] if subject_children else "",
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_sunburst() -> Dict:
    with _lock:
        return _last.get("sunburst", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
