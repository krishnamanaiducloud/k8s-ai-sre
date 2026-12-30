"""
Cluster Config Diff — Side-by-side comparison of Kubernetes configs.

Capabilities:
- Compare configs between namespaces (same cluster)
- Compare configs between clusters (multi-context)
- Diff deployments, configmaps, secrets (metadata only), services
- Highlight additions, deletions, modifications
- Export diff report
"""

import json
import logging
import os
import subprocess

import kubectl_tool as _kubectl_tool
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("CLUSTER_DIFF_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_diff: Optional[Dict] = None

_DIFFABLE_RESOURCES = [
    "deployments",
    "statefulsets",
    "daemonsets",
    "services",
    "configmaps",
    "serviceaccounts",
    "networkpolicies",
    "horizontalpodautoscalers",
    "poddisruptionbudgets",
]


def _kubectl(cmd: str, timeout: int = 15) -> str:
    """Run kubectl command string."""
    result = _kubectl_tool.run_text(cmd, timeout=timeout)
    return result if result else "ERROR: kubectl command failed"


def _kubectl_json(cmd: str, timeout: int = 15) -> Optional[Dict]:
    """Run kubectl command string expecting JSON."""
    return _kubectl_tool.run_json(cmd, timeout=timeout)


def _normalize_resource(item: Dict) -> Dict:
    """Strip volatile fields for clean comparison."""
    clean = json.loads(json.dumps(item))

    # Remove metadata noise
    meta = clean.get("metadata", {})
    for key in [
        "uid",
        "resourceVersion",
        "creationTimestamp",
        "generation",
        "managedFields",
        "selfLink",
        "annotations",
    ]:
        meta.pop(key, None)

    # Remove status entirely
    clean.pop("status", None)

    return clean


def _compare_items(left: Dict, right: Dict) -> Dict:
    """Deep-compare two normalized resource dicts."""
    diffs = []

    def _compare(path: str, a, b):
        if type(a) is not type(b):
            diffs.append({"path": path, "type": "modified", "left": str(a)[:200], "right": str(b)[:200]})
            return
        if isinstance(a, dict):
            all_keys = set(list(a.keys()) + list(b.keys()))
            for k in sorted(all_keys):
                if k not in a:
                    diffs.append({"path": f"{path}.{k}", "type": "added", "right": str(b[k])[:200]})
                elif k not in b:
                    diffs.append({"path": f"{path}.{k}", "type": "removed", "left": str(a[k])[:200]})
                else:
                    _compare(f"{path}.{k}", a[k], b[k])
        elif isinstance(a, list):
            if len(a) != len(b):
                diffs.append(
                    {"path": path, "type": "modified", "left": f"[{len(a)} items]", "right": f"[{len(b)} items]"}
                )
            else:
                for i, (x, y) in enumerate(zip(a, b)):
                    _compare(f"{path}[{i}]", x, y)
        elif a != b:
            diffs.append({"path": path, "type": "modified", "left": str(a)[:200], "right": str(b)[:200]})

    _compare("", left, right)
    return diffs


# NamespaceDiff


def diff_namespaces(ns_left: str, ns_right: str, resource_types: List[str] = None) -> Dict:
    """Compare resources between two namespaces in the same cluster."""
    if not _ENABLED:
        return {"error": "Cluster diff is disabled. Set CLUSTER_DIFF_ENABLED=true."}

    now = datetime.now(timezone.utc).isoformat()
    resources = resource_types or _DIFFABLE_RESOURCES
    diff_result = {
        "ts": now,
        "mode": "namespace",
        "left": ns_left,
        "right": ns_right,
        "resources": [],
        "total_only_left": 0,
        "total_only_right": 0,
        "total_modified": 0,
        "total_identical": 0,
    }

    for res_type in resources:
        left_data = _kubectl_json(f"kubectl get {res_type} -n {ns_left} -o json 2>/dev/null")
        right_data = _kubectl_json(f"kubectl get {res_type} -n {ns_right} -o json 2>/dev/null")

        left_items = {i["metadata"]["name"]: _normalize_resource(i) for i in (left_data or {}).get("items", [])}
        right_items = {i["metadata"]["name"]: _normalize_resource(i) for i in (right_data or {}).get("items", [])}

        all_names = sorted(set(list(left_items.keys()) + list(right_items.keys())))

        for name in all_names:
            in_left = name in left_items
            in_right = name in right_items

            if in_left and not in_right:
                diff_result["resources"].append(
                    {
                        "type": res_type,
                        "name": name,
                        "status": "only_left",
                        "diffs": [],
                    }
                )
                diff_result["total_only_left"] += 1
            elif in_right and not in_left:
                diff_result["resources"].append(
                    {
                        "type": res_type,
                        "name": name,
                        "status": "only_right",
                        "diffs": [],
                    }
                )
                diff_result["total_only_right"] += 1
            else:
                diffs = _compare_items(left_items[name], right_items[name])
                if diffs:
                    diff_result["resources"].append(
                        {
                            "type": res_type,
                            "name": name,
                            "status": "modified",
                            "diffs": diffs[:20],
                            "diff_count": len(diffs),
                        }
                    )
                    diff_result["total_modified"] += 1
                else:
                    diff_result["total_identical"] += 1

    with _lock:
        global _last_diff
        _last_diff = diff_result

    return diff_result


# ClusterDiff (Multi-Context)


def diff_clusters(
    context_left: str, context_right: str, namespace: str = "default", resource_types: List[str] = None
) -> Dict:
    """Compare resources between two cluster contexts."""
    if not _ENABLED:
        return {"error": "Cluster diff is disabled."}

    now = datetime.now(timezone.utc).isoformat()
    resources = resource_types or _DIFFABLE_RESOURCES
    diff_result = {
        "ts": now,
        "mode": "cluster",
        "left": f"{context_left}/{namespace}",
        "right": f"{context_right}/{namespace}",
        "resources": [],
        "total_only_left": 0,
        "total_only_right": 0,
        "total_modified": 0,
        "total_identical": 0,
    }

    for res_type in resources:
        left_data = _kubectl_json(f"kubectl get {res_type} -n {namespace} --context={context_left} -o json 2>/dev/null")
        right_data = _kubectl_json(
            f"kubectl get {res_type} -n {namespace} --context={context_right} -o json 2>/dev/null"
        )

        left_items = {i["metadata"]["name"]: _normalize_resource(i) for i in (left_data or {}).get("items", [])}
        right_items = {i["metadata"]["name"]: _normalize_resource(i) for i in (right_data or {}).get("items", [])}

        all_names = sorted(set(list(left_items.keys()) + list(right_items.keys())))

        for name in all_names:
            in_left = name in left_items
            in_right = name in right_items

            if in_left and not in_right:
                diff_result["resources"].append(
                    {
                        "type": res_type,
                        "name": name,
                        "status": "only_left",
                        "diffs": [],
                    }
                )
                diff_result["total_only_left"] += 1
            elif in_right and not in_left:
                diff_result["resources"].append(
                    {
                        "type": res_type,
                        "name": name,
                        "status": "only_right",
                        "diffs": [],
                    }
                )
                diff_result["total_only_right"] += 1
            else:
                diffs = _compare_items(left_items[name], right_items[name])
                if diffs:
                    diff_result["resources"].append(
                        {
                            "type": res_type,
                            "name": name,
                            "status": "modified",
                            "diffs": diffs[:20],
                            "diff_count": len(diffs),
                        }
                    )
                    diff_result["total_modified"] += 1
                else:
                    diff_result["total_identical"] += 1

    with _lock:
        global _last_diff
        _last_diff = diff_result

    return diff_result


# DeploymentDiff


def diff_deployment_revisions(namespace: str, deployment: str) -> Dict:
    """Compare current vs previous revision of a deployment."""
    now = datetime.now(timezone.utc).isoformat()

    # Get current deployment
    current = _kubectl_json(f"kubectl get deployment {deployment} -n {namespace} -o json")
    if not current:
        return {"error": f"Deployment {deployment} not found in {namespace}"}

    # Get rollout history
    history_raw = _kubectl(f"kubectl rollout history deployment/{deployment} -n {namespace}")

    # Get previous revision details
    revisions = []
    if history_raw and not history_raw.startswith("ERROR"):
        import re

        for line in history_raw.splitlines():
            match = re.match(r"^(\d+)", line.strip())
            if match:
                revisions.append(int(match.group(1)))

    result = {
        "ts": now,
        "mode": "deployment_revision",
        "namespace": namespace,
        "deployment": deployment,
        "current_revision": revisions[-1] if revisions else None,
        "previous_revision": revisions[-2] if len(revisions) > 1 else None,
        "total_revisions": len(revisions),
        "has_previous": len(revisions) > 1,
        "changes": [],
    }

    if len(revisions) > 1:
        prev_rev = revisions[-2]
        prev_detail = _kubectl(f"kubectl rollout history deployment/{deployment} -n {namespace} --revision={prev_rev}")
        curr_detail = _kubectl(
            f"kubectl rollout history deployment/{deployment} -n {namespace} --revision={revisions[-1]}"
        )

        # Extract images from each
        def extract_images(text):
            imgs = []
            for line in text.splitlines():
                if "Image:" in line:
                    imgs.append(line.strip())
            return imgs

        prev_images = extract_images(prev_detail)
        curr_images = extract_images(curr_detail)

        if prev_images != curr_images:
            result["changes"].append(
                {
                    "field": "container_images",
                    "previous": prev_images,
                    "current": curr_images,
                }
            )

    return result


# Summary


def get_summary() -> Dict:
    with _lock:
        if _last_diff:
            return {
                "scanned": True,
                "ts": _last_diff["ts"],
                "mode": _last_diff["mode"],
                "left": _last_diff["left"],
                "right": _last_diff["right"],
                "total_only_left": _last_diff["total_only_left"],
                "total_only_right": _last_diff["total_only_right"],
                "total_modified": _last_diff["total_modified"],
                "total_identical": _last_diff["total_identical"],
            }
    return {"scanned": False}


def get_report() -> Optional[Dict]:
    with _lock:
        return _last_diff


def build_llm_summary() -> str:
    s = get_summary()
    if not s.get("scanned"):
        return "CLUSTER DIFF: No diff performed yet."
    lines = [
        "CLUSTER CONFIG DIFF:",
        f"  Mode: {s['mode']}, Left: {s['left']}, Right: {s['right']}",
        f"  Only in left: {s['total_only_left']}, Only in right: {s['total_only_right']}",
        f"  Modified: {s['total_modified']}, Identical: {s['total_identical']}",
    ]
    return "\n".join(lines)
