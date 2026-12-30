"""
Shared helpers for the Insights modules
========================================

Lightweight utilities shared by `insights_features` (features 1-31) and
`insights_debug` (features 32-46). Keeps kubectl invocation, time helpers,
resource-quantity parsing, and cross-feature rollout/rollback analysis in
a single import location.

All helpers gracefully degrade when kubectl is unavailable so features
stay safe to call from any request handler.
"""

import json
import logging
import subprocess
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import kubectl_tool as _kubectl_tool
import k8s_resources as _k8s_res

log = logging.getLogger(__name__)


# kubectlwrappers
#
# Delegated to `kubectl_tool.run_json` / `kubectl_tool.run_text` (refactor
# Phase 2). Local function names + signatures + return contracts preserved
# so all callers (`insights_features.py`, `insights_debug.py`) continue
# unchanged.
#
# Contract notes that are intentionally preserved:
#   - `_kubectl_json` returns an EMPTY DICT `{}` on failure (NOT `None`).
#     Several callers iterate `(rss_json or {}).get("items", [])` so this
#     matters less, but a few do `if data:` truthiness checks where `{}`
#     and `None` behave the same. Keeping `{}` is safest.
#   - `_kubectl_text` returns `""` on failure and is unbounded in length:
#     callers pass it through `.splitlines()` for `kubectl top` output that
#     can exceed 50 kB on a busy cluster. We pass `max_output=0` to disable
#     `kubectl_tool`'s default truncation cap.


def _kubectl_json(args: List[str], timeout: int = 20) -> Dict:
    """Run kubectl with JSON output and return parsed dict (or empty dict on failure)."""
    result = _kubectl_tool.run_json(args, timeout=timeout)
    return result if result is not None else {}


def _kubectl_text(args: List[str], timeout: int = 15) -> str:
    """Run kubectl returning raw stdout (empty string on failure).

    Truncation is disabled (`max_output=0`) because callers (e.g. `kubectl top`
    consumers in `insights_features` / `insights_debug`) `.splitlines()` the
    output and need every line for downstream metrics aggregation.
    """
    return _kubectl_tool.run_text(args, timeout=timeout, max_output=0)


# time/ resource parsers


def _now_iso() -> str:
    """Current UTC time as ISO-8601 string."""
    return _k8s_res.now_iso()


def _parse_resource_qty(val: str) -> float:
    """Convert kubernetes resource quantity (500m, 2Gi, 100) to a float."""
    return _k8s_res.parse_resource_qty(val)


def _minutes_since(iso_ts: str) -> Optional[int]:
    """Return minutes elapsed since ISO timestamp; None if unparseable."""
    if not iso_ts:
        return None
    try:
        t = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        delta = datetime.now(timezone.utc) - t
        return max(0, int(delta.total_seconds() // 60))
    except (ValueError, TypeError):
        return None


# cross-featurerollout / rollback context


def _build_rollback_context(rss_json: Optional[Dict]) -> Tuple[Dict[str, Dict], Dict[str, Dict]]:
    """
    From a ReplicaSet list, build:
      dep_ctx[ns/dep_name] = {
        current_revision, previous_revision, current_rs, previous_rs,
        latest_creation_iso, has_previous_rs, prev_rs_had_replicas
      }
      pod_owner_rs[ns/rs_name] = {
        deployment, ns, revision, creation_iso, replicas, is_current
      }
    The "current" RS is the one with the highest revision number; "previous"
    is the runner-up. `prev_rs_had_replicas` is True if the previous RS still
    has, or recently had, replicas > 0 — i.e. the prior version is the last
    known-good state, making rollback safe.
    """
    dep_ctx: Dict[str, Dict] = {}
    pod_owner_rs: Dict[str, Dict] = {}

    # group RSes by owning deployment
    by_dep: Dict[str, List[Dict]] = {}
    for rs in (rss_json or {}).get("items", []):
        rs_meta = rs.get("metadata") or {}
        rs_ns = rs_meta.get("namespace", "")
        rs_name = rs_meta.get("name", "")
        rs_creation = rs_meta.get("creationTimestamp", "")
        anns = rs_meta.get("annotations") or {}
        try:
            rev = int(anns.get("deployment.kubernetes.io/revision", "0") or "0")
        except (ValueError, TypeError):
            rev = 0
        owner_dep = ""
        for o in rs_meta.get("ownerReferences") or []:
            if o.get("kind") == "Deployment":
                owner_dep = f"{rs_ns}/{o.get('name', '')}"
                break
        spec_replicas = int(((rs.get("spec") or {}).get("replicas")) or 0)
        status_replicas = int(((rs.get("status") or {}).get("replicas")) or 0)
        info = {
            "deployment": owner_dep,
            "ns": rs_ns,
            "rs_name": rs_name,
            "revision": rev,
            "creation_iso": rs_creation,
            "spec_replicas": spec_replicas,
            "status_replicas": status_replicas,
        }
        pod_owner_rs[f"{rs_ns}/{rs_name}"] = info
        if owner_dep:
            by_dep.setdefault(owner_dep, []).append(info)

    for dep_key, rs_list in by_dep.items():
        # sort by revision desc; ties broken by creation time desc
        rs_list.sort(key=lambda r: (r["revision"], r["creation_iso"]), reverse=True)
        current = rs_list[0]
        previous = rs_list[1] if len(rs_list) > 1 else None
        prev_had_reps = bool(previous and (previous["status_replicas"] > 0 or previous["spec_replicas"] > 0))
        # If status_replicas==0 but the RS still exists (within revisionHistoryLimit),
        # rollback is still mechanically possible; flag that separately.
        dep_ctx[dep_key] = {
            "current_revision": current["revision"],
            "previous_revision": previous["revision"] if previous else 0,
            "current_rs": current["rs_name"],
            "previous_rs": previous["rs_name"] if previous else "",
            "latest_creation_iso": current["creation_iso"],
            "has_previous_rs": previous is not None,
            "prev_rs_had_replicas": prev_had_reps,
            "active_rs_count": sum(1 for r in rs_list if r["status_replicas"] > 0),
        }
        # mark current
        current["is_current"] = True
        if previous:
            previous["is_current"] = False

    return dep_ctx, pod_owner_rs
