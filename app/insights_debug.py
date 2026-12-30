"""
Insights Features 32-46 — Correlation & Debugging
==================================================

Single-call cluster scans focused on root-cause analysis: crash loops,
pending pods, endpoint health, ingress path tracing, config-usage maps,
rollout diagnostics, node pressure correlation, resource throttling,
PVC mount diagnostics, DNS health, event timelines, noisy neighbors,
taint/toleration mismatches, owner-chain walking and terminating
resource hunting.

Each function returns a deterministic JSON-serializable dict of the shape:
    {"checked_at": iso, <result arrays>, "summary": {...}}

Shared helpers live in insights_common.
"""

import json
import logging
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from insights_common import (
    _kubectl_json,
    _kubectl_text,
    _now_iso,
    _parse_resource_qty,
    _build_rollback_context,
    _minutes_since,
)

log = logging.getLogger(__name__)


# â”€â”€ 32. Crash Loop Analyzer â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def crash_loop_analyzer() -> Dict:
    """
    Finds pods with restart bursts and classifies the root cause by exit code,
    last-state reason and recent Warning events on the pod.
    Returns: {pods:[{namespace,pod,container,restarts,exit_code,reason,
                     last_message,first_seen,suggestion,severity}], summary}
    """
    out = {"checked_at": _now_iso(), "pods": [], "summary": {}}
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        out["summary"] = {"total": 0, "critical": 0, "oom_victims": 0, "metrics_available": False}
        return out

    # Map pod â†’ recent Warning events (used for secondary hints)
    events = _kubectl_json(["get", "events", "-A", "--field-selector=type=Warning", "-o", "json"])
    evt_by_pod: Dict[str, List[Dict]] = {}
    for e in (events or {}).get("items", []):
        inv = e.get("involvedObject", {}) or {}
        if inv.get("kind") != "Pod":
            continue
        key = f"{inv.get('namespace', '')}/{inv.get('name', '')}"
        evt_by_pod.setdefault(key, []).append(
            {
                "reason": e.get("reason", ""),
                "message": (e.get("message") or "").strip()[:180],
                "count": e.get("count", 1),
            }
        )

    # ReplicaSet â†’ owning Deployment map, plus per-Deployment rollback context.
    # Used to detect "this pod started crashing right after the latest rollout".
    rss = _kubectl_json(["get", "replicasets", "-A", "-o", "json"])
    dep_ctx, pod_owner_rs = _build_rollback_context(rss)
    # StatefulSet/DaemonSet rollback context (no RSes â€” just need the controller name)
    # Pod ownerReferences will surface these directly, so no precomputation needed.

    # Threshold: if the owning RS was created within this many minutes,
    # treat the crash as "right after rollout".
    RECENT_ROLLOUT_MIN = 60

    rows: List[Dict] = []
    oom = 0
    rollback_count = 0
    for p in data.get("items") or []:
        meta = p.get("metadata", {}) or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        key = f"{ns}/{name}"
        statuses = ((p.get("status") or {}).get("containerStatuses")) or []

        # Resolve owner chain: Pod â†’ ReplicaSet â†’ Deployment (or STS/DS directly)
        owner_kind = ""
        owner_name = ""
        controller_kind = ""  # "Deployment" / "StatefulSet" / "DaemonSet"
        controller_name = ""
        for o in meta.get("ownerReferences") or []:
            if not o.get("controller"):
                continue
            owner_kind = o.get("kind", "")
            owner_name = o.get("name", "")
            if owner_kind == "ReplicaSet":
                rs_info = pod_owner_rs.get(f"{ns}/{owner_name}")
                if rs_info and rs_info.get("deployment"):
                    controller_kind = "Deployment"
                    controller_name = rs_info["deployment"].split("/", 1)[-1]
            elif owner_kind in ("StatefulSet", "DaemonSet", "Job"):
                controller_kind = owner_kind
                controller_name = owner_name
            break

        # Compute rollout-recency for this pod's controller
        rollout_age_min: Optional[int] = None
        recent_rollout = False
        if owner_kind == "ReplicaSet":
            rs_info = pod_owner_rs.get(f"{ns}/{owner_name}", {})
            rollout_age_min = _minutes_since(rs_info.get("creation_iso", ""))
            if rollout_age_min is not None and rollout_age_min <= RECENT_ROLLOUT_MIN:
                recent_rollout = True

        # Per-Deployment rollback eligibility
        dep_key = f"{ns}/{controller_name}" if controller_kind == "Deployment" else ""
        dctx = dep_ctx.get(dep_key, {}) if dep_key else {}
        prev_rev = int(dctx.get("previous_revision", 0) or 0)
        cur_rev = int(dctx.get("current_revision", 0) or 0)
        has_prev = bool(dctx.get("has_previous_rs"))

        for cs in statuses:
            restarts = int(cs.get("restartCount", 0) or 0)
            last = (cs.get("lastState") or {}).get("terminated") or {}
            waiting = (cs.get("state") or {}).get("waiting") or {}
            if restarts < 3 and not waiting.get("reason", "").startswith("CrashLoop"):
                continue
            reason = last.get("reason") or waiting.get("reason") or "Unknown"
            exit_code = last.get("exitCode")
            msg = (last.get("message") or waiting.get("message") or "").strip()[:220]

            # Determine severity
            if reason == "OOMKilled":
                oom += 1
                sev = "critical"
                base_suggestion = "Raise memory limit or fix the leak; check heap dumps / dmesg."
            elif restarts >= 20:
                sev = "critical"
                base_suggestion = "Persistent crash loop â€” inspect logs of previous container and recent events."
            elif restarts >= 10:
                sev = "high"
                base_suggestion = "Frequent restarts â€” review liveness probe, startup time, and init dependencies."
            elif exit_code == 1:
                sev = "medium"
                base_suggestion = "Exit 1 â€” check application stack trace in logs."
            elif exit_code == 137:
                sev = "high"
                base_suggestion = "Exit 137 (SIGKILL) â€” usually OOM or node pressure; check resource limits."
            elif exit_code == 143:
                sev = "medium"
                base_suggestion = "Exit 143 (SIGTERM) â€” graceful shutdown mishandled or probe timeout too short."
            else:
                sev = "medium"
                base_suggestion = f"Exit {exit_code} reason={reason}; correlate with events and logs."

            # Decide whether to recommend rollback. We do so when:
            #   (a) this pod is owned by a Deployment whose latest RS is recent
            #       AND a previous revision exists; OR
            #   (b) this pod is owned by a STS/DS that just rolled (we cannot
            #       know rollout time without controller-revisions; we still
            #       suggest rollback as a viable remediation).
            rollback_command = ""
            rollback_recommended = False
            rollback_confidence = ""
            rollback_reason = ""
            if controller_kind == "Deployment" and recent_rollout and has_prev and cur_rev >= 2:
                rollback_command = f"kubectl rollout undo deployment/{controller_name} -n {ns}"
                rollback_recommended = True
                if reason in ("CrashLoopBackOff", "Error", "OOMKilled") or exit_code in (1, 137, 143):
                    rollback_confidence = "high"
                    rollback_reason = (
                        f"Container started crashing within {rollout_age_min}m of "
                        f"the latest rollout (revision {cur_rev}). Previous "
                        f"revision {prev_rev} is the last known-good version."
                    )
                else:
                    rollback_confidence = "medium"
                    rollback_reason = (
                        f"Pod owned by Deployment that rolled out {rollout_age_min}m "
                        f"ago (rev {cur_rev}); rolling back to rev {prev_rev} "
                        f"may restore service while you investigate."
                    )

            if rollback_recommended:
                rollback_count += 1
                suggestion = (
                    f"{base_suggestion} â†’ Rollback recommended ({rollback_confidence} "
                    f"confidence): {rollback_reason} Run: {rollback_command}"
                )
            else:
                suggestion = base_suggestion

            rows.append(
                {
                    "namespace": ns,
                    "pod": name,
                    "container": cs.get("name", ""),
                    "image": (cs.get("image") or "")[:80],
                    "restarts": restarts,
                    "exit_code": exit_code,
                    "reason": reason,
                    "last_message": msg,
                    "ready": bool(cs.get("ready")),
                    "recent_events": evt_by_pod.get(key, [])[:3],
                    "suggestion": suggestion,
                    "severity": sev,
                    # Rollout / rollback context
                    "owner_kind": owner_kind,
                    "owner_name": owner_name,
                    "controller_kind": controller_kind,
                    "controller_name": controller_name,
                    "rollout_age_min": rollout_age_min,
                    "recent_rollout": recent_rollout,
                    "current_revision": cur_rev,
                    "previous_revision": prev_rev,
                    "rollback_command": rollback_command,
                    "rollback_recommended": rollback_recommended,
                    "rollback_confidence": rollback_confidence,
                    "rollback_reason": rollback_reason,
                }
            )

    rows.sort(
        key=lambda r: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(r["severity"], 4),
            -r["restarts"],
        )
    )
    out["pods"] = rows[:150]
    out["summary"] = {
        "total": len(rows),
        "critical": sum(1 for r in rows if r["severity"] == "critical"),
        "high": sum(1 for r in rows if r["severity"] == "high"),
        "medium": sum(1 for r in rows if r["severity"] == "medium"),
        "oom_victims": oom,
        "not_ready": sum(1 for r in rows if not r["ready"]),
        "recent_rollout": sum(1 for r in rows if r.get("recent_rollout")),
        "rollback_recommended": rollback_count,
    }
    return out


# â”€â”€ 33. Pending Pod Inspector â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def pending_pod_inspector() -> Dict:
    """
    Finds pods stuck in Pending and categorizes the scheduling failure.
    Buckets: insufficient-resources, untolerated-taint, pvc-unbound,
             node-selector, affinity, image-pull, other.
    Returns: {pods:[{ns,name,age_s,bucket,reason,message,suggestion,...}], summary}
    """
    out = {"checked_at": _now_iso(), "pods": [], "summary": {}}
    data = _kubectl_json(["get", "pods", "-A", "--field-selector=status.phase=Pending", "-o", "json"])
    if not data:
        out["summary"] = {"total": 0, "buckets": {}}
        return out

    buckets: Dict[str, int] = {}
    rows: List[Dict] = []
    now = datetime.now(timezone.utc)

    for p in data.get("items") or []:
        meta = p.get("metadata", {}) or {}
        status = p.get("status") or {}
        spec = p.get("spec") or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")

        # Parse creationTimestamp for age
        age_s = 0
        try:
            ts = meta.get("creationTimestamp", "")
            if ts:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                age_s = int((now - dt).total_seconds())
        except Exception:
            pass

        # Look at conditions and container statuses
        conds = status.get("conditions") or []
        sched = next((c for c in conds if c.get("type") == "PodScheduled"), None)
        cs = status.get("containerStatuses") or []
        image_waiting = next(
            (c.get("state", {}).get("waiting") for c in cs if (c.get("state") or {}).get("waiting")), None
        )

        reason = ""
        msg = ""
        bucket = "other"
        suggestion = "Describe the pod for full scheduler reason."

        if sched and sched.get("status") == "False":
            reason = sched.get("reason", "") or "Unschedulable"
            msg = (sched.get("message") or "").strip()[:260]
            lm = msg.lower()
            if "insufficient" in lm and ("cpu" in lm or "memory" in lm):
                bucket = "insufficient-resources"
                suggestion = "Scale up nodes or reduce pod requests; check current requests vs node allocatable."
            elif "untolerated taint" in lm or "tainted" in lm:
                bucket = "untolerated-taint"
                suggestion = "Add matching toleration to pod spec or remove node taint."
            elif "unbound" in lm and "persistentvolumeclaim" in lm:
                bucket = "pvc-unbound"
                suggestion = "PVC not bound â€” check StorageClass, provisioner, or PV availability."
            elif (
                "node(s) didn't match pod's node affinity" in lm
                or "node-selector" in lm
                or "didn't match node selector" in lm
            ):
                bucket = "node-selector"
                suggestion = "Node selector/affinity excludes all nodes â€” review the selector or label nodes."
            elif "affinity" in lm or "anti-affinity" in lm:
                bucket = "affinity"
                suggestion = "Affinity/anti-affinity rule cannot be satisfied â€” relax the rule or scale out."
            else:
                bucket = "unschedulable-other"
                suggestion = "Scheduler failure â€” inspect the full message and node capacity."
        elif image_waiting:
            w_reason = image_waiting.get("reason", "") or ""
            w_msg = (image_waiting.get("message") or "").strip()[:260]
            reason = w_reason
            msg = w_msg
            if w_reason in ("ImagePullBackOff", "ErrImagePull", "InvalidImageName"):
                bucket = "image-pull"
                suggestion = "Check image name/tag and pull-secret; verify registry reachability."
            else:
                bucket = "container-waiting"
                suggestion = f"Container waiting: {w_reason}"

        buckets[bucket] = buckets.get(bucket, 0) + 1

        # Resource requests for context
        req_cpu_m = 0
        req_mem_mi = 0
        for c in spec.get("containers") or []:
            req = (c.get("resources") or {}).get("requests") or {}
            if req.get("cpu"):
                req_cpu_m += int(_parse_resource_qty(req["cpu"]) * 1000)
            if req.get("memory"):
                req_mem_mi += int(_parse_resource_qty(req["memory"]) / (1024 * 1024))

        rows.append(
            {
                "namespace": ns,
                "name": name,
                "age_s": age_s,
                "age_h": round(age_s / 3600, 1),
                "bucket": bucket,
                "reason": reason,
                "message": msg,
                "req_cpu_m": req_cpu_m,
                "req_mem_mi": req_mem_mi,
                "node_selector": spec.get("nodeSelector") or {},
                "suggestion": suggestion,
            }
        )

    rows.sort(key=lambda r: -r["age_s"])
    out["pods"] = rows
    out["summary"] = {
        "total": len(rows),
        "long_pending": sum(1 for r in rows if r["age_s"] > 3600),
        "buckets": buckets,
    }
    return out


# â”€â”€ 34. Service Endpoint Health â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def endpoint_health() -> Dict:
    """
    Scans all Services and correlates with EndpointSlices to detect:
    - Services with 0 endpoints
    - Endpoints with not-ready addresses
    - Services whose selector matches no pods
    Returns: {services:[{...}], summary}
    """
    out = {"checked_at": _now_iso(), "services": [], "summary": {}}
    svcs = _kubectl_json(["get", "services", "-A", "-o", "json"])
    slices = _kubectl_json(["get", "endpointslices.discovery.k8s.io", "-A", "-o", "json"])
    legacy_eps = _kubectl_json(["get", "endpoints", "-A", "-o", "json"])
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not svcs:
        out["summary"] = {"total_services": 0, "zero_endpoints": 0, "not_ready": 0, "bad_selector": 0}
        return out

    # Build label index of pods for selector resolution
    pod_labels_by_ns: Dict[str, List[Dict]] = {}
    for p in (pods or {}).get("items", []):
        ns = (p.get("metadata") or {}).get("namespace", "")
        pod_labels_by_ns.setdefault(ns, []).append(
            {
                "name": (p.get("metadata") or {}).get("name", ""),
                "labels": (p.get("metadata") or {}).get("labels") or {},
                "phase": (p.get("status") or {}).get("phase"),
            }
        )

    # Aggregate slices by owning Service
    slice_by_svc: Dict[str, List[Dict]] = {}
    for s in (slices or {}).get("items", []):
        meta = s.get("metadata") or {}
        ns = meta.get("namespace", "")
        owner = (meta.get("labels") or {}).get("kubernetes.io/service-name", "")
        if not owner:
            continue
        key = f"{ns}/{owner}"
        slice_by_svc.setdefault(key, []).append(s)

    # EndpointSlice read permission may be unavailable in older RBAC profiles.
    # Fall back to legacy Endpoints so healthy Services are not reported as
    # broken simply because the app could not list discovery.k8s.io resources.
    legacy_by_svc: Dict[str, Dict[str, int]] = {}
    for ep in (legacy_eps or {}).get("items", []):
        meta = ep.get("metadata") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        ready = not_ready = 0
        for subset in ep.get("subsets", []) or []:
            ready += len(subset.get("addresses", []) or [])
            not_ready += len(subset.get("notReadyAddresses", []) or [])
        legacy_by_svc[key] = {"ready": ready, "not_ready": not_ready}

    rows: List[Dict] = []
    zero = not_ready_cnt = bad_sel = 0
    for svc in svcs.get("items") or []:
        meta = svc.get("metadata") or {}
        spec = svc.get("spec") or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        stype = spec.get("type", "ClusterIP")
        if name in ("kubernetes",) and ns == "default":
            continue  # skip API service itself
        selector = spec.get("selector") or {}

        # Count matching pods by selector
        matching_pods = 0
        if selector:
            for pl in pod_labels_by_ns.get(ns, []):
                if all(pl["labels"].get(k) == v for k, v in selector.items()):
                    matching_pods += 1

        ready = not_ready = 0
        for sl in slice_by_svc.get(f"{ns}/{name}", []):
            for ep in sl.get("endpoints") or []:
                cond = ep.get("conditions") or {}
                if cond.get("ready") is True:
                    ready += len(ep.get("addresses") or [])
                else:
                    not_ready += len(ep.get("addresses") or [])
        if ready == 0 and not_ready == 0 and f"{ns}/{name}" in legacy_by_svc:
            legacy = legacy_by_svc[f"{ns}/{name}"]
            ready = legacy["ready"]
            not_ready = legacy["not_ready"]

        issues = []
        sev = "low"
        if not selector and stype == "ClusterIP":
            # headless / external services without selector â€” informational only
            pass
        elif matching_pods == 0 and selector:
            issues.append("selector matches zero pods")
            bad_sel += 1
            sev = "high"
        if ready == 0 and stype != "ExternalName" and selector:
            issues.append("no ready endpoints")
            zero += 1
            sev = "high"
        if not_ready > 0:
            issues.append(f"{not_ready} not-ready address{'es' if not_ready != 1 else ''}")
            not_ready_cnt += 1
            if sev == "low":
                sev = "medium"

        if not issues:
            continue  # only include services with issues

        rows.append(
            {
                "namespace": ns,
                "name": name,
                "type": stype,
                "selector": selector,
                "ready_endpoints": ready,
                "not_ready_endpoints": not_ready,
                "matching_pods": matching_pods,
                "ports": [
                    {"port": p.get("port"), "target": p.get("targetPort"), "proto": p.get("protocol", "TCP")}
                    for p in (spec.get("ports") or [])
                ][:5],
                "issues": issues,
                "severity": sev,
            }
        )

    rows.sort(key=lambda r: {"high": 0, "medium": 1, "low": 2}.get(r["severity"], 3))
    out["services"] = rows
    out["summary"] = {
        "total_services": len((svcs.get("items") or [])),
        "with_issues": len(rows),
        "zero_endpoints": zero,
        "not_ready": not_ready_cnt,
        "bad_selector": bad_sel,
    }
    return out


# â”€â”€ 35. Ingress Path Trace â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def ingress_path_trace() -> Dict:
    """
    For each Ingress / HTTPRoute, walk the path â†’ service â†’ endpoints chain and
    flag broken links. Also extracts TLS secrets and flags those near expiry
    based on secret metadata (not cryptographic decode â€” uses annotations/time).
    Returns: {ingresses:[...], broken_links:[...], tls:[...], summary}
    """
    out = {"checked_at": _now_iso(), "ingresses": [], "broken_links": [], "tls": [], "summary": {}}
    ings = _kubectl_json(["get", "ingresses.networking.k8s.io", "-A", "-o", "json"])
    svcs = _kubectl_json(["get", "services", "-A", "-o", "json"])
    secrets = _kubectl_json(["get", "secrets", "-A", "-o", "json"])
    if not ings:
        out["summary"] = {"total": 0, "broken": 0, "tls_secrets": 0, "tls_missing": 0}
        return out

    svc_index: Dict[str, Dict] = {}
    for s in (svcs or {}).get("items", []):
        meta = s.get("metadata") or {}
        spec = s.get("spec") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        svc_index[key] = {
            "ports": {str(p.get("name") or p.get("port")): p.get("port") for p in (spec.get("ports") or [])},
            "type": spec.get("type"),
            "selector": spec.get("selector") or {},
        }

    secret_index: Dict[str, Dict] = {}
    for s in (secrets or {}).get("items", []):
        meta = s.get("metadata") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        secret_index[key] = {
            "type": s.get("type"),
            "has_crt": "tls.crt" in (s.get("data") or {}),
            "created": meta.get("creationTimestamp"),
        }

    rows: List[Dict] = []
    broken: List[Dict] = []
    tls_out: List[Dict] = []
    tls_missing_cnt = 0

    for ing in ings.get("items") or []:
        meta = ing.get("metadata") or {}
        spec = ing.get("spec") or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        cls = spec.get("ingressClassName") or (meta.get("annotations") or {}).get("kubernetes.io/ingress.class", "")
        rules_out: List[Dict] = []

        for rule in spec.get("rules") or []:
            host = rule.get("host", "*")
            for path in (rule.get("http") or {}).get("paths") or []:
                backend = (path.get("backend") or {}).get("service") or {}
                bsvc = backend.get("name", "")
                bport = (backend.get("port") or {}).get("number") or (backend.get("port") or {}).get("name", "")
                svc_key = f"{ns}/{bsvc}"
                svc = svc_index.get(svc_key)
                issues = []
                if not bsvc:
                    issues.append("no backend service")
                elif not svc:
                    issues.append(f"service {bsvc} missing")
                else:
                    port_ok = False
                    if isinstance(bport, int):
                        port_ok = bport in svc["ports"].values()
                    else:
                        port_ok = str(bport) in svc["ports"]
                    if not port_ok:
                        issues.append(f"port {bport} not on service")

                link = {
                    "namespace": ns,
                    "ingress": name,
                    "class": cls,
                    "host": host,
                    "path": path.get("path", "/"),
                    "backend_service": bsvc,
                    "backend_port": bport,
                    "issues": issues,
                }
                rules_out.append(link)
                if issues:
                    broken.append(link)

        for tls in spec.get("tls") or []:
            for h in tls.get("hosts") or []:
                sec = tls.get("secretName", "")
                key = f"{ns}/{sec}"
                found = secret_index.get(key)
                tls_out.append(
                    {
                        "namespace": ns,
                        "ingress": name,
                        "host": h,
                        "secret": sec,
                        "secret_exists": found is not None,
                        "has_crt": bool(found and found["has_crt"]),
                        "created": (found or {}).get("created"),
                    }
                )
                if not found:
                    tls_missing_cnt += 1

        rows.append(
            {
                "namespace": ns,
                "name": name,
                "class": cls,
                "rules_count": len(rules_out),
                "rules": rules_out[:10],
                "tls_count": len(spec.get("tls") or []),
                "healthy": not any(r["issues"] for r in rules_out),
            }
        )

    out["ingresses"] = rows
    out["broken_links"] = broken
    out["tls"] = tls_out
    out["summary"] = {
        "total": len(rows),
        "broken": len(broken),
        "tls_secrets": len(tls_out),
        "tls_missing": tls_missing_cnt,
    }
    return out


# â”€â”€ 36. Config Usage Map â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def config_usage_map() -> Dict:
    """
    Maps every ConfigMap and Secret to its consumers (volumes, envFrom, valueFrom).
    Identifies orphans (no consumer) and missing refs (pod references a CM/Secret
    that doesn't exist).
    Returns: {configmaps:[...], secrets:[...], missing_refs:[...], summary}
    """
    out = {"checked_at": _now_iso(), "configmaps": [], "secrets": [], "missing_refs": [], "summary": {}}
    cms = _kubectl_json(["get", "configmaps", "-A", "-o", "json"])
    secs = _kubectl_json(["get", "secrets", "-A", "-o", "json"])
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not (cms or secs) or not pods:
        out["summary"] = {"total_cm": 0, "total_secret": 0, "orphaned_cm": 0, "orphaned_secret": 0, "missing_refs": 0}
        return out

    cm_index: Dict[str, Dict] = {}
    for cm in (cms or {}).get("items", []):
        meta = cm.get("metadata") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        cm_index[key] = {
            "keys": list((cm.get("data") or {}).keys()),
            "consumers": set(),
            "created": meta.get("creationTimestamp"),
        }

    sec_index: Dict[str, Dict] = {}
    for sc in (secs or {}).get("items", []):
        meta = sc.get("metadata") or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        sec_index[key] = {"type": sc.get("type"), "consumers": set(), "created": meta.get("creationTimestamp")}

    missing: List[Dict] = []

    def _consume_cm(ns, ref_name, consumer):
        k = f"{ns}/{ref_name}"
        if k in cm_index:
            cm_index[k]["consumers"].add(consumer)
        else:
            missing.append({"namespace": ns, "kind": "ConfigMap", "ref": ref_name, "consumer": consumer})

    def _consume_sec(ns, ref_name, consumer):
        k = f"{ns}/{ref_name}"
        if k in sec_index:
            sec_index[k]["consumers"].add(consumer)
        else:
            missing.append({"namespace": ns, "kind": "Secret", "ref": ref_name, "consumer": consumer})

    for p in pods.get("items") or []:
        meta = p.get("metadata") or {}
        spec = p.get("spec") or {}
        ns = meta.get("namespace", "")
        pod_ref = f"{meta.get('name', '')}"
        # Volumes
        for v in spec.get("volumes") or []:
            if v.get("configMap"):
                _consume_cm(ns, v["configMap"].get("name", ""), f"pod/{pod_ref}#volume")
            if v.get("secret"):
                _consume_sec(ns, v["secret"].get("secretName", ""), f"pod/{pod_ref}#volume")
            proj = (v.get("projected") or {}).get("sources") or []
            for src in proj:
                if src.get("configMap"):
                    _consume_cm(ns, src["configMap"].get("name", ""), f"pod/{pod_ref}#projected")
                if src.get("secret"):
                    _consume_sec(ns, src["secret"].get("name", ""), f"pod/{pod_ref}#projected")
        # Container envFrom / env.valueFrom
        for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
            for ef in c.get("envFrom") or []:
                if ef.get("configMapRef"):
                    _consume_cm(ns, ef["configMapRef"].get("name", ""), f"pod/{pod_ref}#envFrom")
                if ef.get("secretRef"):
                    _consume_sec(ns, ef["secretRef"].get("name", ""), f"pod/{pod_ref}#envFrom")
            for e in c.get("env") or []:
                vf = e.get("valueFrom") or {}
                if vf.get("configMapKeyRef"):
                    _consume_cm(ns, vf["configMapKeyRef"].get("name", ""), f"pod/{pod_ref}#env")
                if vf.get("secretKeyRef"):
                    _consume_sec(ns, vf["secretKeyRef"].get("name", ""), f"pod/{pod_ref}#env")
        # imagePullSecrets
        for ps in spec.get("imagePullSecrets") or []:
            _consume_sec(ns, ps.get("name", ""), f"pod/{pod_ref}#imagePull")

    cm_rows: List[Dict] = []
    for key, v in cm_index.items():
        ns, n = key.split("/", 1) if "/" in key else ("", key)
        cm_rows.append(
            {
                "namespace": ns,
                "name": n,
                "keys": len(v["keys"]),
                "consumers": sorted(v["consumers"])[:10],
                "consumer_count": len(v["consumers"]),
                "orphaned": not v["consumers"],
            }
        )
    sec_rows: List[Dict] = []
    for key, v in sec_index.items():
        ns, n = key.split("/", 1) if "/" in key else ("", key)
        # Skip SA-autogenerated token secrets in summary noise
        if (v["type"] or "") == "kubernetes.io/service-account-token":
            continue
        sec_rows.append(
            {
                "namespace": ns,
                "name": n,
                "type": v["type"],
                "consumers": sorted(v["consumers"])[:10],
                "consumer_count": len(v["consumers"]),
                "orphaned": not v["consumers"],
            }
        )

    cm_rows.sort(key=lambda r: (not r["orphaned"], r["namespace"], r["name"]))
    sec_rows.sort(key=lambda r: (not r["orphaned"], r["namespace"], r["name"]))

    out["configmaps"] = cm_rows
    out["secrets"] = sec_rows
    out["missing_refs"] = missing
    out["summary"] = {
        "total_cm": len(cm_rows),
        "total_secret": len(sec_rows),
        "orphaned_cm": sum(1 for r in cm_rows if r["orphaned"]),
        "orphaned_secret": sum(1 for r in sec_rows if r["orphaned"]),
        "missing_refs": len(missing),
    }
    return out


# â”€â”€ 37. Deployment Rollout Diagnostics â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def rollout_diagnostics() -> Dict:
    """
    Finds Deployments, StatefulSets and DaemonSets that are not progressing.
    Reports generation mismatches, paused state, stuck replica sets and
    rollout-stalled conditions.
    Returns: {rollouts:[...], summary}
    """
    out = {"checked_at": _now_iso(), "rollouts": [], "summary": {}}
    deps = _kubectl_json(["get", "deployments", "-A", "-o", "json"])
    sts = _kubectl_json(["get", "statefulsets", "-A", "-o", "json"])
    dss = _kubectl_json(["get", "daemonsets", "-A", "-o", "json"])
    rss = _kubectl_json(["get", "replicasets", "-A", "-o", "json"])

    # Build per-Deployment rollback context (current/previous revision, active RS count)
    dep_ctx, _ = _build_rollback_context(rss)
    # Backwards-compatible quick lookup of active-RS count per deployment
    rs_by_owner: Dict[str, int] = {k: v["active_rs_count"] for k, v in dep_ctx.items()}

    rows: List[Dict] = []

    def _analyze_dep(d):
        meta = d.get("metadata") or {}
        spec = d.get("spec") or {}
        status = d.get("status") or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        desired = int(spec.get("replicas", 0) or 0)
        ready = int(status.get("readyReplicas", 0) or 0)
        updated = int(status.get("updatedReplicas", 0) or 0)
        avail = int(status.get("availableReplicas", 0) or 0)
        unavail = int(status.get("unavailableReplicas", 0) or 0)
        gen = int(meta.get("generation", 0) or 0)
        obs_gen = int(status.get("observedGeneration", 0) or 0)
        paused = bool(spec.get("paused"))

        conds = status.get("conditions") or []
        progressing = next((c for c in conds if c.get("type") == "Progressing"), None)
        available = next((c for c in conds if c.get("type") == "Available"), None)

        issues = []
        verdict = "healthy"

        if paused:
            issues.append("paused")
            verdict = "paused"
        if gen != obs_gen:
            issues.append(f"generation drift ({gen} vs observed {obs_gen})")
            verdict = "stalled"
        if progressing and progressing.get("status") != "True":
            reason = progressing.get("reason", "")
            issues.append(f"not progressing: {reason}")
            if reason == "ProgressDeadlineExceeded":
                verdict = "failed"
            elif verdict == "healthy":
                verdict = "degraded"
        if available and available.get("status") != "True":
            issues.append("not available")
            if verdict == "healthy":
                verdict = "degraded"
        if desired > 0 and ready < desired:
            issues.append(f"{ready}/{desired} replicas ready")
            if verdict == "healthy":
                verdict = "degraded"
        if unavail > 0:
            issues.append(f"{unavail} unavailable")
        key = f"{ns}/{name}"
        if rs_by_owner.get(key, 0) >= 2:
            issues.append(f"{rs_by_owner[key]} active ReplicaSets (old RS not scaled down)")
            if verdict == "healthy":
                verdict = "degraded"

        strategy = ((spec.get("strategy") or {}).get("type")) or "RollingUpdate"

        # Rollback context â€” surface "rollback to previous revision" when the
        # latest version is degraded/failed AND a previous revision exists.
        ctx = dep_ctx.get(key, {})
        cur_rev = int(ctx.get("current_revision", 0) or 0)
        prev_rev = int(ctx.get("previous_revision", 0) or 0)
        has_prev = bool(ctx.get("has_previous_rs"))
        prev_had_reps = bool(ctx.get("prev_rs_had_replicas"))
        active_rs = int(ctx.get("active_rs_count", 0) or 0)
        rollout_age_min = _minutes_since(ctx.get("latest_creation_iso", ""))

        rollback_command = ""
        rollback_recommended = False
        rollback_confidence = ""
        rollback_reason = ""

        if verdict in ("failed", "stalled", "degraded") and cur_rev >= 2 and has_prev:
            rollback_command = f"kubectl rollout undo deployment/{name} -n {ns}"
            rollback_recommended = True
            if active_rs >= 2 and prev_had_reps:
                rollback_confidence = "high"
                rollback_reason = (
                    f"Previous revision {prev_rev} still has running pods â€” "
                    f"it is the last known-good state. Safe to rollback."
                )
            elif prev_had_reps:
                rollback_confidence = "high"
                rollback_reason = (
                    f"Previous revision {prev_rev} ran successfully before this "
                    f"rollout. Rollback restores the last known-good version."
                )
            else:
                rollback_confidence = "medium"
                rollback_reason = (
                    f"Revision {prev_rev} exists in history. Verify it was healthy "
                    f"with `kubectl rollout history deployment/{name} -n {ns}` "
                    f"before rolling back."
                )

        if rollback_recommended:
            suggestion = (
                f"Rollback recommended ({rollback_confidence} confidence): {rollback_reason} Run: {rollback_command}"
            )
        elif paused:
            suggestion = f"Rollout is paused. Resume with: kubectl rollout resume deployment/{name} -n {ns}"
        elif verdict == "failed":
            suggestion = "Rollout failed (ProgressDeadlineExceeded). Inspect events and pod logs; fix the image/config and re-apply."
        elif verdict == "stalled":
            suggestion = (
                "Generation drift â€” controller has not observed the latest spec yet. Check controller-manager health."
            )
        elif verdict == "degraded":
            suggestion = "Rollout in progress with not-yet-ready replicas. Watch with: kubectl rollout status."
        else:
            suggestion = ""

        return {
            "kind": "Deployment",
            "namespace": ns,
            "name": name,
            "desired": desired,
            "ready": ready,
            "updated": updated,
            "available": avail,
            "unavailable": unavail,
            "generation": gen,
            "observed_generation": obs_gen,
            "paused": paused,
            "strategy": strategy,
            "active_replicasets": active_rs,
            "current_revision": cur_rev,
            "previous_revision": prev_rev,
            "rollout_age_min": rollout_age_min,
            "progressing_reason": progressing.get("reason", "") if progressing else "",
            "progressing_message": (progressing.get("message") or "")[:200] if progressing else "",
            "issues": issues,
            "verdict": verdict,
            "rollback_command": rollback_command,
            "rollback_recommended": rollback_recommended,
            "rollback_confidence": rollback_confidence,
            "rollback_reason": rollback_reason,
            "suggestion": suggestion,
        }

    for d in (deps or {}).get("items", []):
        rows.append(_analyze_dep(d))

    # StatefulSets
    for s in (sts or {}).get("items", []):
        meta = s.get("metadata") or {}
        spec = s.get("spec") or {}
        status = s.get("status") or {}
        desired = int(spec.get("replicas", 0) or 0)
        ready = int(status.get("readyReplicas", 0) or 0)
        updated = int(status.get("updatedReplicas", 0) or 0)
        gen = int(meta.get("generation", 0) or 0)
        obs_gen = int(status.get("observedGeneration", 0) or 0)
        issues = []
        verdict = "healthy"
        if gen != obs_gen:
            issues.append(f"generation drift ({gen}â†’{obs_gen})")
            verdict = "stalled"
        if desired > 0 and ready < desired:
            issues.append(f"{ready}/{desired} ready")
            if verdict == "healthy":
                verdict = "degraded"
        if updated != desired:
            issues.append(f"{updated}/{desired} updated")
            if verdict == "healthy":
                verdict = "degraded"
        sts_ns = meta.get("namespace", "")
        sts_name = meta.get("name", "")
        sts_rollback_cmd = ""
        sts_rollback_rec = False
        sts_suggestion = ""
        if verdict in ("failed", "stalled", "degraded"):
            sts_rollback_cmd = f"kubectl rollout undo statefulset/{sts_name} -n {sts_ns}"
            sts_rollback_rec = True
            sts_suggestion = (
                f"StatefulSet update is not progressing. Rollback to previous revision: {sts_rollback_cmd} "
                f"(verify history first: kubectl rollout history statefulset/{sts_name} -n {sts_ns})"
            )
        rows.append(
            {
                "kind": "StatefulSet",
                "namespace": sts_ns,
                "name": sts_name,
                "desired": desired,
                "ready": ready,
                "updated": updated,
                "generation": gen,
                "observed_generation": obs_gen,
                "paused": False,
                "strategy": "",
                "issues": issues,
                "verdict": verdict,
                "rollback_command": sts_rollback_cmd,
                "rollback_recommended": sts_rollback_rec,
                "rollback_confidence": "medium" if sts_rollback_rec else "",
                "rollback_reason": "StatefulSet rollout is unhealthy; rollback restores the previous controller revision.",
                "suggestion": sts_suggestion,
                "progressing_reason": "",
                "progressing_message": "",
                "active_replicasets": 0,
                "available": ready,
                "unavailable": max(0, desired - ready),
            }
        )

    # DaemonSets â€” already covered by #30 but we surface rollout failures here
    for d in (dss or {}).get("items", []):
        meta = d.get("metadata") or {}
        status = d.get("status") or {}
        desired = int(status.get("desiredNumberScheduled", 0) or 0)
        ready = int(status.get("numberReady", 0) or 0)
        updated = int(status.get("updatedNumberScheduled", 0) or 0)
        gen = int(meta.get("generation", 0) or 0)
        obs_gen = int(status.get("observedGeneration", 0) or 0)
        issues = []
        verdict = "healthy"
        if gen != obs_gen:
            issues.append(f"generation drift ({gen}â†’{obs_gen})")
            verdict = "stalled"
        if ready < desired:
            issues.append(f"{ready}/{desired} ready")
            verdict = "degraded"
        if updated < desired:
            issues.append(f"{updated}/{desired} updated")
            if verdict == "healthy":
                verdict = "degraded"
        if issues:  # only include DS with problems
            ds_ns = meta.get("namespace", "")
            ds_name = meta.get("name", "")
            ds_rollback_cmd = ""
            ds_rollback_rec = False
            ds_suggestion = ""
            if verdict in ("failed", "stalled", "degraded"):
                ds_rollback_cmd = f"kubectl rollout undo daemonset/{ds_name} -n {ds_ns}"
                ds_rollback_rec = True
                ds_suggestion = (
                    f"DaemonSet update unhealthy. Rollback: {ds_rollback_cmd} "
                    f"(check controller revisions: kubectl rollout history daemonset/{ds_name} -n {ds_ns})"
                )
            rows.append(
                {
                    "kind": "DaemonSet",
                    "namespace": ds_ns,
                    "name": ds_name,
                    "desired": desired,
                    "ready": ready,
                    "updated": updated,
                    "generation": gen,
                    "observed_generation": obs_gen,
                    "paused": False,
                    "strategy": "",
                    "issues": issues,
                    "verdict": verdict,
                    "rollback_command": ds_rollback_cmd,
                    "rollback_recommended": ds_rollback_rec,
                    "rollback_confidence": "medium" if ds_rollback_rec else "",
                    "rollback_reason": "DaemonSet rolling update has unhealthy nodes; rollback reverts to the previous controller revision.",
                    "suggestion": ds_suggestion,
                    "progressing_reason": "",
                    "progressing_message": "",
                    "active_replicasets": 0,
                    "available": ready,
                    "unavailable": max(0, desired - ready),
                }
            )

    # Sort: problems first, then alphabetical
    order = {"failed": 0, "stalled": 1, "degraded": 2, "paused": 3, "healthy": 4}
    rows.sort(key=lambda r: (order.get(r["verdict"], 5), r["namespace"], r["name"]))
    out["rollouts"] = rows
    out["summary"] = {
        "total": len(rows),
        "healthy": sum(1 for r in rows if r["verdict"] == "healthy"),
        "degraded": sum(1 for r in rows if r["verdict"] == "degraded"),
        "stalled": sum(1 for r in rows if r["verdict"] == "stalled"),
        "failed": sum(1 for r in rows if r["verdict"] == "failed"),
        "paused": sum(1 for r in rows if r["verdict"] == "paused"),
        "rollback_recommended": sum(1 for r in rows if r.get("rollback_recommended")),
    }
    return out


# â”€â”€ 38. Node Pressure Correlator â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def node_pressure_correlator() -> Dict:
    """
    Reports node conditions (MemoryPressure, DiskPressure, PIDPressure, NotReady)
    and correlates each pressured node with pods evicted or crash-looping there
    plus recent scheduling events in the same window.
    Returns: {nodes:[...], evicted_pods:[...], summary}
    """
    out = {"checked_at": _now_iso(), "nodes": [], "evicted_pods": [], "summary": {}}
    nodes = _kubectl_json(["get", "nodes", "-o", "json"])
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    events = _kubectl_json(["get", "events", "-A", "-o", "json"])

    # Pressure conditions per node
    rows: List[Dict] = []
    ok_cnt = press_cnt = notready_cnt = 0
    pressure_nodes = set()
    for n in (nodes or {}).get("items", []):
        meta = n.get("metadata") or {}
        name = meta.get("name", "")
        status = n.get("status") or {}
        conds = {c.get("type"): c for c in (status.get("conditions") or [])}
        ready = conds.get("Ready", {}).get("status") == "True"
        mem_pres = conds.get("MemoryPressure", {}).get("status") == "True"
        disk_pres = conds.get("DiskPressure", {}).get("status") == "True"
        pid_pres = conds.get("PIDPressure", {}).get("status") == "True"
        taints = [t.get("key") for t in ((n.get("spec") or {}).get("taints") or [])]

        pressures = []
        if mem_pres:
            pressures.append("MemoryPressure")
        if disk_pres:
            pressures.append("DiskPressure")
        if pid_pres:
            pressures.append("PIDPressure")
        if not ready:
            pressures.append("NotReady")

        cap = status.get("capacity") or {}
        alloc = status.get("allocatable") or {}
        verdict = "ok"
        if pressures:
            verdict = "pressure"
            press_cnt += 1
            pressure_nodes.add(name)
            if not ready:
                notready_cnt += 1
        else:
            ok_cnt += 1

        rows.append(
            {
                "name": name,
                "ready": ready,
                "pressures": pressures,
                "taints": taints,
                "capacity_cpu": cap.get("cpu"),
                "capacity_mem": cap.get("memory"),
                "pods_capacity": int(cap.get("pods", 0) or 0),
                "last_heartbeat": conds.get("Ready", {}).get("lastHeartbeatTime", ""),
                "verdict": verdict,
            }
        )

    # Evicted / terminating pods â€” correlated with nodes
    evicted: List[Dict] = []
    for p in (pods or {}).get("items", []):
        st = p.get("status") or {}
        phase = st.get("phase", "")
        reason = st.get("reason", "")
        meta = p.get("metadata") or {}
        node = (p.get("spec") or {}).get("nodeName", "")
        if phase == "Failed" and reason in ("Evicted", "OutOfMemory", "NodeAffinity"):
            evicted.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "pod": meta.get("name", ""),
                    "node": node,
                    "node_under_pressure": node in pressure_nodes,
                    "reason": reason,
                    "message": (st.get("message") or "")[:200],
                }
            )

    # Warning events about node pressure â€” last N
    press_events: List[Dict] = []
    for e in (events or {}).get("items", []):
        if e.get("type") != "Warning":
            continue
        r = e.get("reason", "")
        if r in (
            "NodeNotReady",
            "EvictionThresholdMet",
            "FreeDiskSpaceFailed",
            "NodeHasDiskPressure",
            "NodeHasMemoryPressure",
            "NodeHasPIDPressure",
            "OutOfDisk",
            "NodeSysctlChange",
        ):
            inv = e.get("involvedObject") or {}
            press_events.append(
                {
                    "node": inv.get("name", ""),
                    "reason": r,
                    "message": (e.get("message") or "")[:220],
                    "count": e.get("count", 1),
                    "last_ts": e.get("lastTimestamp") or e.get("eventTime"),
                }
            )

    rows.sort(key=lambda r: (r["verdict"] != "pressure", r["name"]))
    out["nodes"] = rows
    out["evicted_pods"] = evicted
    out["pressure_events"] = sorted(press_events, key=lambda r: -(r.get("count") or 0))[:40]
    out["summary"] = {
        "total_nodes": len(rows),
        "healthy": ok_cnt,
        "under_pressure": press_cnt,
        "not_ready": notready_cnt,
        "evicted_pods": len(evicted),
        "evicted_on_pressure_nodes": sum(1 for e in evicted if e["node_under_pressure"]),
    }
    return out


# â”€â”€ 39. Resource Throttling Detector â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def resource_throttling_detector() -> Dict:
    """
    Detects three kinds of resource contention victims:
    1. OOMKilled containers (memory limit too low)
    2. CPU throttling â€” derived from pod metrics where cpu usage == limit
    3. Pods with Evicted phase due to resource exhaustion
    Returns: {victims:[...], summary}
    """
    out = {"checked_at": _now_iso(), "victims": [], "summary": {}}
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not pods:
        out["summary"] = {"total": 0, "oom": 0, "evicted": 0, "metrics_available": False}
        return out

    rows: List[Dict] = []
    oom = evicted = 0
    for p in pods.get("items") or []:
        meta = p.get("metadata") or {}
        spec = p.get("spec") or {}
        status = p.get("status") or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")

        # OOMKilled in current or last state
        for cs in status.get("containerStatuses") or []:
            last = (cs.get("lastState") or {}).get("terminated") or {}
            cur = (cs.get("state") or {}).get("terminated") or {}
            for term in (last, cur):
                if term.get("reason") == "OOMKilled":
                    # Find mem limit from spec
                    mem_limit_mi = 0
                    for c in spec.get("containers") or []:
                        if c.get("name") == cs.get("name"):
                            lim = ((c.get("resources") or {}).get("limits") or {}).get("memory")
                            if lim:
                                mem_limit_mi = int(_parse_resource_qty(lim) / (1024 * 1024))
                            break
                    oom += 1
                    rows.append(
                        {
                            "kind": "OOMKilled",
                            "namespace": ns,
                            "pod": name,
                            "container": cs.get("name", ""),
                            "restarts": int(cs.get("restartCount", 0) or 0),
                            "mem_limit_mi": mem_limit_mi,
                            "exit_code": term.get("exitCode"),
                            "finished_at": term.get("finishedAt"),
                            "message": (term.get("message") or "")[:220],
                            "severity": "critical",
                            "suggestion": f"Raise memory limit from {mem_limit_mi}Mi or investigate leak.",
                        }
                    )
                    break  # avoid double-counting last+current if both OOM

        # Evicted phase
        if status.get("phase") == "Failed" and status.get("reason") == "Evicted":
            evicted += 1
            rows.append(
                {
                    "kind": "Evicted",
                    "namespace": ns,
                    "pod": name,
                    "container": "",
                    "restarts": 0,
                    "mem_limit_mi": 0,
                    "exit_code": None,
                    "finished_at": "",
                    "message": (status.get("message") or "")[:220],
                    "severity": "high",
                    "suggestion": "Node pressure â€” reduce requests/limits or scale cluster.",
                }
            )

    # CPU throttling â€” try metrics.k8s.io via kubectl top
    throttled = 0
    metrics_available = False
    try:
        top_out = _kubectl_text(["top", "pod", "-A", "--no-headers"])
        if top_out and "error" not in top_out.lower() and "metrics api" not in top_out.lower():
            metrics_available = True
            # Index: ns, pod, cpu, mem
            top_map: Dict[str, Dict] = {}
            for line in top_out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    top_map[f"{parts[0]}/{parts[1]}"] = {"cpu": parts[2], "mem": parts[3]}
            # Build per-container cpu limit map
            for p in pods.get("items") or []:
                meta = p.get("metadata") or {}
                ns = meta.get("namespace", "")
                name = meta.get("name", "")
                key = f"{ns}/{name}"
                if key not in top_map:
                    continue
                usage = top_map[key]
                cpu_used_m = int(_parse_resource_qty(usage["cpu"]) * 1000) if usage["cpu"] else 0
                lim_m = 0
                for c in (p.get("spec") or {}).get("containers") or []:
                    lim = ((c.get("resources") or {}).get("limits") or {}).get("cpu")
                    if lim:
                        lim_m += int(_parse_resource_qty(lim) * 1000)
                if lim_m > 0 and cpu_used_m >= int(lim_m * 0.95):
                    throttled += 1
                    rows.append(
                        {
                            "kind": "CPU-Throttled",
                            "namespace": ns,
                            "pod": name,
                            "container": "all",
                            "restarts": 0,
                            "mem_limit_mi": 0,
                            "exit_code": None,
                            "finished_at": "",
                            "message": f"CPU usage {cpu_used_m}m / limit {lim_m}m â€” near cap",
                            "severity": "medium",
                            "suggestion": "Raise CPU limit, optimize app or switch to requests-only (no limit).",
                        }
                    )
    except Exception:
        pass

    rows.sort(key=lambda r: {"critical": 0, "high": 1, "medium": 2}.get(r["severity"], 3))
    out["victims"] = rows[:200]
    out["summary"] = {
        "total": len(rows),
        "oom": oom,
        "evicted": evicted,
        "cpu_throttled": throttled,
        "metrics_available": metrics_available,
    }
    return out


# â”€â”€ 40. PVC Mount Diagnostics â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def pvc_mount_diagnostics() -> Dict:
    """
    Detects PVC mount failures on pods by correlating:
    - Pod volumes referencing PVCs
    - Pod Warning events with reason FailedMount / FailedAttachVolume /
      VolumeFailedMount / FailedMapVolume
    - PVC phase (Pending / Lost)
    Returns: {mount_failures:[...], stuck_pvcs:[...], summary}
    """
    out = {"checked_at": _now_iso(), "mount_failures": [], "stuck_pvcs": [], "summary": {}}
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    pvcs = _kubectl_json(["get", "pvc", "-A", "-o", "json"])
    events = _kubectl_json(["get", "events", "-A", "--field-selector=type=Warning", "-o", "json"])

    stuck: List[Dict] = []
    for pvc in (pvcs or {}).get("items", []):
        meta = pvc.get("metadata") or {}
        status = pvc.get("status") or {}
        spec = pvc.get("spec") or {}
        phase = status.get("phase", "")
        if phase in ("Pending", "Lost"):
            stuck.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "phase": phase,
                    "storage_class": spec.get("storageClassName", ""),
                    "access_modes": spec.get("accessModes", []),
                    "requested": (spec.get("resources") or {}).get("requests", {}).get("storage", ""),
                    "age": meta.get("creationTimestamp", ""),
                }
            )

    # Mount-related events
    mount_reasons = {
        "FailedMount",
        "FailedAttachVolume",
        "VolumeFailedMount",
        "FailedMapVolume",
        "FailedUnmount",
        "InvalidDiskCapacity",
    }
    mount_events_by_pod: Dict[str, List[Dict]] = {}
    for e in (events or {}).get("items", []):
        r = e.get("reason", "")
        if r not in mount_reasons:
            continue
        inv = e.get("involvedObject") or {}
        if inv.get("kind") != "Pod":
            continue
        key = f"{inv.get('namespace', '')}/{inv.get('name', '')}"
        mount_events_by_pod.setdefault(key, []).append(
            {
                "reason": r,
                "message": (e.get("message") or "")[:260],
                "count": e.get("count", 1),
                "last_ts": e.get("lastTimestamp") or e.get("eventTime"),
            }
        )

    failures: List[Dict] = []
    for p in (pods or {}).get("items", []):
        meta = p.get("metadata") or {}
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        key = f"{ns}/{name}"
        if key not in mount_events_by_pod:
            continue
        evts = mount_events_by_pod[key]
        pvc_names = []
        for v in (p.get("spec") or {}).get("volumes") or []:
            pc = v.get("persistentVolumeClaim")
            if pc:
                pvc_names.append(pc.get("claimName", ""))
        node = (p.get("spec") or {}).get("nodeName", "")

        # Derive severity
        total_count = sum(e["count"] or 0 for e in evts)
        if total_count >= 20:
            sev = "critical"
        elif total_count >= 5:
            sev = "high"
        else:
            sev = "medium"

        failures.append(
            {
                "namespace": ns,
                "pod": name,
                "node": node,
                "pvcs": pvc_names,
                "event_count": total_count,
                "recent_events": sorted(evts, key=lambda x: -(x["count"] or 0))[:3],
                "severity": sev,
                "suggestion": (
                    "ReadWriteOnce PVC likely claimed by another pod on a different node"
                    if any("already mounted" in (e["message"].lower()) for e in evts)
                    else "Check CSI driver logs and node zone/topology."
                ),
            }
        )

    failures.sort(key=lambda r: {"critical": 0, "high": 1, "medium": 2}.get(r["severity"], 3))
    out["mount_failures"] = failures
    out["stuck_pvcs"] = stuck
    out["summary"] = {
        "stuck_pvcs": len(stuck),
        "mount_failures": len(failures),
        "critical": sum(1 for r in failures if r["severity"] == "critical"),
        "high": sum(1 for r in failures if r["severity"] == "high"),
    }
    return out


# â”€â”€ 41. DNS Health Check â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def dns_health_check() -> Dict:
    """
    Checks CoreDNS / kube-dns deployment health + scans events for DNS-related
    warnings (NXDOMAIN bursts, SERVFAIL) to flag namespaces likely seeing DNS
    problems.
    Returns: {coredns:{...}, dns_events:[...], noisy_namespaces:[...], summary}
    """
    out = {"checked_at": _now_iso(), "coredns": {}, "dns_events": [], "noisy_namespaces": [], "summary": {}}
    deps = _kubectl_json(["get", "deployments", "-n", "kube-system", "-o", "json"])
    pods = _kubectl_json(["get", "pods", "-n", "kube-system", "-o", "json"])
    events = _kubectl_json(["get", "events", "-A", "-o", "json"])

    dns_dep = None
    for d in (deps or {}).get("items", []):
        n = (d.get("metadata") or {}).get("name", "")
        if n in ("coredns", "kube-dns"):
            dns_dep = d
            break

    if dns_dep:
        meta = dns_dep.get("metadata") or {}
        spec = dns_dep.get("spec") or {}
        status = dns_dep.get("status") or {}
        desired = int(spec.get("replicas", 0) or 0)
        ready = int(status.get("readyReplicas", 0) or 0)
        img = ""
        for c in (spec.get("template") or {}).get("spec", {}).get("containers") or []:
            if c.get("name") in ("coredns", "kubedns"):
                img = (c.get("image") or "")[:80]
                break
        out["coredns"] = {
            "name": meta.get("name", ""),
            "image": img,
            "desired": desired,
            "ready": ready,
            "healthy": ready == desired and desired > 0,
            "replicas_healthy_pct": int(round((ready / desired * 100) if desired else 0)),
        }
    else:
        out["coredns"] = {"name": None, "healthy": False, "desired": 0, "ready": 0, "replicas_healthy_pct": 0}

    # Restart count on DNS pods
    restart_total = 0
    for p in (pods or {}).get("items", []):
        labels = (p.get("metadata") or {}).get("labels") or {}
        if labels.get("k8s-app") not in ("kube-dns", "coredns") and (p.get("metadata") or {}).get("name", "").split(
            "-"
        )[0] not in ("coredns", "kube"):
            continue
        for cs in (p.get("status") or {}).get("containerStatuses") or []:
            restart_total += int(cs.get("restartCount", 0) or 0)
    out["coredns"]["total_restarts"] = restart_total

    # DNS-related warning events
    dns_reasons = {"DNSConfigForming", "DNSPolicyMalformed", "FailedToUpdateDNSEntry"}
    dns_msg_hints = (
        "nxdomain",
        "servfail",
        "no such host",
        "lookup ",
        "dns request",
        "tcp connect: connection refused: coredns",
        "i/o timeout",
    )
    noisy: Dict[str, int] = {}
    evt_rows: List[Dict] = []
    for e in (events or {}).get("items", []):
        msg = (e.get("message") or "").lower()
        r = e.get("reason", "")
        hit = r in dns_reasons or any(h in msg for h in dns_msg_hints)
        if not hit:
            continue
        inv = e.get("involvedObject") or {}
        ns = inv.get("namespace", "")
        evt_rows.append(
            {
                "namespace": ns,
                "kind": inv.get("kind", ""),
                "object": inv.get("name", ""),
                "reason": r,
                "message": (e.get("message") or "")[:220],
                "count": e.get("count", 1),
                "type": e.get("type"),
            }
        )
        noisy[ns] = noisy.get(ns, 0) + int(e.get("count", 1) or 1)

    out["dns_events"] = sorted(evt_rows, key=lambda r: -(r["count"] or 0))[:30]
    out["noisy_namespaces"] = sorted(
        [{"namespace": k, "occurrences": v} for k, v in noisy.items()], key=lambda r: -r["occurrences"]
    )[:15]
    out["summary"] = {
        "coredns_healthy": out["coredns"].get("healthy", False),
        "coredns_restarts": restart_total,
        "dns_events": len(evt_rows),
        "noisy_namespaces": len(noisy),
    }
    return out


# â”€â”€ 42. Event Timeline Reconstructor â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def event_timeline(kind: str = "", name: str = "", namespace: str = "", limit: int = 200) -> Dict:
    """
    Builds a chronological timeline for a single entity (or the whole cluster
    when no filter given). Merges Events + pod status transitions into a single
    sequence to visualize what happened when.
    Returns: {target:{...}, timeline:[{ts,type,reason,message,source}], summary}
    """
    out = {
        "checked_at": _now_iso(),
        "target": {"kind": kind, "name": name, "namespace": namespace},
        "timeline": [],
        "summary": {},
    }
    args = ["get", "events", "-o", "json"]
    if namespace:
        args += ["-n", namespace]
    else:
        args.append("-A")
    events = _kubectl_json(args)

    items: List[Dict] = []
    for e in (events or {}).get("items", []):
        inv = e.get("involvedObject") or {}
        if kind and inv.get("kind", "").lower() != kind.lower():
            continue
        if name and inv.get("name", "") != name:
            continue
        ts = e.get("lastTimestamp") or e.get("eventTime") or e.get("firstTimestamp") or ""
        items.append(
            {
                "ts": ts,
                "type": e.get("type"),  # Normal / Warning
                "reason": e.get("reason", ""),
                "message": (e.get("message") or "")[:300],
                "object": f"{inv.get('kind', '')}/{inv.get('name', '')}",
                "namespace": inv.get("namespace", ""),
                "source": "event",
                "count": e.get("count", 1),
            }
        )

    # Pull pod conditions transitions if kind == Pod or name is a pod
    if kind.lower() in ("", "pod") and name:
        pargs = ["get", "pod", name, "-o", "json"]
        if namespace:
            pargs += ["-n", namespace]
        pod = _kubectl_json(pargs)
        if pod and pod.get("kind") == "Pod":
            ns = (pod.get("metadata") or {}).get("namespace", "")
            out["target"]["namespace"] = ns
            for c in (pod.get("status") or {}).get("conditions") or []:
                items.append(
                    {
                        "ts": c.get("lastTransitionTime", ""),
                        "type": "Normal" if c.get("status") == "True" else "Warning",
                        "reason": c.get("reason") or c.get("type", ""),
                        "message": f"Condition {c.get('type')}={c.get('status')}"
                        + (f" â€” {c.get('message', '')[:200]}" if c.get("message") else ""),
                        "object": f"Pod/{name}",
                        "namespace": ns,
                        "source": "status",
                        "count": 1,
                    }
                )
            # Container restarts & state transitions
            for cs in (pod.get("status") or {}).get("containerStatuses") or []:
                last = (cs.get("lastState") or {}).get("terminated") or {}
                if last.get("finishedAt"):
                    items.append(
                        {
                            "ts": last.get("finishedAt"),
                            "type": "Warning",
                            "reason": last.get("reason", "Terminated"),
                            "message": (
                                f"Container {cs.get('name', '')} exited: "
                                f"code={last.get('exitCode')} "
                                f"reason={last.get('reason', '')} "
                                f"{(last.get('message') or '')[:140]}"
                            ),
                            "object": f"Pod/{name}",
                            "namespace": ns,
                            "source": "container",
                            "count": 1,
                        }
                    )

    # Sort chronologically (most recent first); fall back to empty ts last
    items.sort(key=lambda r: r["ts"] or "", reverse=True)
    items = items[:limit]

    warn = sum(1 for i in items if i["type"] == "Warning")
    reasons: Dict[str, int] = {}
    for it in items:
        reasons[it["reason"]] = reasons.get(it["reason"], 0) + (it.get("count") or 1)
    top_reasons = sorted(reasons.items(), key=lambda x: -x[1])[:6]

    out["timeline"] = items
    out["summary"] = {
        "total": len(items),
        "warnings": warn,
        "normal": len(items) - warn,
        "top_reasons": [{"reason": r, "count": c} for r, c in top_reasons],
        "scope": f"{kind or '*'}/{name or '*'} in ns={namespace or '*'}",
    }
    return out


# â”€â”€ 43. Noisy Neighbor Detector â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def noisy_neighbor_detector() -> Dict:
    """
    Per-node hotspot analysis: for each node, find pods that account for an
    outsized share of CPU or memory among co-tenants. Requires metrics-server.
    Returns: {nodes:[{node, top_cpu:[...], top_mem:[...], node_pods}], summary}
    """
    out = {"checked_at": _now_iso(), "nodes": [], "summary": {}}
    top_out = _kubectl_text(["top", "pod", "-A", "--no-headers"])
    if not top_out or "error" in top_out.lower() or "metrics api" in top_out.lower():
        out["summary"] = {"metrics_available": False, "total_nodes": 0, "hot_pods": 0}
        return out
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not pods:
        out["summary"] = {"metrics_available": False, "total_nodes": 0, "hot_pods": 0}
        return out

    # Build pod usage map
    usage: Dict[str, Dict] = {}  # key ns/pod -> {cpu_m, mem_mi}
    for line in top_out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        ns, pod, cpu, mem = parts[0], parts[1], parts[2], parts[3]
        try:
            cpu_m = int(_parse_resource_qty(cpu) * 1000)
            mem_mi = int(_parse_resource_qty(mem) / (1024 * 1024))
        except Exception:
            cpu_m = mem_mi = 0
        usage[f"{ns}/{pod}"] = {"cpu_m": cpu_m, "mem_mi": mem_mi}

    # Group pods by node
    node_pods: Dict[str, List[Dict]] = {}
    for p in pods.get("items") or []:
        meta = p.get("metadata") or {}
        spec = p.get("spec") or {}
        ns = meta.get("namespace", "")
        nm = meta.get("name", "")
        node = spec.get("nodeName", "")
        if not node:
            continue
        u = usage.get(f"{ns}/{nm}", {"cpu_m": 0, "mem_mi": 0})
        node_pods.setdefault(node, []).append(
            {
                "namespace": ns,
                "pod": nm,
                "cpu_m": u["cpu_m"],
                "mem_mi": u["mem_mi"],
            }
        )

    rows: List[Dict] = []
    hot = 0
    for node, plist in node_pods.items():
        total_cpu = sum(p["cpu_m"] for p in plist) or 1
        total_mem = sum(p["mem_mi"] for p in plist) or 1
        for p in plist:
            p["cpu_share_pct"] = round(p["cpu_m"] * 100 / total_cpu, 1)
            p["mem_share_pct"] = round(p["mem_mi"] * 100 / total_mem, 1)
        top_cpu = sorted(plist, key=lambda x: -x["cpu_m"])[:5]
        top_mem = sorted(plist, key=lambda x: -x["mem_mi"])[:5]
        # A pod is "noisy" if it takes >=40% of CPU or memory on its node
        node_hot = sum(1 for p in plist if p["cpu_share_pct"] >= 40 or p["mem_share_pct"] >= 40)
        hot += node_hot
        rows.append(
            {
                "node": node,
                "pod_count": len(plist),
                "total_cpu_m": total_cpu,
                "total_mem_mi": total_mem,
                "hot_count": node_hot,
                "top_cpu": top_cpu,
                "top_mem": top_mem,
            }
        )

    rows.sort(key=lambda r: -r["hot_count"])
    out["nodes"] = rows
    out["summary"] = {
        "metrics_available": True,
        "total_nodes": len(rows),
        "hot_pods": hot,
        "nodes_with_hot_pods": sum(1 for r in rows if r["hot_count"] > 0),
    }
    return out


# â”€â”€ 44. Taint / Toleration Mismatch â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def taint_toleration_mismatch() -> Dict:
    """
    Correlates node taints with pod tolerations to predict scheduling failures
    before they strike. Reports:
    - Pending pods that can't tolerate any node
    - Tainted nodes with no matching tolerations in the cluster
    Returns: {mismatches:[...], node_usage:[...], summary}
    """
    out = {"checked_at": _now_iso(), "mismatches": [], "node_usage": [], "summary": {}}
    nodes = _kubectl_json(["get", "nodes", "-o", "json"])
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not nodes or not pods:
        out["summary"] = {"total_mismatches": 0, "tainted_nodes": 0, "pending_blocked": 0}
        return out

    # Node taints & labels
    node_list: List[Dict] = []
    for n in nodes.get("items") or []:
        name = (n.get("metadata") or {}).get("name", "")
        labels = (n.get("metadata") or {}).get("labels") or {}
        taints = []
        for t in (n.get("spec") or {}).get("taints") or []:
            taints.append(
                {
                    "key": t.get("key"),
                    "value": t.get("value"),
                    "effect": t.get("effect"),  # NoSchedule / PreferNoSchedule / NoExecute
                }
            )
        node_list.append({"name": name, "labels": labels, "taints": taints})

    def _tolerates(tolerations: List[Dict], taint: Dict) -> bool:
        """Does any toleration match the given taint?"""
        for tol in tolerations or []:
            op = tol.get("operator", "Equal")
            if op == "Exists":
                if tol.get("key", "") == "" or tol.get("key") == taint["key"]:
                    # effect must match (or be empty = all effects)
                    if not tol.get("effect") or tol.get("effect") == taint["effect"]:
                        return True
            else:  # Equal
                if (
                    tol.get("key") == taint["key"]
                    and tol.get("value") == taint.get("value")
                    and (not tol.get("effect") or tol.get("effect") == taint["effect"])
                ):
                    return True
        return False

    mismatches: List[Dict] = []
    pending_blocked = 0
    tainted_used: Dict[str, int] = {n["name"]: 0 for n in node_list}

    for p in pods.get("items") or []:
        meta = p.get("metadata") or {}
        spec = p.get("spec") or {}
        status = p.get("status") or {}
        phase = status.get("phase", "")
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        tolerations = spec.get("tolerations") or []
        node_sel = spec.get("nodeSelector") or {}

        # Count usage on its scheduled node
        scheduled = spec.get("nodeName", "")
        if scheduled and scheduled in tainted_used:
            tainted_used[scheduled] += 1

        # Only analyze Pending or Failed pods for mismatch â€” already-scheduled pods clearly fit
        if phase not in ("Pending", "Failed"):
            continue

        # For each node, does the pod satisfy all NoSchedule/NoExecute taints?
        # and does it match the node selector/labels?
        fit = 0
        blocking_taints: List[Dict] = []
        for n in node_list:
            # nodeSelector first
            if node_sel and not all(n["labels"].get(k) == v for k, v in node_sel.items()):
                continue
            blockers = [
                t for t in n["taints"] if t["effect"] in ("NoSchedule", "NoExecute") and not _tolerates(tolerations, t)
            ]
            if not blockers:
                fit += 1
            else:
                blocking_taints.extend(blockers)

        if phase == "Pending" and fit == 0:
            pending_blocked += 1
            # Deduplicate blocker list
            uniq = {(b["key"], b.get("value"), b["effect"]): b for b in blocking_taints}
            mismatches.append(
                {
                    "namespace": ns,
                    "pod": name,
                    "phase": phase,
                    "node_selector": node_sel,
                    "tolerations": tolerations,
                    "blocking_taints": list(uniq.values())[:6],
                    "suggestion": (
                        "Add toleration for "
                        + ", ".join(f"{b['key']}={b.get('value', '')}:{b['effect']}" for b in list(uniq.values())[:3])
                    )
                    if uniq
                    else "Relax nodeSelector",
                }
            )

    # Node usage summary â€” tainted nodes with low utilization are suspects
    node_rows = []
    for n in node_list:
        if not n["taints"]:
            continue
        node_rows.append(
            {
                "node": n["name"],
                "taints": n["taints"],
                "pods_running": tainted_used.get(n["name"], 0),
                "labels_snippet": {k: v for k, v in list(n["labels"].items())[:5]},
            }
        )

    out["mismatches"] = mismatches
    out["node_usage"] = node_rows
    out["summary"] = {
        "total_mismatches": len(mismatches),
        "pending_blocked": pending_blocked,
        "tainted_nodes": len(node_rows),
        "total_nodes": len(node_list),
    }
    return out


# â”€â”€ 45. Owner Chain Walker â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def owner_chain_walker(kind: str, name: str, namespace: str = "") -> Dict:
    """
    Walks ownerReferences up (parents) and children down (pods owned by RS, etc.)
    for a given entity. Useful to answer "why is this pod being recreated?".
    Returns: {root:{...}, ancestors:[...], descendants:[...], summary}
    """
    out = {
        "checked_at": _now_iso(),
        "root": {"kind": kind, "name": name, "namespace": namespace},
        "ancestors": [],
        "descendants": [],
        "summary": {},
    }
    if not kind or not name:
        out["summary"] = {"error": "kind and name required"}
        return out

    def _fetch(k, n, ns):
        args = ["get", k.lower(), n, "-o", "json"]
        if ns:
            args += ["-n", ns]
        return _kubectl_json(args)

    # Walk up â€” collect ownerReferences recursively
    ancestors: List[Dict] = []
    cur_kind, cur_name, cur_ns = kind, name, namespace
    seen = set()
    for _ in range(8):  # cap depth
        if (cur_kind, cur_name, cur_ns) in seen:
            break
        seen.add((cur_kind, cur_name, cur_ns))
        obj = _fetch(cur_kind, cur_name, cur_ns)
        if not obj or not obj.get("metadata"):
            break
        meta = obj.get("metadata") or {}
        refs = meta.get("ownerReferences") or []
        if not refs:
            # top of the chain
            ancestors.append(
                {
                    "kind": cur_kind,
                    "name": cur_name,
                    "namespace": cur_ns,
                    "controller": True,
                    "uid": meta.get("uid"),
                    "labels": {k: v for k, v in list((meta.get("labels") or {}).items())[:5]},
                }
            )
            break
        parent = refs[0]  # follow primary controller
        ancestors.append(
            {
                "kind": cur_kind,
                "name": cur_name,
                "namespace": cur_ns,
                "owner_kind": parent.get("kind"),
                "owner_name": parent.get("name"),
                "controller": bool(parent.get("controller")),
                "uid": meta.get("uid"),
                "labels": {k: v for k, v in list((meta.get("labels") or {}).items())[:5]},
            }
        )
        cur_kind, cur_name = parent.get("kind", ""), parent.get("name", "")
        # ns stays the same except for ClusterRole/etc.

    # Walk down â€” if kind is a controller, list children
    descendants: List[Dict] = []
    if kind.lower() in ("deployment", "statefulset", "daemonset", "replicaset", "job", "cronjob"):
        root = _fetch(kind, name, namespace)
        root_uid = ((root or {}).get("metadata") or {}).get("uid")
        if root_uid:
            # Get all pods and any intermediate RS/Job owned by this
            pods = _kubectl_json(["get", "pods", "-n", namespace or "default", "-o", "json"])
            for p in (pods or {}).get("items", []):
                for o in (p.get("metadata") or {}).get("ownerReferences") or []:
                    if o.get("uid") == root_uid or o.get("name") == name:
                        descendants.append(
                            {
                                "kind": "Pod",
                                "name": (p.get("metadata") or {}).get("name", ""),
                                "namespace": (p.get("metadata") or {}).get("namespace", ""),
                                "phase": (p.get("status") or {}).get("phase"),
                                "ready": all(
                                    cs.get("ready") for cs in ((p.get("status") or {}).get("containerStatuses") or [])
                                ),
                                "restarts": sum(
                                    int(cs.get("restartCount", 0) or 0)
                                    for cs in ((p.get("status") or {}).get("containerStatuses") or [])
                                ),
                            }
                        )
            # Also find intermediate RS owned by the deployment
            if kind.lower() == "deployment":
                rss = _kubectl_json(["get", "rs", "-n", namespace or "default", "-o", "json"])
                for rs in (rss or {}).get("items", []):
                    for o in (rs.get("metadata") or {}).get("ownerReferences") or []:
                        if o.get("uid") == root_uid:
                            status = rs.get("status") or {}
                            descendants.append(
                                {
                                    "kind": "ReplicaSet",
                                    "name": (rs.get("metadata") or {}).get("name", ""),
                                    "namespace": (rs.get("metadata") or {}).get("namespace", ""),
                                    "replicas": int(status.get("replicas", 0) or 0),
                                    "ready": int(status.get("readyReplicas", 0) or 0),
                                }
                            )

    out["ancestors"] = ancestors
    out["descendants"] = descendants
    out["summary"] = {
        "ancestors": len(ancestors),
        "descendants": len(descendants),
        "depth": len(ancestors),
    }
    return out


# â”€â”€ 46. Terminating Resource Hunter â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def terminating_resource_hunter() -> Dict:
    """
    Finds namespaces, pods, PVs and generic resources stuck in Terminating state
    and identifies the blocking finalizer(s).
    Returns: {pods:[...], namespaces:[...], pvs:[...], summary}
    """
    out = {"checked_at": _now_iso(), "pods": [], "namespaces": [], "pvs": [], "summary": {}}
    now = datetime.now(timezone.utc)

    def _age(ts: str) -> int:
        try:
            dt = datetime.fromisoformat((ts or "").replace("Z", "+00:00"))
            return int((now - dt).total_seconds())
        except Exception:
            return 0

    # Pods with deletionTimestamp set
    pods = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    pod_rows: List[Dict] = []
    for p in (pods or {}).get("items", []):
        meta = p.get("metadata") or {}
        if not meta.get("deletionTimestamp"):
            continue
        age = _age(meta.get("deletionTimestamp", ""))
        sev = "critical" if age > 3600 else "high" if age > 300 else "medium"
        pod_rows.append(
            {
                "namespace": meta.get("namespace", ""),
                "name": meta.get("name", ""),
                "deletion_ts": meta.get("deletionTimestamp"),
                "stuck_for_s": age,
                "finalizers": meta.get("finalizers", []) or [],
                "grace_period_s": meta.get("deletionGracePeriodSeconds"),
                "node": (p.get("spec") or {}).get("nodeName", ""),
                "severity": sev,
                "suggestion": (
                    "Force delete with --grace-period=0 --force"
                    if age > 600
                    else "Wait briefly, then check finalizer controllers."
                ),
            }
        )

    # Namespaces stuck Terminating
    nss = _kubectl_json(["get", "ns", "-o", "json"])
    ns_rows: List[Dict] = []
    for n in (nss or {}).get("items", []):
        meta = n.get("metadata") or {}
        status = n.get("status") or {}
        if status.get("phase") != "Terminating":
            continue
        age = _age(meta.get("deletionTimestamp", ""))
        ns_rows.append(
            {
                "name": meta.get("name", ""),
                "deletion_ts": meta.get("deletionTimestamp"),
                "stuck_for_s": age,
                "finalizers": (n.get("spec") or {}).get("finalizers", []),
                "conditions": [
                    {
                        "type": c.get("type"),
                        "status": c.get("status"),
                        "reason": c.get("reason"),
                        "message": (c.get("message") or "")[:200],
                    }
                    for c in (status.get("conditions") or [])
                ][:4],
                "suggestion": "Remove blocking finalizer via kubectl patch (use only after confirming downstream controller is healthy)",
            }
        )

    # PersistentVolumes stuck Terminating
    pvs = _kubectl_json(["get", "pv", "-o", "json"])
    pv_rows: List[Dict] = []
    for pv in (pvs or {}).get("items", []):
        meta = pv.get("metadata") or {}
        if not meta.get("deletionTimestamp"):
            continue
        age = _age(meta.get("deletionTimestamp", ""))
        pv_rows.append(
            {
                "name": meta.get("name", ""),
                "deletion_ts": meta.get("deletionTimestamp"),
                "stuck_for_s": age,
                "finalizers": meta.get("finalizers", []) or [],
                "storage_class": (pv.get("spec") or {}).get("storageClassName", ""),
                "reclaim_policy": (pv.get("spec") or {}).get("persistentVolumeReclaimPolicy"),
                "claim": ((pv.get("spec") or {}).get("claimRef") or {}).get("name", ""),
                "suggestion": "Check CSI driver and remove finalizer kubernetes.io/pv-protection only if storage is already reclaimed.",
            }
        )

    pod_rows.sort(key=lambda r: -r["stuck_for_s"])
    out["pods"] = pod_rows
    out["namespaces"] = ns_rows
    out["pvs"] = pv_rows
    out["summary"] = {
        "stuck_pods": len(pod_rows),
        "stuck_namespaces": len(ns_rows),
        "stuck_pvs": len(pv_rows),
        "total": len(pod_rows) + len(ns_rows) + len(pv_rows),
        "long_stuck": sum(1 for r in pod_rows if r["stuck_for_s"] > 3600)
        + sum(1 for r in ns_rows if r["stuck_for_s"] > 3600)
        + sum(1 for r in pv_rows if r["stuck_for_s"] > 3600),
    }
    return out
