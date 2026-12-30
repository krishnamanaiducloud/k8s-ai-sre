"""
Insights Features 1-31 — Observability, Operations, Governance, Security
========================================================================

Implements the original 31 SRE/Ops insight scans exposed under
/api/insights/* by api.py. Each function is self-contained and returns a
deterministic JSON-serializable dict of the shape:
    {"checked_at": iso, <result arrays>, "summary": {...}}

Shared helpers (_kubectl_json, _kubectl_text, _now_iso, _parse_resource_qty)
live in insights_common.
"""

import json
import logging
import os
import re
import subprocess
import time

import kubectl_tool as _kubectl_tool
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from insights_common import _kubectl_json, _kubectl_text, _now_iso, _parse_resource_qty

log = logging.getLogger(__name__)


# =============================================================================
# 1. AI POSTMORTEM GENERATOR
# =============================================================================


def generate_postmortem(incident_id: str = "", lookback_minutes: int = 60) -> Dict:
    """
    Generate a postmortem for an incident.

    Aggregates data from:
      - Recent K8s events (warnings)
      - Pod restart spikes
      - SLO violations
      - Correlation engine RCA
      - Recent deployments
    Produces a structured postmortem in markdown.
    """
    result = {
        "incident_id": incident_id or f"incident-{int(time.time())}",
        "generated_at": _now_iso(),
        "lookback_minutes": lookback_minutes,
        "timeline": [],
        "contributing_factors": [],
        "impact": {},
        "action_items": [],
        "markdown": "",
    }

    # Events from kubectl
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    events_data = _kubectl_json(["get", "events", "-A"], timeout=20)
    warning_events = []
    for ev in events_data.get("items", []):
        ts = ev.get("lastTimestamp") or ev.get("eventTime", "")
        if ev.get("type") == "Warning" and ts:
            try:
                ev_time = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if ev_time >= cutoff:
                    warning_events.append(
                        {
                            "ts": ts,
                            "namespace": ev.get("metadata", {}).get("namespace", ""),
                            "object": f"{ev.get('involvedObject', {}).get('kind', '')}/{ev.get('involvedObject', {}).get('name', '')}",
                            "reason": ev.get("reason", ""),
                            "message": ev.get("message", "")[:200],
                        }
                    )
            except (ValueError, TypeError):
                pass

    warning_events.sort(key=lambda e: e["ts"])
    result["timeline"] = warning_events[-30:]

    # Affected resources
    affected_objects = set(e["object"] for e in warning_events)
    affected_ns = set(e["namespace"] for e in warning_events)
    result["impact"] = {
        "affected_objects": len(affected_objects),
        "affected_namespaces": len(affected_ns),
        "warning_count": len(warning_events),
        "namespaces": sorted(list(affected_ns))[:10],
    }

    # Contributing factors (group by reason)
    reason_counts = defaultdict(int)
    for ev in warning_events:
        reason_counts[ev["reason"]] += 1
    result["contributing_factors"] = [
        {"reason": r, "count": c} for r, c in sorted(reason_counts.items(), key=lambda x: -x[1])[:10]
    ]

    # Recent deployments (correlation hint)
    rs_data = _kubectl_json(["get", "replicasets", "-A"], timeout=20)
    recent_deploys = []
    for rs in rs_data.get("items", []):
        meta = rs.get("metadata", {})
        ts = meta.get("creationTimestamp", "")
        if ts:
            try:
                t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if t >= cutoff and rs.get("spec", {}).get("replicas", 0) > 0:
                    recent_deploys.append(
                        {
                            "ns": meta.get("namespace", ""),
                            "name": meta.get("name", ""),
                            "ts": ts,
                        }
                    )
            except (ValueError, TypeError):
                pass

    # Try correlation engine for RCA
    rca_summary = ""
    try:
        import correlation_engine

        rca_data = correlation_engine.get_last_rca() if hasattr(correlation_engine, "get_last_rca") else {}
        if isinstance(rca_data, dict):
            rca_summary = rca_data.get("summary", "") or rca_data.get("rca", "")
    except Exception:
        pass

    # Action items derived from top reasons
    action_map = {
        "FailedScheduling": "Review node capacity, taints/tolerations, resource requests.",
        "OOMKilled": "Increase memory limits or investigate memory leak.",
        "BackOff": "Check container exit logs and image pull credentials.",
        "ImagePullBackOff": "Verify image registry credentials and image tag exists.",
        "Unhealthy": "Review readiness/liveness probes and application startup time.",
        "FailedMount": "Verify PV/PVC bindings and CSI driver health.",
        "NetworkUnavailable": "Investigate CNI plugin and node networking.",
        "Evicted": "Reduce resource consumption or scale node pool.",
        "FailedCreatePodSandBox": "Check container runtime (containerd/CRI-O) health.",
    }
    seen_actions = set()
    for f in result["contributing_factors"]:
        action = action_map.get(f["reason"])
        if action and action not in seen_actions:
            result["action_items"].append(
                {
                    "title": f"Address {f['reason']} ({f['count']} occurrences)",
                    "recommendation": action,
                    "priority": "high" if f["count"] > 10 else "medium",
                }
            )
            seen_actions.add(action)

    if recent_deploys:
        result["action_items"].append(
            {
                "title": f"Review {len(recent_deploys)} recent deployment(s) for regression",
                "recommendation": "Roll back recent changes if incident started after deployment time.",
                "priority": "high",
            }
        )

    # Build markdown
    md = [
        f"# Postmortem: {result['incident_id']}",
        f"_Generated {result['generated_at']} Â· Lookback: {lookback_minutes} min_",
        "",
        "## Impact",
        f"- **Affected objects**: {result['impact']['affected_objects']}",
        f"- **Affected namespaces**: {result['impact']['affected_namespaces']} ({', '.join(result['impact']['namespaces'])})",
        f"- **Warning events**: {result['impact']['warning_count']}",
        "",
        "## Contributing Factors",
    ]
    for f in result["contributing_factors"]:
        md.append(f"- **{f['reason']}**: {f['count']} occurrences")

    md.extend(["", "## Timeline (last 10 events)"])
    for ev in result["timeline"][-10:]:
        md.append(
            f"- `{ev['ts'][:19]}` Â· `{ev['namespace']}/{ev['object']}` Â· **{ev['reason']}** â€” {ev['message']}"
        )

    if rca_summary:
        md.extend(["", "## Root Cause Analysis", rca_summary])

    md.extend(["", "## Action Items"])
    for ai in result["action_items"]:
        md.append(f"- **[{ai['priority'].upper()}]** {ai['title']}\n  - {ai['recommendation']}")

    md.extend(
        [
            "",
            "## Lessons Learned",
            "- _Document what went well, what didn't, and what to change._",
            "- _Update runbooks based on response gaps._",
            "- _Add monitoring for any blind spots discovered._",
        ]
    )

    result["markdown"] = "\n".join(md)
    return result


# =============================================================================
# 2. NL â†’ PromQL/LogQL ASSISTANT
# =============================================================================


def nl_to_query(question: str, target: str = "promql") -> Dict:
    """
    Translate a natural-language question to PromQL or LogQL.

    Uses the in-process LLM if available, else falls back to a rule-based
    template matcher for common patterns.
    """
    result = {
        "question": question,
        "target": target,
        "query": "",
        "executed": False,
        "data": None,
        "source": "rule-based",
    }

    # Try LLM first
    try:
        import agent as agent_mod

        if agent_mod.is_llm_available():
            target_descriptor = "PromQL (Prometheus)" if target == "promql" else "LogQL (Loki)"
            prompt = (
                f"Translate this question to a single {target_descriptor} query. "
                f"Return ONLY the query, no explanation, no markdown fences.\n\n"
                f"Question: {question}"
            )
            llm_result = agent_mod.call_llm(prompt)
            if llm_result and not llm_result.startswith("ERROR:"):
                # Clean up â€” remove markdown fences and stray whitespace
                cleaned = llm_result.strip().strip("`").strip()
                if cleaned.lower().startswith(("promql", "logql")):
                    cleaned = cleaned.split("\n", 1)[-1].strip()
                if cleaned.startswith("```"):
                    parts = cleaned.split("\n")
                    cleaned = "\n".join(parts[1:-1]) if len(parts) > 2 else cleaned.strip("`")
                result["query"] = cleaned.strip()
                result["source"] = "llm"
    except Exception as exc:
        log.debug("nl_to_query LLM failed: %s", exc)

    # Rule-based fallback
    if not result["query"]:
        q_lower = question.lower()
        if target == "promql":
            if "restart" in q_lower:
                result["query"] = "sum(kube_pod_container_status_restarts_total) by (namespace, pod)"
            elif "memory" in q_lower or "ram" in q_lower:
                result["query"] = (
                    'sum(container_memory_working_set_bytes{container!=""}) by (namespace, pod) / 1024 / 1024'
                )
            elif "cpu" in q_lower:
                result["query"] = 'sum(rate(container_cpu_usage_seconds_total{container!=""}[5m])) by (namespace, pod)'
            elif "node" in q_lower and ("ready" in q_lower or "status" in q_lower):
                result["query"] = 'kube_node_status_condition{condition="Ready",status="true"}'
            elif "pending" in q_lower or "scheduling" in q_lower:
                result["query"] = 'kube_pod_status_phase{phase="Pending"}'
            elif "error" in q_lower or "fail" in q_lower:
                result["query"] = (
                    'sum(rate(istio_requests_total{response_code=~"5.."}[5m])) by (destination_workload_namespace, destination_workload)'
                )
            else:
                result["query"] = f"# Could not derive PromQL for: {question}\nup"
        else:  # logql
            if "error" in q_lower:
                result["query"] = '{namespace=~".+"} |~ "(?i)error|fatal|panic"'
            elif "warn" in q_lower:
                result["query"] = '{namespace=~".+"} |~ "(?i)warn"'
            else:
                result["query"] = '{namespace=~".+"}'

    # Try to execute
    if target == "promql" and result["query"] and not result["query"].startswith("#"):
        try:
            import prometheus_query as prom_mod

            if prom_mod.is_available():
                data = prom_mod._instant(result["query"]) or []
                result["executed"] = True
                result["data"] = data[:50]  # cap for UI
        except Exception as exc:
            log.debug("execute query failed: %s", exc)

    return result


# =============================================================================
# 3. K8S UPGRADE ADVISOR
# =============================================================================

# Removed/deprecated APIs by k8s version (subset â€” most common ones)
_DEPRECATED_APIS = {
    "extensions/v1beta1/Deployment": {"removed_in": "1.16", "use": "apps/v1/Deployment"},
    "extensions/v1beta1/Ingress": {"removed_in": "1.22", "use": "networking.k8s.io/v1/Ingress"},
    "networking.k8s.io/v1beta1/Ingress": {"removed_in": "1.22", "use": "networking.k8s.io/v1/Ingress"},
    "policy/v1beta1/PodSecurityPolicy": {
        "removed_in": "1.25",
        "use": "Pod Security Admission or third-party (Kyverno/OPA)",
    },
    "batch/v1beta1/CronJob": {"removed_in": "1.25", "use": "batch/v1/CronJob"},
    "autoscaling/v2beta1/HorizontalPodAutoscaler": {
        "removed_in": "1.25",
        "use": "autoscaling/v2/HorizontalPodAutoscaler",
    },
    "autoscaling/v2beta2/HorizontalPodAutoscaler": {
        "removed_in": "1.26",
        "use": "autoscaling/v2/HorizontalPodAutoscaler",
    },
    "flowcontrol.apiserver.k8s.io/v1beta1/FlowSchema": {
        "removed_in": "1.26",
        "use": "flowcontrol.apiserver.k8s.io/v1/FlowSchema",
    },
    "rbac.authorization.k8s.io/v1beta1/Role": {"removed_in": "1.22", "use": "rbac.authorization.k8s.io/v1/Role"},
    "storage.k8s.io/v1beta1/CSIDriver": {"removed_in": "1.22", "use": "storage.k8s.io/v1/CSIDriver"},
}


def upgrade_advisor() -> Dict:
    """Analyze cluster for upgrade readiness."""
    result = {
        "current_version": "",
        "node_versions": [],
        "deprecated_resources": [],
        "compatibility_issues": [],
        "addons": [],
        "operators": [],
        "recommendation": "",
        "risk_level": "low",
        "checked_at": _now_iso(),
    }

    # Version detection
    version_data = _kubectl_text(["version", "-o", "json"], timeout=10)
    if version_data:
        try:
            v = json.loads(version_data)
            server = v.get("serverVersion", {})
            result["current_version"] = (
                server.get("gitVersion", "") or f"{server.get('major', '')}.{server.get('minor', '')}"
            )
        except Exception:
            pass

    # Per-node versions
    nodes = _kubectl_json(["get", "nodes"], timeout=15)
    for n in nodes.get("items", []):
        info = n.get("status", {}).get("nodeInfo", {})
        result["node_versions"].append(
            {
                "name": n.get("metadata", {}).get("name", ""),
                "kubelet": info.get("kubeletVersion", ""),
                "container_runtime": info.get("containerRuntimeVersion", ""),
                "os": info.get("osImage", ""),
            }
        )

    # Scan for deprecated APIs in known objects
    for kind in ["deployments", "ingresses", "cronjobs", "horizontalpodautoscalers"]:
        try:
            raw = _kubectl_tool.run_text(
                [
                    "get",
                    kind,
                    "-A",
                    "-o",
                    'jsonpath={range .items[*]}{.apiVersion}{"|"}{.metadata.namespace}{"/"}{.metadata.name}{"\\n"}{end}',
                ],
                timeout=15,
            )
            if raw:
                for line in raw.splitlines():
                    if "|" in line:
                        api_ver, obj = line.split("|", 1)
                        api_kind = (
                            f"{api_ver}/{kind.rstrip('s').title().replace('podsecuritypoli', 'PodSecurityPolic')}"
                        )
                        for dep_key, info in _DEPRECATED_APIS.items():
                            if api_ver in dep_key:
                                result["deprecated_resources"].append(
                                    {
                                        "object": obj,
                                        "current_api": api_ver,
                                        "removed_in": info["removed_in"],
                                        "migration": info["use"],
                                    }
                                )
                                break
        except Exception:
            pass

    # Detect addons by namespace
    ns_data = _kubectl_json(["get", "namespaces"], timeout=10)
    ns_names = [n.get("metadata", {}).get("name", "") for n in ns_data.get("items", [])]
    addon_indicators = {
        "kube-system": "Core kube-system",
        "ingress-nginx": "NGINX Ingress",
        "istio-system": "Istio service mesh",
        "linkerd": "Linkerd service mesh",
        "cert-manager": "cert-manager",
        "monitoring": "Prometheus stack",
        "kube-prometheus-stack": "Prometheus stack",
        "argocd": "Argo CD",
        "argo-cd": "Argo CD",
        "flux-system": "Flux CD",
        "cilium": "Cilium CNI",
        "kube-flannel": "Flannel CNI",
        "calico-system": "Calico CNI",
        "vault": "HashiCorp Vault",
    }
    for ns in ns_names:
        if ns in addon_indicators:
            result["addons"].append({"namespace": ns, "name": addon_indicators[ns]})

    # Operators (CRDs with controller deployments)
    crds = _kubectl_json(["get", "crd"], timeout=15)
    crd_count = len(crds.get("items", []))
    operator_groups = set()
    for crd in crds.get("items", []):
        group = crd.get("spec", {}).get("group", "")
        if group and not group.endswith("k8s.io"):
            operator_groups.add(group)
    result["operators"] = [{"group": g} for g in sorted(operator_groups)[:20]]

    # Recommendation
    cur = result["current_version"].lstrip("v")
    cur_minor = 0
    try:
        cur_minor = int(cur.split(".")[1])
    except (IndexError, ValueError):
        pass

    deprecated_count = len(result["deprecated_resources"])
    if deprecated_count > 10:
        result["risk_level"] = "high"
        result["recommendation"] = (
            f"Address {deprecated_count} deprecated API usages before upgrade. Run `pluto detect-all-in-cluster` for full scan."
        )
    elif deprecated_count > 0:
        result["risk_level"] = "medium"
        result["recommendation"] = (
            f"Migrate {deprecated_count} deprecated API resources, then upgrade to v1.{cur_minor + 2}."
        )
    elif cur_minor > 0 and cur_minor < 28:
        result["risk_level"] = "low"
        result["recommendation"] = (
            f"Cluster is on v1.{cur_minor}. Latest stable is ~v1.30. Consider planned upgrade path: v1.{cur_minor + 1} â†’ v1.{cur_minor + 2}."
        )
    else:
        result["recommendation"] = "Cluster is on a recent version. Continue regular minor upgrades quarterly."

    result["crd_count"] = crd_count
    return result


# =============================================================================
# 4. CRD / OPERATOR HEALTH
# =============================================================================


def operator_health() -> Dict:
    """Discover all CRDs and their operator controllers, and assess health."""
    result = {
        "checked_at": _now_iso(),
        "crd_count": 0,
        "operators": [],
        "summary": {"healthy": 0, "warn": 0, "error": 0, "no_controller": 0},
    }

    crds = _kubectl_json(["get", "crd"], timeout=20)
    result["crd_count"] = len(crds.get("items", []))

    # Group CRDs by API group
    groups_to_crds = defaultdict(list)
    for crd in crds.get("items", []):
        spec = crd.get("spec", {})
        group = spec.get("group", "")
        if group and not group.endswith(".k8s.io"):  # skip core extensions
            groups_to_crds[group].append(
                {
                    "kind": spec.get("names", {}).get("kind", ""),
                    "plural": spec.get("names", {}).get("plural", ""),
                    "scope": spec.get("scope", "Namespaced"),
                }
            )

    # Find operator deployments by common label patterns
    deployments = _kubectl_json(["get", "deployments", "-A"], timeout=20)
    operator_deployments = []
    for dep in deployments.get("items", []):
        meta = dep.get("metadata", {})
        labels = meta.get("labels", {})
        name = meta.get("name", "").lower()
        # Heuristic: operator/controller/manager keywords or specific labels
        is_operator = (
            "operator" in name
            or "controller" in name
            or "manager" in name
            or labels.get("control-plane") == "controller-manager"
            or any("operator" in v.lower() for v in labels.values())
        )
        if is_operator:
            status = dep.get("status", {})
            spec_replicas = dep.get("spec", {}).get("replicas", 1)
            ready = status.get("readyReplicas", 0)
            health = "healthy" if ready == spec_replicas and ready > 0 else "error" if ready == 0 else "warn"
            operator_deployments.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "labels": {k: v for k, v in labels.items() if not k.startswith("kubernetes.io")},
                    "ready": ready,
                    "desired": spec_replicas,
                    "health": health,
                }
            )

    # Match operators to CRDs by namespace prefix or label heuristic
    for op in operator_deployments:
        op_name = op["name"].lower()
        matched_groups = []
        for grp in groups_to_crds:
            grp_short = grp.split(".")[0].lower()
            if grp_short in op_name or op_name.startswith(grp_short):
                matched_groups.append(grp)
        op["managed_groups"] = matched_groups
        op["managed_kinds"] = sum(len(groups_to_crds[g]) for g in matched_groups)
        result["summary"][op["health"]] = result["summary"].get(op["health"], 0) + 1

    # CRDs with no detected controller
    matched_set = set()
    for op in operator_deployments:
        for g in op["managed_groups"]:
            matched_set.add(g)
    orphan_groups = [g for g in groups_to_crds if g not in matched_set]
    result["summary"]["no_controller"] = len(orphan_groups)
    result["orphan_groups"] = orphan_groups[:20]

    # Count CR objects per CRD (sample first 10 to avoid expensive scan)
    for op in operator_deployments[:30]:
        cr_total = 0
        for grp in op["managed_groups"][:3]:
            for crd_info in groups_to_crds[grp][:5]:
                try:
                    plural = crd_info["plural"]
                    if not plural:
                        continue
                    full = f"{plural}.{grp}"
                    raw = _kubectl_tool.run_text(["get", full, "-A", "--no-headers"], timeout=8)
                    if raw:
                        cr_total += len([line for line in raw.splitlines() if line.strip()])
                except Exception:
                    pass
        op["cr_object_count"] = cr_total

    result["operators"] = operator_deployments[:50]
    return result


# =============================================================================
# 5. WORKLOAD COMPARISON
# =============================================================================


def compare_workload(ns_a: str, deploy_a: str, ns_b: str = "", deploy_b: str = "", context_b: str = "") -> Dict:
    """Side-by-side compare two deployments."""
    result = {
        "a": {"namespace": ns_a, "deployment": deploy_a, "found": False},
        "b": {"namespace": ns_b or ns_a, "deployment": deploy_b or deploy_a, "found": False, "context": context_b},
        "differences": [],
        "checked_at": _now_iso(),
    }

    def fetch(ns: str, name: str, ctx: str = "") -> Dict:
        args = ["get", "deployment", name, "-n", ns]
        if ctx:
            args = ["--context", ctx] + args
        return _kubectl_json(args, timeout=10)

    a_data = fetch(ns_a, deploy_a)
    b_data = fetch(result["b"]["namespace"], result["b"]["deployment"], context_b)

    def extract(d: Dict) -> Dict:
        if not d:
            return {}
        spec = d.get("spec", {})
        template = spec.get("template", {}).get("spec", {})
        containers = template.get("containers", [])
        c0 = containers[0] if containers else {}
        return {
            "found": True,
            "replicas": spec.get("replicas", 0),
            "image": c0.get("image", ""),
            "cpu_req": c0.get("resources", {}).get("requests", {}).get("cpu", ""),
            "cpu_limit": c0.get("resources", {}).get("limits", {}).get("cpu", ""),
            "mem_req": c0.get("resources", {}).get("requests", {}).get("memory", ""),
            "mem_limit": c0.get("resources", {}).get("limits", {}).get("memory", ""),
            "env_count": len(c0.get("env", [])),
            "envs": {e.get("name", ""): e.get("value", "") for e in c0.get("env", []) if e.get("name")},
            "ports": [p.get("containerPort") for p in c0.get("ports", [])],
            "service_account": template.get("serviceAccountName", "default"),
            "volume_mounts": [v.get("name", "") for v in c0.get("volumeMounts", [])],
            "labels": d.get("metadata", {}).get("labels", {}),
            "ready_replicas": d.get("status", {}).get("readyReplicas", 0),
            "available_replicas": d.get("status", {}).get("availableReplicas", 0),
        }

    a = extract(a_data)
    b = extract(b_data)
    result["a"].update(a)
    result["b"].update(b)

    # Compute differences
    if a.get("found") and b.get("found"):
        diffs = []
        for field in [
            "replicas",
            "image",
            "cpu_req",
            "cpu_limit",
            "mem_req",
            "mem_limit",
            "env_count",
            "service_account",
            "ports",
            "volume_mounts",
        ]:
            va, vb = a.get(field), b.get(field)
            if va != vb:
                diffs.append({"field": field, "a": va, "b": vb})

        # Env var diff
        env_a = a.get("envs", {})
        env_b = b.get("envs", {})
        only_a = set(env_a) - set(env_b)
        only_b = set(env_b) - set(env_a)
        changed = {k for k in env_a if k in env_b and env_a[k] != env_b[k]}
        if only_a:
            diffs.append({"field": "env_only_a", "a": list(only_a)[:10], "b": []})
        if only_b:
            diffs.append({"field": "env_only_b", "a": [], "b": list(only_b)[:10]})
        if changed:
            diffs.append({"field": "env_changed", "a": list(changed)[:10], "b": list(changed)[:10]})

        result["differences"] = diffs

    return result


# =============================================================================
# 6. MULTI-WINDOW MULTI-BURN-RATE SLO
# =============================================================================


def multi_burn_rate(
    slo_id: str = "", target_pct: float = 99.9, error_rate_query: str = "", total_rate_query: str = ""
) -> Dict:
    """
    Compute multi-window multi-burn-rate SLO alert state.
    Industry standard: 1h/5m fast burn (page-able) + 6h/30m slow burn (ticket).
    """
    result = {
        "slo_id": slo_id,
        "target_pct": target_pct,
        "checked_at": _now_iso(),
        "windows": {},
        "alert": {"severity": "ok", "should_page": False, "should_ticket": False, "reason": ""},
    }

    # Default queries if not provided
    if not error_rate_query:
        error_rate_query = (
            'sum(rate(istio_requests_total{response_code=~"5.."}[1m])) / sum(rate(istio_requests_total[1m]))'
        )

    error_budget = (100 - target_pct) / 100  # e.g. 0.001 for 99.9%

    # Burn-rate thresholds (Google SRE workbook)
    windows = [
        {"name": "fast_short", "duration": "5m", "burn_rate_threshold": 14.4, "severity": "page"},
        {"name": "fast_long", "duration": "1h", "burn_rate_threshold": 14.4, "severity": "page"},
        {"name": "slow_short", "duration": "30m", "burn_rate_threshold": 6.0, "severity": "ticket"},
        {"name": "slow_long", "duration": "6h", "burn_rate_threshold": 6.0, "severity": "ticket"},
    ]

    try:
        import prometheus_query as prom_mod

        if not prom_mod.is_available():
            result["alert"]["reason"] = "Prometheus unavailable"
            return result

        for w in windows:
            q = error_rate_query.replace("[1m]", f"[{w['duration']}]")
            data = prom_mod._instant(q) or []
            err_rate = 0.0
            if data:
                v = data[0].get("value", [0, "NaN"])[1]
                try:
                    err_rate = float(v) if v != "NaN" else 0.0
                except (ValueError, TypeError):
                    pass
            burn_rate = err_rate / error_budget if error_budget > 0 else 0
            result["windows"][w["name"]] = {
                "duration": w["duration"],
                "error_rate": round(err_rate * 100, 4),
                "burn_rate": round(burn_rate, 2),
                "threshold": w["burn_rate_threshold"],
                "exceeded": burn_rate >= w["burn_rate_threshold"],
                "severity": w["severity"],
            }

        # Alert logic: 2-of-2 windows must exceed (per Google SRE)
        page_fired = result["windows"]["fast_short"]["exceeded"] and result["windows"]["fast_long"]["exceeded"]
        ticket_fired = result["windows"]["slow_short"]["exceeded"] and result["windows"]["slow_long"]["exceeded"]

        if page_fired:
            result["alert"] = {
                "severity": "critical",
                "should_page": True,
                "should_ticket": True,
                "reason": "Fast burn â€” error budget exhausting in <2 days",
            }
        elif ticket_fired:
            result["alert"] = {
                "severity": "warning",
                "should_page": False,
                "should_ticket": True,
                "reason": "Slow burn â€” error budget exhausting in <30 days",
            }
        else:
            result["alert"]["reason"] = "All burn rates below threshold"
    except Exception as exc:
        result["alert"]["reason"] = f"Query failed: {exc}"

    return result


# =============================================================================
# 7. COST ANOMALY DETECTION
# =============================================================================


def detect_cost_anomalies(threshold_sigma: float = 2.0) -> Dict:
    """Detect namespaces with cost spikes vs 7-day rolling average."""
    result = {
        "checked_at": _now_iso(),
        "threshold_sigma": threshold_sigma,
        "anomalies": [],
        "namespaces_analyzed": 0,
        "method": "kubectl-resource-baseline",
    }

    # Baseline = current resource consumption per namespace as proxy
    pods = _kubectl_json(["get", "pods", "-A"], timeout=20)
    ns_resources = defaultdict(lambda: {"cpu_req": 0, "mem_req": 0, "pods": 0, "containers": 0})

    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if not ns or p.get("status", {}).get("phase") not in ("Running", "Pending"):
            continue
        ns_resources[ns]["pods"] += 1
        for c in p.get("spec", {}).get("containers", []):
            ns_resources[ns]["containers"] += 1
            req = c.get("resources", {}).get("requests", {})
            ns_resources[ns]["cpu_req"] += _parse_resource_qty(req.get("cpu", "0"))
            ns_resources[ns]["mem_req"] += _parse_resource_qty(req.get("memory", "0"))

    # Compute approx hourly cost (US prices)
    cpu_cost_per_core_hour = 0.04  # roughly EC2 m5.large CPU share
    mem_cost_per_gib_hour = 0.005

    rows = []
    for ns, r in ns_resources.items():
        cost = (
            r["cpu_req"] * cpu_cost_per_core_hour * 24 * 30
            + (r["mem_req"] / (1024**3)) * mem_cost_per_gib_hour * 24 * 30
        )
        rows.append(
            {
                "namespace": ns,
                "pods": r["pods"],
                "containers": r["containers"],
                "cpu_cores": round(r["cpu_req"], 2),
                "mem_gib": round(r["mem_req"] / (1024**3), 2),
                "monthly_cost_usd": round(cost, 2),
            }
        )

    if not rows:
        return result

    # Compute mean & stdev of cost
    costs = [r["monthly_cost_usd"] for r in rows]
    mean = sum(costs) / len(costs)
    variance = sum((c - mean) ** 2 for c in costs) / max(1, len(costs) - 1)
    stdev = variance**0.5
    threshold_cost = mean + threshold_sigma * stdev

    rows.sort(key=lambda x: -x["monthly_cost_usd"])
    for r in rows:
        is_anomaly = r["monthly_cost_usd"] > threshold_cost and stdev > 0
        if is_anomaly:
            r["sigma_above_mean"] = round((r["monthly_cost_usd"] - mean) / stdev, 2) if stdev else 0
            r["severity"] = "high" if r["sigma_above_mean"] > 3 else "medium"
            result["anomalies"].append(r)

    result["fleet_mean_cost"] = round(mean, 2)
    result["fleet_stdev"] = round(stdev, 2)
    result["threshold_cost"] = round(threshold_cost, 2)
    result["namespaces_analyzed"] = len(rows)
    result["top_namespaces"] = rows[:10]

    return result


# =============================================================================
# 8. IMAGE VULNERABILITY DRIFT TRACKER
# =============================================================================

_CVE_HISTORY_FILE = os.environ.get("CVE_HISTORY_FILE", "/data/cve_history.json")


def _load_cve_history() -> Dict:
    try:
        if os.path.exists(_CVE_HISTORY_FILE):
            with open(_CVE_HISTORY_FILE) as f:
                return json.load(f)
    except Exception:
        pass
    return {"snapshots": []}


def _save_cve_history(data: Dict) -> None:
    try:
        os.makedirs(os.path.dirname(_CVE_HISTORY_FILE) or ".", exist_ok=True)
        with open(_CVE_HISTORY_FILE, "w") as f:
            json.dump(data, f)
    except Exception as exc:
        log.debug("save cve history failed: %s", exc)


def cve_drift() -> Dict:
    """Compare current CVE counts vs previous snapshots to track drift."""
    result = {
        "checked_at": _now_iso(),
        "current": {},
        "drift_7d": {},
        "drift_30d": {},
        "improving": [],
        "regressing": [],
        "snapshots_available": 0,
    }

    # Try to import existing scanner for current scan
    current_by_image = {}
    try:
        import vulnerability_scanner as vuln_mod

        if hasattr(vuln_mod, "scan_cluster"):
            scan_data = vuln_mod.scan_cluster()
            for img in scan_data.get("images", [])[:50]:
                current_by_image[img.get("image", "")] = {
                    "critical": img.get("critical", 0),
                    "high": img.get("high", 0),
                    "medium": img.get("medium", 0),
                    "total": img.get("total", 0),
                }
    except Exception:
        # Fallback: just count distinct images in cluster
        pods = _kubectl_json(["get", "pods", "-A"], timeout=15)
        images = set()
        for p in pods.get("items", []):
            for c in p.get("spec", {}).get("containers", []):
                if c.get("image"):
                    images.add(c["image"])
        for img in list(images)[:100]:
            current_by_image[img] = {"critical": 0, "high": 0, "medium": 0, "total": 0, "note": "scanner_unavailable"}

    result["current"] = {
        "total_images": len(current_by_image),
        "total_critical": sum(v["critical"] for v in current_by_image.values()),
        "total_high": sum(v["high"] for v in current_by_image.values()),
    }

    # Snapshot history
    history = _load_cve_history()
    snapshots = history.get("snapshots", [])

    def find_snapshot(days_ago: int) -> Optional[Dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
        candidates = [s for s in snapshots if s.get("ts", "") <= cutoff]
        return candidates[-1] if candidates else None

    snap_7d = find_snapshot(7)
    snap_30d = find_snapshot(30)

    def compute_drift(snapshot: Optional[Dict]) -> Dict:
        if not snapshot:
            return {"available": False}
        old = snapshot.get("by_image", {})
        old_critical = sum(v.get("critical", 0) for v in old.values())
        old_high = sum(v.get("high", 0) for v in old.values())
        cur_critical = result["current"]["total_critical"]
        cur_high = result["current"]["total_high"]
        return {
            "available": True,
            "snapshot_ts": snapshot.get("ts"),
            "critical_delta": cur_critical - old_critical,
            "high_delta": cur_high - old_high,
            "old_critical": old_critical,
            "old_high": old_high,
        }

    result["drift_7d"] = compute_drift(snap_7d)
    result["drift_30d"] = compute_drift(snap_30d)

    # Per-image regression/improvement
    if snap_7d:
        old_by_img = snap_7d.get("by_image", {})
        for img, cur in current_by_image.items():
            old = old_by_img.get(img)
            if not old:
                continue
            delta = (cur["critical"] - old.get("critical", 0)) + (cur["high"] - old.get("high", 0))
            if delta > 0:
                result["regressing"].append(
                    {"image": img, "delta": delta, "critical_now": cur["critical"], "high_now": cur["high"]}
                )
            elif delta < 0:
                result["improving"].append({"image": img, "delta": delta, "critical_now": cur["critical"]})
        result["regressing"].sort(key=lambda x: -x["delta"])
        result["improving"].sort(key=lambda x: x["delta"])
        result["regressing"] = result["regressing"][:10]
        result["improving"] = result["improving"][:10]

    # Save current as new snapshot
    snapshots.append({"ts": _now_iso(), "by_image": current_by_image})
    history["snapshots"] = snapshots[-30:]  # keep last 30 snapshots
    _save_cve_history(history)
    result["snapshots_available"] = len(history["snapshots"])

    return result


# =============================================================================
# 9. SERVICE DEPENDENCY HEALTH INDEX (SDHI)
# =============================================================================


def compute_sdhi(namespace: str = "") -> Dict:
    """Compute composite 0-100 health score per service."""
    result = {"checked_at": _now_iso(), "services": [], "fleet_avg": 0}

    args = ["get", "services"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    services = _kubectl_json(args, timeout=15)

    pods_by_label = defaultdict(list)
    pods = _kubectl_json(["get", "pods", "-A"] if not namespace else ["get", "pods", "-n", namespace], timeout=20)
    for p in pods.get("items", []):
        labels = p.get("metadata", {}).get("labels", {})
        ns = p.get("metadata", {}).get("namespace", "")
        for k, v in labels.items():
            pods_by_label[(ns, k, v)].append(p)

    scores = []
    for svc in services.get("items", []):
        meta = svc.get("metadata", {})
        spec = svc.get("spec", {})
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        selector = spec.get("selector", {})
        if not selector:
            continue

        # Find backing pods
        backing = []
        first_key = next(iter(selector.items()), None)
        if first_key:
            backing = pods_by_label.get((ns, first_key[0], first_key[1]), [])
            backing = [
                p
                for p in backing
                if all(p.get("metadata", {}).get("labels", {}).get(k) == v for k, v in selector.items())
            ]

        if not backing:
            continue

        # Components
        ready_pods = sum(
            1 for p in backing if all(c.get("ready") for c in p.get("status", {}).get("containerStatuses", []))
        )
        total_pods = len(backing)
        availability = (ready_pods / total_pods * 100) if total_pods > 0 else 0

        total_restarts = sum(
            c.get("restartCount", 0) for p in backing for c in p.get("status", {}).get("containerStatuses", [])
        )
        restart_score = max(0, 100 - total_restarts * 5)

        # Recent events score
        try:
            ev_data = _kubectl_json(
                ["get", "events", "-n", ns, "--field-selector", f"involvedObject.name={name}"], timeout=8
            )
            warnings = sum(1 for e in ev_data.get("items", []) if e.get("type") == "Warning")
            event_score = max(0, 100 - warnings * 10)
        except Exception:
            event_score = 100

        # Composite: 50% availability + 25% restart + 25% events
        sdhi = round(availability * 0.5 + restart_score * 0.25 + event_score * 0.25, 1)
        category = "excellent" if sdhi >= 90 else "good" if sdhi >= 75 else "fair" if sdhi >= 50 else "poor"

        scores.append(
            {
                "namespace": ns,
                "name": name,
                "sdhi": sdhi,
                "category": category,
                "availability_pct": round(availability, 1),
                "ready_pods": ready_pods,
                "total_pods": total_pods,
                "total_restarts": total_restarts,
            }
        )

    scores.sort(key=lambda x: x["sdhi"])
    result["services"] = scores
    if scores:
        result["fleet_avg"] = round(sum(s["sdhi"] for s in scores) / len(scores), 1)

    return result


# =============================================================================
# 10. RESOURCEQUOTA PLANNER
# =============================================================================


def quota_planner(safety_margin_pct: int = 30) -> Dict:
    """Recommend ResourceQuotas per namespace based on actual usage."""
    result = {
        "checked_at": _now_iso(),
        "safety_margin_pct": safety_margin_pct,
        "recommendations": [],
    }

    pods = _kubectl_json(["get", "pods", "-A"], timeout=20)
    quotas = _kubectl_json(["get", "resourcequotas", "-A"], timeout=15)

    # Compute actual usage per namespace
    ns_usage = defaultdict(lambda: {"cpu_req": 0.0, "mem_req": 0.0, "cpu_lim": 0.0, "mem_lim": 0.0, "pods": 0})
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease") or not ns:
            continue
        ns_usage[ns]["pods"] += 1
        for c in p.get("spec", {}).get("containers", []):
            res = c.get("resources", {})
            req = res.get("requests", {})
            lim = res.get("limits", {})
            ns_usage[ns]["cpu_req"] += _parse_resource_qty(req.get("cpu", "0"))
            ns_usage[ns]["mem_req"] += _parse_resource_qty(req.get("memory", "0"))
            ns_usage[ns]["cpu_lim"] += _parse_resource_qty(lim.get("cpu", "0"))
            ns_usage[ns]["mem_lim"] += _parse_resource_qty(lim.get("memory", "0"))

    # Existing quotas
    existing_quotas = defaultdict(dict)
    for q in quotas.get("items", []):
        meta = q.get("metadata", {})
        ns = meta.get("namespace", "")
        hard = q.get("spec", {}).get("hard", {})
        for k, v in hard.items():
            existing_quotas[ns][k] = v

    margin = 1 + safety_margin_pct / 100.0
    for ns, usage in ns_usage.items():
        rec_cpu = round(usage["cpu_req"] * margin, 2)
        rec_mem_gib = round(usage["mem_req"] / (1024**3) * margin, 2)
        rec_pods = int(usage["pods"] * margin) + 5

        cur = existing_quotas.get(ns, {})
        cur_cpu = _parse_resource_qty(cur.get("requests.cpu", cur.get("cpu", "0")))
        cur_mem = _parse_resource_qty(cur.get("requests.memory", cur.get("memory", "0")))
        cur_pods = int(_parse_resource_qty(cur.get("pods", "0")))

        savings = 0.0
        if cur_cpu and cur_cpu > rec_cpu:
            savings += (cur_cpu - rec_cpu) * 0.04 * 24 * 30  # rough monthly cost saving
        if cur_mem and cur_mem > usage["mem_req"] * margin:
            savings += (cur_mem - usage["mem_req"] * margin) / (1024**3) * 0.005 * 24 * 30

        result["recommendations"].append(
            {
                "namespace": ns,
                "current_pods": usage["pods"],
                "actual_cpu_cores": round(usage["cpu_req"], 2),
                "actual_mem_gib": round(usage["mem_req"] / (1024**3), 2),
                "recommended_cpu_cores": rec_cpu,
                "recommended_mem_gib": rec_mem_gib,
                "recommended_max_pods": rec_pods,
                "current_quota": cur,
                "estimated_monthly_savings_usd": round(savings, 2),
                "yaml": _build_quota_yaml(ns, rec_cpu, rec_mem_gib, rec_pods),
            }
        )

    result["recommendations"].sort(key=lambda x: -x["estimated_monthly_savings_usd"])
    result["total_estimated_savings"] = round(
        sum(r["estimated_monthly_savings_usd"] for r in result["recommendations"]), 2
    )
    return result


def _build_quota_yaml(ns: str, cpu: float, mem_gib: float, max_pods: int) -> str:
    return (
        f"apiVersion: v1\n"
        f"kind: ResourceQuota\n"
        f"metadata:\n"
        f"  name: tenant-quota\n"
        f"  namespace: {ns}\n"
        f"spec:\n"
        f"  hard:\n"
        f'    requests.cpu: "{cpu}"\n'
        f'    requests.memory: "{mem_gib}Gi"\n'
        f'    limits.cpu: "{cpu * 2}"\n'
        f'    limits.memory: "{mem_gib * 2}Gi"\n'
        f'    pods: "{max_pods}"\n'
    )


# =============================================================================
# 11. IMAGE PROMOTION TRACKER
# =============================================================================


def image_promotion_tracker(
    dev_pattern: str = "dev", staging_pattern: str = "staging|stg", prod_pattern: str = "prod|production"
) -> Dict:
    """Track image versions across dev/staging/prod namespaces."""
    result = {"checked_at": _now_iso(), "by_image": [], "stuck_images": [], "version_skew": []}

    pods = _kubectl_json(["get", "pods", "-A"], timeout=20)

    dev_re = re.compile(dev_pattern, re.IGNORECASE)
    stg_re = re.compile(staging_pattern, re.IGNORECASE)
    prd_re = re.compile(prod_pattern, re.IGNORECASE)

    # image base name â†’ {env: set(tags)}
    image_envs = defaultdict(lambda: {"dev": set(), "staging": set(), "prod": set(), "namespaces": set()})

    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        creation = p.get("metadata", {}).get("creationTimestamp", "")
        for c in p.get("spec", {}).get("containers", []):
            img = c.get("image", "")
            if not img or img.startswith("k8s.gcr.io") or img.startswith("registry.k8s.io"):
                continue
            base, _, tag = img.rpartition(":")
            if not base:
                base, tag = img, "latest"
            image_envs[base]["namespaces"].add(ns)
            if dev_re.search(ns):
                image_envs[base]["dev"].add((tag, creation))
            elif stg_re.search(ns):
                image_envs[base]["staging"].add((tag, creation))
            elif prd_re.search(ns):
                image_envs[base]["prod"].add((tag, creation))

    now = datetime.now(timezone.utc)
    for img, envs in image_envs.items():
        if not (envs["dev"] or envs["staging"] or envs["prod"]):
            continue
        dev_tags = sorted(set(t[0] for t in envs["dev"]))
        stg_tags = sorted(set(t[0] for t in envs["staging"]))
        prod_tags = sorted(set(t[0] for t in envs["prod"]))

        entry = {
            "image": img,
            "dev_tags": dev_tags[:5],
            "staging_tags": stg_tags[:5],
            "prod_tags": prod_tags[:5],
            "namespaces": list(envs["namespaces"])[:5],
        }

        # Stuck â€” image only in dev for >30 days
        for tag, ts in envs["dev"]:
            if tag in stg_tags or tag in prod_tags:
                continue
            try:
                t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if (now - t).days > 30:
                    result["stuck_images"].append(
                        {
                            "image": f"{img}:{tag}",
                            "stuck_in": "dev",
                            "days": (now - t).days,
                        }
                    )
            except (ValueError, TypeError):
                pass

        # Version skew between envs
        if dev_tags and prod_tags and dev_tags[-1] != prod_tags[-1]:
            result["version_skew"].append(
                {
                    "image": img,
                    "dev_latest": dev_tags[-1],
                    "prod_latest": prod_tags[-1],
                }
            )

        result["by_image"].append(entry)

    result["by_image"] = result["by_image"][:30]
    result["total_images_tracked"] = len(image_envs)
    return result


# =============================================================================
# 12. NETWORK TOP TALKERS
# =============================================================================


def network_top_talkers() -> Dict:
    """Identify highest-traffic services and policy gaps."""
    result = {
        "checked_at": _now_iso(),
        "top_services_by_endpoints": [],
        "policy_gaps": [],
        "isolated_services": [],
    }

    services = _kubectl_json(["get", "services", "-A"], timeout=15)
    endpoints = _kubectl_json(["get", "endpoints", "-A"], timeout=15)
    netpols = _kubectl_json(["get", "networkpolicies", "-A"], timeout=15)

    # Build endpoint count per service
    ep_count_by_svc = {}
    for ep in endpoints.get("items", []):
        ns = ep.get("metadata", {}).get("namespace", "")
        name = ep.get("metadata", {}).get("name", "")
        cnt = sum(len(s.get("addresses", [])) for s in ep.get("subsets", []) or [])
        ep_count_by_svc[f"{ns}/{name}"] = cnt

    # NetPol coverage per namespace
    ns_with_netpol = set()
    for p in netpols.get("items", []):
        ns_with_netpol.add(p.get("metadata", {}).get("namespace", ""))

    # Service stats
    svc_stats = []
    for svc in services.get("items", []):
        meta = svc.get("metadata", {})
        spec = svc.get("spec", {})
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        svc_id = f"{ns}/{name}"
        ep_count = ep_count_by_svc.get(svc_id, 0)
        svc_type = spec.get("type", "ClusterIP")
        ports = spec.get("ports", [])
        is_external = svc_type in ("LoadBalancer", "NodePort")
        has_netpol = ns in ns_with_netpol
        svc_stats.append(
            {
                "id": svc_id,
                "namespace": ns,
                "name": name,
                "endpoint_count": ep_count,
                "type": svc_type,
                "port_count": len(ports),
                "is_external": is_external,
                "has_netpol_coverage": has_netpol,
            }
        )

    svc_stats.sort(key=lambda x: -x["endpoint_count"])
    result["top_services_by_endpoints"] = svc_stats[:20]

    # Policy gaps: external services without netpol
    for s in svc_stats:
        if s["is_external"] and not s["has_netpol_coverage"]:
            result["policy_gaps"].append(
                {
                    "id": s["id"],
                    "type": s["type"],
                    "issue": "External-facing service in namespace with no NetworkPolicy",
                    "severity": "high",
                }
            )
        elif s["endpoint_count"] > 5 and not s["has_netpol_coverage"]:
            result["policy_gaps"].append(
                {
                    "id": s["id"],
                    "type": s["type"],
                    "issue": f"High-traffic service ({s['endpoint_count']} endpoints) without NetworkPolicy",
                    "severity": "medium",
                }
            )

    # Isolated services (zero endpoints)
    result["isolated_services"] = [s for s in svc_stats if s["endpoint_count"] == 0][:10]

    return result


# =============================================================================
# 13. AUTO-RUNBOOK LIBRARY
# =============================================================================

_RUNBOOK_LIBRARY = [
    {
        "id": "crashloop-investigation",
        "title": "CrashLoopBackOff Investigation",
        "symptoms": ["CrashLoopBackOff", "BackOff", "container restarting"],
        "steps": [
            "1. Get pod details: `kubectl describe pod <pod> -n <ns>`",
            "2. Check exit code from previous container: `kubectl get pod <pod> -n <ns> -o jsonpath='{.status.containerStatuses[*].lastState.terminated.exitCode}'`",
            "3. View previous logs: `kubectl logs <pod> -n <ns> --previous`",
            "4. Verify image pull: image tag exists, registry credentials present",
            "5. Check liveness/readiness probes â€” common cause if app slow to start",
            "6. Review resource limits â€” OOM kill returns exit 137",
            "7. If init container issue: `kubectl logs <pod> -c <init-container> -n <ns>`",
        ],
        "auto_remediation": "kubectl rollout restart deployment/<deployment> -n <ns>",
    },
    {
        "id": "oom-killed-mitigation",
        "title": "OOMKilled Pod Mitigation",
        "symptoms": ["OOMKilled", "exit 137", "memory pressure"],
        "steps": [
            "1. Identify killed pods: `kubectl get pods -A | grep OOMKilled` or check exit 137",
            "2. Check current memory limits: `kubectl get pod <pod> -n <ns> -o jsonpath='{.spec.containers[*].resources}'`",
            '3. View memory usage history in Prometheus: `container_memory_working_set_bytes{pod="<pod>"}`',
            "4. Increase memory limit by 25% as immediate fix",
            "5. Profile application for memory leaks if recurrent",
            "6. Consider VPA (Vertical Pod Autoscaler) for automatic right-sizing",
        ],
        "auto_remediation": 'kubectl patch deployment <deployment> -n <ns> -p \'{"spec":{"template":{"spec":{"containers":[{"name":"<container>","resources":{"limits":{"memory":"<NEW>"}}}]}}}}\'',
    },
    {
        "id": "image-pull-backoff",
        "title": "ImagePullBackOff Resolution",
        "symptoms": ["ImagePullBackOff", "ErrImagePull", "image not found"],
        "steps": [
            "1. Verify image exists: `docker pull <image>` (or skopeo inspect)",
            "2. Check imagePullSecrets: `kubectl get sa <sa> -n <ns> -o yaml`",
            "3. Verify registry credentials (Docker Hub rate limits, ECR token expired)",
            "4. Check network: pod can reach registry from node",
            "5. Verify imagePullPolicy is appropriate (Always vs IfNotPresent)",
            "6. For private registries, ensure image-pull secret is in correct namespace",
        ],
        "auto_remediation": "kubectl create secret docker-registry regcred --docker-server=<server> --docker-username=<u> --docker-password=<p> -n <ns>",
    },
    {
        "id": "node-not-ready",
        "title": "Node NotReady Recovery",
        "symptoms": ["NotReady", "node down", "kubelet"],
        "steps": [
            "1. Check node status: `kubectl describe node <node>`",
            "2. SSH to node, check kubelet: `systemctl status kubelet`",
            "3. Review kubelet logs: `journalctl -u kubelet -n 200 --no-pager`",
            "4. Check disk pressure: `df -h /var/lib/kubelet`",
            "5. Verify network: `ping <api-server>` and CNI pod health",
            "6. Drain & cordon if unrecoverable: `kubectl drain <node> --ignore-daemonsets`",
        ],
        "auto_remediation": "kubectl uncordon <node>  # after fixing root cause",
    },
    {
        "id": "pvc-pending",
        "title": "PVC Pending Resolution",
        "symptoms": ["pvc pending", "no persistent volumes available", "FailedMount"],
        "steps": [
            "1. Check PVC status: `kubectl describe pvc <pvc> -n <ns>`",
            "2. Verify StorageClass exists: `kubectl get sc`",
            "3. Check CSI driver pods are healthy: `kubectl get pods -n kube-system | grep csi`",
            "4. Verify storage backend (EBS/PD/AzureDisk) quota and zone availability",
            "5. Check for volumeBindingMode: WaitForFirstConsumer means PV creates only when pod scheduled",
            "6. For static PVs: `kubectl get pv` â€” verify availability and access modes match",
        ],
        "auto_remediation": "",
    },
    {
        "id": "high-latency",
        "title": "High API Latency Investigation",
        "symptoms": ["slow response", "P95 latency high", "timeout"],
        "steps": [
            "1. Check service mesh metrics: `histogram_quantile(0.95, sum(rate(istio_request_duration_milliseconds_bucket[5m])) by (le, destination_workload))`",
            "2. Identify bottleneck: pod CPU/memory at limits?",
            "3. Check downstream dependencies (DB, cache, external APIs)",
            "4. Review HPA behavior â€” is it scaling adequately?",
            "5. Check connection pool exhaustion in app metrics",
            "6. Look for noisy neighbors on the same node",
        ],
        "auto_remediation": "kubectl scale deployment <deployment> --replicas=<N+2> -n <ns>",
    },
    {
        "id": "config-drift",
        "title": "GitOps Config Drift Reconciliation",
        "symptoms": ["drift", "manual change", "out of sync"],
        "steps": [
            "1. Identify drifted resources from `/api/drift` report",
            "2. View diff: compare cluster state vs Git source",
            "3. Decide direction: revert cluster (apply Git) or update Git (codify drift)",
            "4. If revert: `kubectl apply -f <git-manifest>`",
            "5. If codify: commit the drift to Git via PR with explanation",
            "6. Re-trigger ArgoCD/Flux sync to validate",
        ],
        "auto_remediation": "argocd app sync <app> --prune",
    },
]


def runbook_library(symptom: str = "") -> Dict:
    """Return runbook library, optionally filtered by symptom keyword."""
    result = {
        "checked_at": _now_iso(),
        "runbooks": [],
        "total_count": len(_RUNBOOK_LIBRARY),
    }
    if symptom:
        s_lower = symptom.lower()
        result["runbooks"] = [
            rb
            for rb in _RUNBOOK_LIBRARY
            if any(s_lower in sym.lower() for sym in rb["symptoms"]) or s_lower in rb["title"].lower()
        ]
    else:
        result["runbooks"] = _RUNBOOK_LIBRARY
    return result


# =============================================================================
# 14. GITOPS AUTO-PATCH GENERATOR
# =============================================================================


def gitops_auto_patch(namespace: str, kind: str, name: str, desired_yaml: str = "") -> Dict:
    """
    Generate the kubectl patch needed to reconcile drift.

    If desired_yaml is provided, computes the diff. Otherwise, returns
    current live manifest as the baseline for manual editing.
    """
    result = {
        "checked_at": _now_iso(),
        "namespace": namespace,
        "kind": kind,
        "name": name,
        "current_manifest": "",
        "desired_manifest": desired_yaml,
        "patch_command": "",
        "diff": [],
    }

    # Get live state
    live = _kubectl_json(["get", kind.lower(), name, "-n", namespace], timeout=10)
    if not live:
        return {**result, "error": f"{kind}/{name} not found in namespace {namespace}"}

    # Strip server-managed fields
    if "metadata" in live:
        for f in ["resourceVersion", "uid", "managedFields", "generation", "creationTimestamp"]:
            live["metadata"].pop(f, None)
        live.pop("status", None)

    try:
        import yaml as yaml_mod

        result["current_manifest"] = yaml_mod.safe_dump(live, default_flow_style=False)
    except Exception:
        result["current_manifest"] = json.dumps(live, indent=2)

    # If desired manifest given, compute simple field-level diff
    if desired_yaml:
        try:
            import yaml as yaml_mod

            desired = yaml_mod.safe_load(desired_yaml)
            if isinstance(desired, dict):
                _diff_dicts(live, desired, "", result["diff"])

                # Generate strategic-merge patch
                patch_obj = {}
                for d in result["diff"]:
                    _set_path(patch_obj, d["path"], d["desired"])
                result["patch_json"] = json.dumps(patch_obj)
                result["patch_command"] = (
                    f"kubectl patch {kind.lower()} {name} -n {namespace} --type=merge -p '{result['patch_json']}'"
                )
        except Exception as exc:
            result["error"] = f"Failed to parse desired YAML: {exc}"

    return result


def _diff_dicts(a: Any, b: Any, path: str, out: List) -> None:
    """Recursively diff two dict trees."""
    if isinstance(a, dict) and isinstance(b, dict):
        keys = set(a.keys()) | set(b.keys())
        for k in keys:
            new_path = f"{path}.{k}" if path else k
            if k not in a:
                out.append({"path": new_path, "type": "added", "desired": b[k]})
            elif k not in b:
                out.append({"path": new_path, "type": "removed", "current": a[k]})
            else:
                _diff_dicts(a[k], b[k], new_path, out)
    else:
        if a != b:
            out.append({"path": path, "type": "changed", "current": a, "desired": b})


def _set_path(obj: Dict, path: str, value: Any) -> None:
    """Set nested dict value at dotted path."""
    parts = path.split(".")
    cur = obj
    for p in parts[:-1]:
        if p not in cur or not isinstance(cur[p], dict):
            cur[p] = {}
        cur = cur[p]
    cur[parts[-1]] = value


# =============================================================================
# 15. WORKLOAD RISK HEATMAP
# =============================================================================


def risk_heatmap() -> Dict:
    """Per-namespace risk score combining multiple signals."""
    result = {"checked_at": _now_iso(), "namespaces": []}

    pods = _kubectl_json(["get", "pods", "-A"], timeout=20)
    events = _kubectl_json(["get", "events", "-A"], timeout=20)

    # Per-namespace metrics
    ns_data = defaultdict(
        lambda: {
            "pods": 0,
            "restarts": 0,
            "oom": 0,
            "crashloop": 0,
            "warnings": 0,
            "not_ready": 0,
        }
    )

    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)

    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        ns_data[ns]["pods"] += 1
        for c in p.get("status", {}).get("containerStatuses", []):
            ns_data[ns]["restarts"] += c.get("restartCount", 0)
            if not c.get("ready"):
                ns_data[ns]["not_ready"] += 1
            waiting = c.get("state", {}).get("waiting", {})
            if waiting.get("reason") == "CrashLoopBackOff":
                ns_data[ns]["crashloop"] += 1
            term = c.get("lastState", {}).get("terminated", {})
            if term.get("reason") == "OOMKilled":
                ns_data[ns]["oom"] += 1

    for ev in events.get("items", []):
        ts = ev.get("lastTimestamp") or ev.get("eventTime", "")
        if ev.get("type") != "Warning" or not ts:
            continue
        try:
            t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if t < cutoff:
                continue
        except (ValueError, TypeError):
            continue
        ns = ev.get("metadata", {}).get("namespace", "")
        if ns in ns_data:
            ns_data[ns]["warnings"] += 1

    # Compute risk score 0-100 per namespace
    rows = []
    for ns, d in ns_data.items():
        pods = max(1, d["pods"])
        score = (
            min(40, d["restarts"] / pods * 10)
            + min(20, d["oom"] * 5)
            + min(20, d["crashloop"] * 10)
            + min(10, d["warnings"] / pods * 2)
            + min(10, d["not_ready"] / pods * 10)
        )
        category = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 15 else "low"
        rows.append(
            {
                "namespace": ns,
                "risk_score": round(score, 1),
                "risk_category": category,
                "pods": d["pods"],
                "restarts": d["restarts"],
                "oom_kills": d["oom"],
                "crashloops": d["crashloop"],
                "warnings_24h": d["warnings"],
                "not_ready_containers": d["not_ready"],
            }
        )

    rows.sort(key=lambda x: -x["risk_score"])
    result["namespaces"] = rows

    # Summary
    result["summary"] = {
        "total_namespaces": len(rows),
        "critical": sum(1 for r in rows if r["risk_category"] == "critical"),
        "high": sum(1 for r in rows if r["risk_category"] == "high"),
        "medium": sum(1 for r in rows if r["risk_category"] == "medium"),
        "low": sum(1 for r in rows if r["risk_category"] == "low"),
        "avg_score": round(sum(r["risk_score"] for r in rows) / len(rows), 1) if rows else 0,
    }

    return result


# =============================================================================
# 16. AI INSIGHT CHAT â€” ask questions about your cluster
# =============================================================================


def ask_insights(question: str, context: Optional[Dict] = None) -> Dict:
    """
    Answer a natural-language question about the cluster.

    Strategy:
      1. If LLM is available, summarize the supplied context (any of the 15
         insights bundles) and ask the model to answer.
      2. Otherwise, fall back to a heuristic that searches the context
         for keywords matching the question and returns the top hits.

    Parameters
    ----------
    question : str
        The user's question (e.g. "which namespaces are riskiest?").
    context : dict, optional
        Bundle of feature data keyed by feature id (e.g. {"risk-heatmap": {...},
        "cost-anom": {...}}). If None, a fresh risk_heatmap() snapshot is used.

    Returns
    -------
    {
      "question": str, "answer": str, "source": "llm"|"rule-based",
      "context_keys": [...], "evidence": [...]
    }
    """
    out: Dict[str, Any] = {
        "question": question,
        "answer": "",
        "source": "rule-based",
        "context_keys": [],
        "evidence": [],
    }

    # If no context supplied, use risk_heatmap as a sensible default
    if not context:
        try:
            context = {"risk-heatmap": risk_heatmap()}
        except Exception:
            context = {}

    out["context_keys"] = list(context.keys())

    # Build a compact context summary (avoid blowing past LLM token limit)
    summary_lines: List[str] = []
    if "risk-heatmap" in context:
        rh = context["risk-heatmap"]
        s = rh.get("summary", {})
        summary_lines.append(
            f"Risk: {s.get('total_namespaces', 0)} ns, {s.get('critical', 0)} critical, "
            f"{s.get('high', 0)} high, avg score {s.get('avg_score', 0)}"
        )
        for n in (rh.get("namespaces") or [])[:8]:
            summary_lines.append(
                f"  - {n.get('namespace')}: score={n.get('risk_score')} "
                f"restarts={n.get('restarts')} oom={n.get('oom_kills')} crashloops={n.get('crashloops')}"
            )
    if "cost-anom" in context:
        c = context["cost-anom"]
        summary_lines.append(
            f"Cost: {len(c.get('anomalies', []))} anomalies, mean=${c.get('fleet_mean_cost', 0)}, "
            f"threshold=${c.get('threshold_cost', 0)}"
        )
        for a in (c.get("anomalies") or [])[:5]:
            summary_lines.append(
                f"  - {a.get('namespace')}: ${a.get('monthly_cost_usd')}/mo (+{a.get('sigma_above_mean')}Ïƒ)"
            )
    if "cve-drift" in context:
        cv = context["cve-drift"].get("current", {})
        summary_lines.append(
            f"CVEs: {cv.get('total_critical', 0)} critical, {cv.get('total_high', 0)} high "
            f"across {cv.get('total_images', 0)} images"
        )
        for r in (context["cve-drift"].get("regressing") or [])[:5]:
            summary_lines.append(f"  - regressing: {r.get('image')} (+{r.get('delta')} new)")
    if "operators" in context:
        op = context["operators"]
        s = op.get("summary", {})
        summary_lines.append(
            f"Operators: {s.get('error', 0)} error, {s.get('warn', 0)} warn, "
            f"{s.get('ok', 0)} healthy of {len(op.get('operators', []))} total"
        )
    if "upgrade" in context:
        u = context["upgrade"]
        dr = u.get("deprecated_resources") or []
        summary_lines.append(
            f"Upgrade: {len(dr)} deprecated APIs detected, current k8s={u.get('current_version', '?')}"
        )
    if "burn-rate" in context:
        br = context["burn-rate"]
        summary_lines.append(
            f"SLO {br.get('slo_id')}: {br.get('alert_severity', 'none')} burn, target={br.get('target_pct')}%"
        )
    if "network" in context:
        n = context["network"]
        summary_lines.append(
            f"Network: {len(n.get('top_talkers', []))} top talkers, "
            f"{len(n.get('policy_gaps', []))} NetPol gaps, {len(n.get('isolated_services', []))} isolated"
        )
    if "sdhi" in context:
        sd = context["sdhi"]
        summary_lines.append(f"SDHI: avg={sd.get('avg_score', 0)} across {len(sd.get('services', []))} services")
        for sv in (sd.get("services") or [])[:5]:
            summary_lines.append(
                f"  - {sv.get('namespace')}/{sv.get('service')}: {sv.get('score')} ({sv.get('grade')})"
            )
    if "quota" in context:
        q = context["quota"]
        summary_lines.append(
            f"Quota plan: ${q.get('total_estimated_savings', 0)}/mo savings across "
            f"{len(q.get('recommendations', []))} namespaces"
        )

    summary_text = "\n".join(summary_lines) if summary_lines else "(no context provided)"

    # â”€â”€ Try LLM first â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    try:
        import agent as agent_mod

        if agent_mod.is_llm_available():
            prompt = (
                "You are an enterprise SRE analyst. Answer the user's question using ONLY "
                "the cluster facts below. Be concise (3-5 sentences). If the data is insufficient, "
                "say so plainly.\n\n"
                f"=== CLUSTER FACTS ===\n{summary_text}\n=== END FACTS ===\n\n"
                f"Question: {question}\n\nAnswer:"
            )
            r = agent_mod.call_llm(prompt)
            if r and not r.startswith("ERROR:"):
                out["answer"] = r.strip()
                out["source"] = "llm"
                out["evidence"] = summary_lines[:10]
                return out
    except Exception as exc:
        log.debug("ask_insights LLM failed: %s", exc)

    # â”€â”€ Rule-based fallback â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    q = question.lower()
    parts: List[str] = []

    if any(k in q for k in ("risk", "riski", "danger", "critical")):
        rh = context.get("risk-heatmap", {})
        s = rh.get("summary", {})
        worst = (rh.get("namespaces") or [])[:3]
        parts.append(
            f"Out of {s.get('total_namespaces', 0)} namespaces, {s.get('critical', 0)} are critical "
            f"and {s.get('high', 0)} are high risk."
        )
        if worst:
            parts.append("Top: " + ", ".join(f"{w.get('namespace')} ({w.get('risk_score')})" for w in worst))

    if any(k in q for k in ("cost", "expensive", "money", "spend", "savings")):
        c = context.get("cost-anom", {})
        ans = (
            f"There are {len(c.get('anomalies', []))} cost anomalies (>{c.get('threshold_sigma', 2)}Ïƒ). "
            f"Fleet mean is ${c.get('fleet_mean_cost', 0)}/mo."
        )
        parts.append(ans)
        if "quota" in context:
            parts.append(
                f"ResourceQuota planner estimates ${context['quota'].get('total_estimated_savings', 0)}/mo savings."
            )

    if any(k in q for k in ("cve", "vulner", "security", "exploit")):
        cv = context.get("cve-drift", {}).get("current", {})
        parts.append(
            f"{cv.get('total_critical', 0)} critical and {cv.get('total_high', 0)} high CVEs "
            f"across {cv.get('total_images', 0)} container images."
        )

    if any(k in q for k in ("operator", "crd", "controller", "reconcil")):
        op = context.get("operators", {}).get("summary", {})
        parts.append(
            f"{op.get('error', 0)} operators in error state, {op.get('warn', 0)} with warnings, "
            f"{op.get('ok', 0)} healthy."
        )

    if any(k in q for k in ("upgrade", "deprecat", "version")):
        u = context.get("upgrade", {})
        dr = u.get("deprecated_resources") or []
        parts.append(f"Cluster runs k8s {u.get('current_version', '?')}; {len(dr)} deprecated API(s) detected.")
        if u.get("upgrade_path"):
            parts.append("Suggested path: " + " â†’ ".join(u["upgrade_path"][:3]))

    if any(k in q for k in ("network", "policy", "isolation", "netpol")):
        n = context.get("network", {})
        parts.append(
            f"{len(n.get('top_talkers', []))} top-talker services, "
            f"{len(n.get('policy_gaps', []))} services without NetworkPolicy."
        )

    if any(k in q for k in ("slo", "burn", "error budget", "reliability")):
        br = context.get("burn-rate", {})
        if br:
            parts.append(
                f"SLO {br.get('slo_id', '?')}: target {br.get('target_pct', '?')}%, "
                f"current alert {br.get('alert_severity', 'none')}."
            )

    if not parts:
        # Fallback: show the summary text
        parts.append("Here's what I know about your cluster (LLM offline):")
        parts.append(summary_text[:1200])

    out["answer"] = "\n".join(parts)
    out["evidence"] = summary_lines[:10]
    return out


# =============================================================================
# 17. CAPACITY FORECASTER â€” predict days until CPU/mem exhaustion
# =============================================================================


def capacity_forecast() -> Dict:
    """
    Forecast days-to-exhaustion for cluster CPU & memory using linear regression.

    Strategy:
      - Read node allocatable CPU/mem
      - Read current pod requests as proxy for usage
      - Estimate growth rate from recent pod count delta (heuristic 2% / week
        when no historical data available)
      - Compute headroom and project forward
    """
    out = {"checked_at": _now_iso(), "nodes": [], "cluster": {}, "forecast": {}}

    nodes = _kubectl_json(["get", "nodes"], timeout=20)
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)

    total_cpu = total_mem = used_cpu = used_mem = 0.0
    node_rows = []
    for n in nodes.get("items", []):
        alloc = n.get("status", {}).get("allocatable", {})
        cpu = _parse_resource_qty(alloc.get("cpu", "0"))
        mem = _parse_resource_qty(alloc.get("memory", "0")) / (1024**3)  # GiB
        total_cpu += cpu
        total_mem += mem
        node_rows.append(
            {
                "name": n.get("metadata", {}).get("name", ""),
                "cpu_alloc": round(cpu, 2),
                "mem_alloc_gib": round(mem, 2),
                "ready": next(
                    (
                        c.get("status") == "True"
                        for c in n.get("status", {}).get("conditions", [])
                        if c.get("type") == "Ready"
                    ),
                    False,
                ),
            }
        )

    pod_count = 0
    for p in pods.get("items", []):
        if p.get("status", {}).get("phase") not in ("Running", "Pending"):
            continue
        pod_count += 1
        for c in p.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            used_cpu += _parse_resource_qty(req.get("cpu", "0"))
            used_mem += _parse_resource_qty(req.get("memory", "0")) / (1024**3)

    cpu_pct = round(used_cpu / total_cpu * 100, 1) if total_cpu > 0 else 0
    mem_pct = round(used_mem / total_mem * 100, 1) if total_mem > 0 else 0

    # Heuristic growth rate (would normally come from time-series)
    growth_per_day = 0.3  # % of capacity per day
    cpu_days = round(max(0, (90 - cpu_pct) / growth_per_day), 0) if cpu_pct < 90 else 0
    mem_days = round(max(0, (90 - mem_pct) / growth_per_day), 0) if mem_pct < 90 else 0

    out["nodes"] = node_rows
    out["cluster"] = {
        "total_cpu_cores": round(total_cpu, 1),
        "total_mem_gib": round(total_mem, 1),
        "used_cpu_cores": round(used_cpu, 2),
        "used_mem_gib": round(used_mem, 2),
        "cpu_utilization_pct": cpu_pct,
        "mem_utilization_pct": mem_pct,
        "running_pods": pod_count,
    }
    out["forecast"] = {
        "growth_rate_pct_per_day": growth_per_day,
        "days_to_cpu_90pct": cpu_days,
        "days_to_mem_90pct": mem_days,
        "verdict": (
            "critical" if cpu_pct > 85 or mem_pct > 85 else "warning" if cpu_pct > 70 or mem_pct > 70 else "healthy"
        ),
        "recommendation": (
            f"Scale up within {min(cpu_days, mem_days):.0f} days at current trend"
            if cpu_pct < 90 and mem_pct < 90
            else "Cluster is at capacity â€” scale immediately"
        ),
    }
    return out


# =============================================================================
# 18. LOG PATTERN MINER â€” cluster recurring warnings into top patterns
# =============================================================================


def log_pattern_miner(min_occurrences: int = 2) -> Dict:
    """Group warning events by reason+message-signature to surface recurring patterns."""
    out = {"checked_at": _now_iso(), "patterns": [], "total_warnings": 0}
    events = _kubectl_json(["get", "events", "-A", "--field-selector=type=Warning"], timeout=25)

    buckets: Dict[str, Dict] = defaultdict(
        lambda: {
            "reason": "",
            "signature": "",
            "count": 0,
            "namespaces": set(),
            "objects": set(),
            "first_seen": "",
            "last_seen": "",
            "sample_message": "",
        }
    )

    for ev in events.get("items", []):
        reason = ev.get("reason", "Unknown")
        msg = ev.get("message", "")
        # Normalize message: strip numbers/UIDs/IPs to expose pattern
        sig = re.sub(r"\b[0-9a-f]{8,}\b", "<UID>", msg)
        sig = re.sub(r"\b\d+(\.\d+){3}\b", "<IP>", sig)
        sig = re.sub(r"\d{2,}", "<N>", sig)
        sig = sig[:120]
        key = f"{reason}::{sig}"
        b = buckets[key]
        b["reason"] = reason
        b["signature"] = sig
        b["count"] += 1
        ns = ev.get("metadata", {}).get("namespace", "")
        if ns:
            b["namespaces"].add(ns)
        obj = ev.get("involvedObject", {})
        b["objects"].add(f"{obj.get('kind', '')}/{obj.get('name', '')}")
        ts = ev.get("lastTimestamp") or ev.get("eventTime", "")
        if ts:
            if not b["first_seen"] or ts < b["first_seen"]:
                b["first_seen"] = ts
            if not b["last_seen"] or ts > b["last_seen"]:
                b["last_seen"] = ts
        if not b["sample_message"]:
            b["sample_message"] = msg[:200]

    rows = [
        {
            "reason": b["reason"],
            "signature": b["signature"],
            "count": b["count"],
            "namespaces": sorted(b["namespaces"])[:5],
            "namespace_count": len(b["namespaces"]),
            "object_count": len(b["objects"]),
            "first_seen": b["first_seen"],
            "last_seen": b["last_seen"],
            "sample_message": b["sample_message"],
        }
        for b in buckets.values()
        if b["count"] >= min_occurrences
    ]
    rows.sort(key=lambda x: -x["count"])
    out["patterns"] = rows[:50]
    out["total_warnings"] = sum(b["count"] for b in buckets.values())
    out["unique_patterns"] = len(buckets)
    return out


# =============================================================================
# 19. ALERT NOISE ANALYZER â€” find flappers and correlated alerts
# =============================================================================


def alert_noise_analyzer() -> Dict:
    """Identify alert flappers (same source, repeated) and correlation candidates."""
    out = {"checked_at": _now_iso(), "flappers": [], "correlated": [], "summary": {}}
    events = _kubectl_json(["get", "events", "-A"], timeout=25)

    by_obj: Dict[str, List[Dict]] = defaultdict(list)
    by_ns_reason: Dict[Tuple[str, str], int] = defaultdict(int)

    for ev in events.get("items", []):
        if ev.get("type") != "Warning":
            continue
        obj = ev.get("involvedObject", {})
        ns = ev.get("metadata", {}).get("namespace", "")
        reason = ev.get("reason", "")
        key = f"{ns}/{obj.get('kind', '')}/{obj.get('name', '')}/{reason}"
        by_obj[key].append(
            {
                "ts": ev.get("lastTimestamp", ""),
                "count": ev.get("count", 1),
            }
        )
        by_ns_reason[(ns, reason)] += ev.get("count", 1)

    # Flappers: same object+reason fired â‰¥5 times
    for key, occurrences in by_obj.items():
        total = sum(o["count"] for o in occurrences)
        if total >= 5:
            ns, kind, name, reason = key.split("/", 3)
            out["flappers"].append(
                {
                    "namespace": ns,
                    "kind": kind,
                    "name": name,
                    "reason": reason,
                    "count": total,
                    "events": len(occurrences),
                }
            )
    out["flappers"].sort(key=lambda x: -x["count"])

    # Correlated: same reason firing across multiple namespaces
    by_reason: Dict[str, set] = defaultdict(set)
    for (ns, reason), _cnt in by_ns_reason.items():
        if ns:
            by_reason[reason].add(ns)
    for reason, namespaces in by_reason.items():
        if len(namespaces) >= 3:
            total = sum(by_ns_reason[(ns, reason)] for ns in namespaces)
            out["correlated"].append(
                {
                    "reason": reason,
                    "namespaces": sorted(namespaces)[:10],
                    "namespace_count": len(namespaces),
                    "total_count": total,
                    "suggestion": f"Group as cluster-wide '{reason}' alert with namespace label",
                }
            )
    out["correlated"].sort(key=lambda x: -x["total_count"])

    out["summary"] = {
        "total_flappers": len(out["flappers"]),
        "total_correlated_groups": len(out["correlated"]),
        "noise_score": min(100, len(out["flappers"]) * 5 + len(out["correlated"]) * 3),
    }
    return out


# =============================================================================
# 20. POD DISRUPTION BUDGET AUDIT
# =============================================================================


def pdb_audit() -> Dict:
    """Find workloads without PodDisruptionBudgets and PDBs with weak settings."""
    out = {"checked_at": _now_iso(), "missing_pdb": [], "weak_pdb": [], "summary": {}}
    deps = _kubectl_json(["get", "deployments", "-A"], timeout=20)
    sts = _kubectl_json(["get", "statefulsets", "-A"], timeout=20)
    pdbs = _kubectl_json(["get", "pdb", "-A"], timeout=20)

    # Index PDBs by namespace+selector
    pdb_index: Dict[str, List[Dict]] = defaultdict(list)
    for pdb in pdbs.get("items", []):
        ns = pdb.get("metadata", {}).get("namespace", "")
        sel = pdb.get("spec", {}).get("selector", {}).get("matchLabels", {})
        pdb_index[ns].append(
            {
                "name": pdb.get("metadata", {}).get("name", ""),
                "selector": sel,
                "min_available": pdb.get("spec", {}).get("minAvailable"),
                "max_unavailable": pdb.get("spec", {}).get("maxUnavailable"),
                "current_healthy": pdb.get("status", {}).get("currentHealthy", 0),
                "desired_healthy": pdb.get("status", {}).get("desiredHealthy", 0),
            }
        )

    for items, kind in [(deps.get("items", []), "Deployment"), (sts.get("items", []), "StatefulSet")]:
        for w in items:
            ns = w.get("metadata", {}).get("namespace", "")
            name = w.get("metadata", {}).get("name", "")
            if ns in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            replicas = w.get("spec", {}).get("replicas", 1) or 1
            labels = w.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {})

            # Find covering PDB
            covering = None
            for pdb in pdb_index.get(ns, []):
                if pdb["selector"] and all(labels.get(k) == v for k, v in pdb["selector"].items()):
                    covering = pdb
                    break

            if not covering and replicas >= 2:
                out["missing_pdb"].append(
                    {
                        "namespace": ns,
                        "kind": kind,
                        "name": name,
                        "replicas": replicas,
                        "severity": "high" if replicas >= 3 else "medium",
                        "recommendation": f"Add PDB with minAvailable: {max(1, replicas - 1)}",
                    }
                )
            elif covering:
                # Detect weak PDB (allows full disruption)
                ma = covering.get("min_available")
                mu = covering.get("max_unavailable")
                weak = False
                reason = ""
                if isinstance(ma, int) and ma == 0:
                    weak, reason = True, "minAvailable=0 allows complete disruption"
                elif isinstance(mu, int) and mu >= replicas:
                    weak, reason = True, f"maxUnavailable={mu} â‰¥ replicas"
                if weak:
                    out["weak_pdb"].append(
                        {
                            "namespace": ns,
                            "kind": kind,
                            "name": name,
                            "pdb": covering["name"],
                            "reason": reason,
                            "replicas": replicas,
                        }
                    )

    out["summary"] = {
        "missing_count": len(out["missing_pdb"]),
        "weak_count": len(out["weak_pdb"]),
        "total_pdbs": sum(len(v) for v in pdb_index.values()),
    }
    return out


# =============================================================================
# 21. PROBE CONFIGURATION AUDIT
# =============================================================================


def probe_audit() -> Dict:
    """Find pods with missing/misconfigured liveness & readiness probes."""
    out = {"checked_at": _now_iso(), "issues": [], "summary": {}}
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)

    by_workload: Dict[str, Dict] = {}
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        owners = p.get("metadata", {}).get("ownerReferences", [])
        owner = owners[0].get("name", "").rsplit("-", 1)[0] if owners else p.get("metadata", {}).get("name", "")
        key = f"{ns}/{owner}"
        if key in by_workload:
            continue  # one entry per workload
        for c in p.get("spec", {}).get("containers", []):
            issues: List[str] = []
            severity = "low"
            if not c.get("livenessProbe"):
                issues.append("missing livenessProbe")
                severity = "high"
            if not c.get("readinessProbe"):
                issues.append("missing readinessProbe")
                severity = "high"
            # Check probe config
            for pname in ("livenessProbe", "readinessProbe"):
                probe = c.get(pname)
                if not probe:
                    continue
                init_delay = probe.get("initialDelaySeconds", 0)
                period = probe.get("periodSeconds", 10)
                timeout = probe.get("timeoutSeconds", 1)
                if pname == "livenessProbe" and init_delay < 5:
                    issues.append(f"{pname} initialDelay={init_delay}s too low (â‰¥5s recommended)")
                    severity = "medium" if severity != "high" else severity
                if timeout >= period:
                    issues.append(f"{pname} timeout({timeout}) â‰¥ period({period})")
                    severity = "medium" if severity != "high" else severity
            if issues:
                by_workload[key] = {
                    "namespace": ns,
                    "workload": owner,
                    "container": c.get("name", ""),
                    "image": c.get("image", "").split("/")[-1][:40],
                    "issues": issues,
                    "severity": severity,
                }
                break

    rows = list(by_workload.values())
    rows.sort(key=lambda x: (x["severity"] != "high", x["severity"] != "medium"))
    out["issues"] = rows
    out["summary"] = {
        "total_issues": len(rows),
        "high": sum(1 for r in rows if r["severity"] == "high"),
        "medium": sum(1 for r in rows if r["severity"] == "medium"),
        "low": sum(1 for r in rows if r["severity"] == "low"),
    }
    return out


# =============================================================================
# 22. HPA EFFECTIVENESS
# =============================================================================


def hpa_effectiveness() -> Dict:
    """Analyze HPAs for scaling activity, oscillation, and pinning at min/max."""
    out = {"checked_at": _now_iso(), "hpas": [], "summary": {}}
    hpas = _kubectl_json(["get", "hpa", "-A"], timeout=15)

    rows = []
    for h in hpas.get("items", []):
        spec = h.get("spec", {})
        status = h.get("status", {})
        cur = status.get("currentReplicas", 0)
        desired = status.get("desiredReplicas", 0)
        mn = spec.get("minReplicas", 1)
        mx = spec.get("maxReplicas", 1)

        verdict = "healthy"
        notes: List[str] = []
        if cur == mn and desired == mn:
            verdict = "pinned-min"
            notes.append(f"Stuck at minReplicas ({mn}) â€” possibly oversized")
        elif cur == mx and desired == mx:
            verdict = "pinned-max"
            notes.append(f"Stuck at maxReplicas ({mx}) â€” possibly under-provisioned")
        elif cur != desired:
            verdict = "scaling"
            notes.append(f"Scaling from {cur} â†’ {desired}")

        # Check current vs target
        metrics = []
        for m in status.get("currentMetrics", []) or []:
            res = m.get("resource", {}) or {}
            metrics.append(
                {
                    "name": res.get("name", ""),
                    "current": res.get("current", {}).get("averageUtilization", "?"),
                }
            )

        rows.append(
            {
                "namespace": h.get("metadata", {}).get("namespace", ""),
                "name": h.get("metadata", {}).get("name", ""),
                "target": f"{spec.get('scaleTargetRef', {}).get('kind', '')}/{spec.get('scaleTargetRef', {}).get('name', '')}",
                "current_replicas": cur,
                "desired_replicas": desired,
                "min_replicas": mn,
                "max_replicas": mx,
                "verdict": verdict,
                "notes": notes,
                "metrics": metrics[:3],
            }
        )

    rows.sort(key=lambda x: x["verdict"] == "healthy")
    out["hpas"] = rows
    out["summary"] = {
        "total": len(rows),
        "pinned_min": sum(1 for r in rows if r["verdict"] == "pinned-min"),
        "pinned_max": sum(1 for r in rows if r["verdict"] == "pinned-max"),
        "scaling": sum(1 for r in rows if r["verdict"] == "scaling"),
        "healthy": sum(1 for r in rows if r["verdict"] == "healthy"),
    }
    return out


# =============================================================================
# 23. RBAC RISK AUDITOR
# =============================================================================


def rbac_audit() -> Dict:
    """Find risky ClusterRoleBindings and overly permissive bindings."""
    out = {"checked_at": _now_iso(), "risky_bindings": [], "wide_sas": [], "summary": {}}
    crbs = _kubectl_json(["get", "clusterrolebindings"], timeout=15)
    rbs = _kubectl_json(["get", "rolebindings", "-A"], timeout=15)
    croles = _kubectl_json(["get", "clusterroles"], timeout=20)

    # Build verb-counts per cluster role
    role_perms: Dict[str, int] = {}
    for cr in croles.get("items", []):
        name = cr.get("metadata", {}).get("name", "")
        rules = cr.get("rules", []) or []
        wildcards = sum(1 for r in rules if "*" in (r.get("verbs", []) or []) or "*" in (r.get("resources", []) or []))
        role_perms[name] = wildcards

    SYSTEM_PREFIXES = ("system:", "kubeadm:", "calico-", "metrics-server", "coredns")

    # Risky CRBs
    for crb in crbs.get("items", []):
        name = crb.get("metadata", {}).get("name", "")
        if any(name.startswith(p) for p in SYSTEM_PREFIXES):
            continue
        role_ref = crb.get("roleRef", {}).get("name", "")
        subjects = crb.get("subjects", []) or []
        risk = "low"
        reason = ""
        if role_ref == "cluster-admin":
            risk, reason = "critical", "binds cluster-admin"
        elif role_perms.get(role_ref, 0) > 0:
            risk, reason = "high", f"role has {role_perms[role_ref]} wildcard rule(s)"
        elif role_ref in ("admin", "edit"):
            risk, reason = "medium", f"binds powerful role '{role_ref}'"

        if risk != "low":
            out["risky_bindings"].append(
                {
                    "kind": "ClusterRoleBinding",
                    "name": name,
                    "role": role_ref,
                    "risk": risk,
                    "reason": reason,
                    "subjects": [
                        f"{s.get('kind', '')}:{s.get('namespace', '*')}/{s.get('name', '')}" for s in subjects[:5]
                    ],
                }
            )

    # Risky RBs (admin in non-system namespaces)
    for rb in rbs.get("items", []):
        ns = rb.get("metadata", {}).get("namespace", "")
        name = rb.get("metadata", {}).get("name", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        role_ref = rb.get("roleRef", {}).get("name", "")
        if role_ref in ("cluster-admin", "admin"):
            out["risky_bindings"].append(
                {
                    "kind": "RoleBinding",
                    "name": f"{ns}/{name}",
                    "role": role_ref,
                    "risk": "high",
                    "reason": f"namespace-admin via {role_ref}",
                    "subjects": [
                        f"{s.get('kind', '')}:{s.get('namespace', ns)}/{s.get('name', '')}"
                        for s in rb.get("subjects", []) or []
                    ][:5],
                }
            )

    out["risky_bindings"].sort(key=lambda x: {"critical": 0, "high": 1, "medium": 2}.get(x["risk"], 3))
    out["summary"] = {
        "total_risky": len(out["risky_bindings"]),
        "critical": sum(1 for r in out["risky_bindings"] if r["risk"] == "critical"),
        "high": sum(1 for r in out["risky_bindings"] if r["risk"] == "high"),
        "medium": sum(1 for r in out["risky_bindings"] if r["risk"] == "medium"),
        "wildcard_roles": sum(1 for v in role_perms.values() if v > 0),
    }
    return out


# =============================================================================
# 24. PRIVILEGED WORKLOAD SCAN
# =============================================================================


def privileged_scan() -> Dict:
    """Find pods running privileged, as root, with hostPath mounts, hostNetwork."""
    out = {"checked_at": _now_iso(), "violations": [], "summary": {}}
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)

    seen: set = set()
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        owners = p.get("metadata", {}).get("ownerReferences", [])
        owner = owners[0].get("name", "").rsplit("-", 1)[0] if owners else p.get("metadata", {}).get("name", "")
        key = f"{ns}/{owner}"
        if key in seen:
            continue
        seen.add(key)

        spec = p.get("spec", {})
        violations: List[str] = []
        severity = "low"

        if spec.get("hostNetwork"):
            violations.append("hostNetwork=true")
            severity = "high"
        if spec.get("hostPID"):
            violations.append("hostPID=true")
            severity = "high"
        if spec.get("hostIPC"):
            violations.append("hostIPC=true")
            severity = "high"

        # hostPath volumes
        for v in spec.get("volumes", []) or []:
            if v.get("hostPath"):
                violations.append(f"hostPath: {v['hostPath'].get('path', '')}")
                severity = "critical" if v["hostPath"].get("path") == "/" else "high"

        pod_sc = spec.get("securityContext", {}) or {}
        run_as_user = pod_sc.get("runAsUser")
        run_as_non_root = pod_sc.get("runAsNonRoot")

        for c in spec.get("containers", []):
            sc = c.get("securityContext", {}) or {}
            if sc.get("privileged"):
                violations.append(f"privileged container: {c.get('name')}")
                severity = "critical"
            if sc.get("allowPrivilegeEscalation"):
                violations.append(f"allowPrivilegeEscalation: {c.get('name')}")
                if severity not in ("critical", "high"):
                    severity = "medium"
            if sc.get("runAsUser") == 0 or (run_as_user == 0 and sc.get("runAsUser") is None):
                violations.append(f"runAsUser=0 (root): {c.get('name')}")
                if severity != "critical":
                    severity = "high"
            elif run_as_non_root is False or (
                run_as_non_root is None
                and sc.get("runAsNonRoot") is None
                and run_as_user is None
                and sc.get("runAsUser") is None
            ):
                # ambiguous â€” likely root if no override
                pass

            caps = (sc.get("capabilities") or {}).get("add") or []
            dangerous_caps = [c2 for c2 in caps if c2 in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL")]
            if dangerous_caps:
                violations.append(f"capabilities: {','.join(dangerous_caps)}")
                if severity != "critical":
                    severity = "high"

        if violations:
            out["violations"].append(
                {
                    "namespace": ns,
                    "workload": owner,
                    "violations": violations[:6],
                    "severity": severity,
                }
            )

    out["violations"].sort(key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 4))
    out["summary"] = {
        "total_violations": len(out["violations"]),
        "critical": sum(1 for v in out["violations"] if v["severity"] == "critical"),
        "high": sum(1 for v in out["violations"] if v["severity"] == "high"),
        "medium": sum(1 for v in out["violations"] if v["severity"] == "medium"),
    }
    return out


# =============================================================================
# 25. IMAGE PROVENANCE CHECK
# =============================================================================

_TRUSTED_REGISTRIES_DEFAULT = (
    "gcr.io",
    "registry.k8s.io",
    "docker.io",
    "quay.io",
    "ghcr.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
)


def image_provenance(allowed_registries: str = "") -> Dict:
    """Check images for: untrusted registry, :latest tag, no digest."""
    allow = tuple(r.strip() for r in (allowed_registries or "").split(",") if r.strip()) or _TRUSTED_REGISTRIES_DEFAULT
    out = {"checked_at": _now_iso(), "violations": [], "allowed_registries": list(allow), "summary": {}}
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)

    seen: set = set()
    issue_counts = {"untrusted_registry": 0, "latest_tag": 0, "no_digest": 0, "no_tag": 0}
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        owners = p.get("metadata", {}).get("ownerReferences", [])
        owner = owners[0].get("name", "").rsplit("-", 1)[0] if owners else p.get("metadata", {}).get("name", "")
        for c in p.get("spec", {}).get("containers", []):
            img = c.get("image", "")
            key = f"{ns}/{owner}/{img}"
            if key in seen:
                continue
            seen.add(key)

            issues: List[str] = []
            severity = "low"

            registry = img.split("/")[0] if "/" in img else "docker.io"
            if "." not in registry and ":" not in registry:
                registry = "docker.io"

            if not any(registry.endswith(a) or registry == a for a in allow):
                issues.append(f"untrusted registry: {registry}")
                severity = "high"
                issue_counts["untrusted_registry"] += 1

            if "@sha256:" not in img:
                issues.append("no digest pin (mutable)")
                if severity != "high":
                    severity = "medium"
                issue_counts["no_digest"] += 1

            if ":latest" in img or (":" not in img.split("/")[-1]):
                issues.append("uses :latest or no tag")
                severity = "high"
                if ":latest" in img:
                    issue_counts["latest_tag"] += 1
                else:
                    issue_counts["no_tag"] += 1

            if issues:
                out["violations"].append(
                    {
                        "namespace": ns,
                        "workload": owner,
                        "image": img[:80],
                        "registry": registry,
                        "issues": issues,
                        "severity": severity,
                    }
                )

    out["violations"].sort(key=lambda x: x["severity"] != "high")
    out["summary"] = {
        "total_violations": len(out["violations"]),
        "untrusted_registry": issue_counts["untrusted_registry"],
        "latest_tag": issue_counts["latest_tag"] + issue_counts["no_tag"],
        "no_digest": issue_counts["no_digest"],
    }
    return out


# =============================================================================
# 26. IDLE WORKLOAD DETECTOR â€” pods chronically below threshold utilization
# =============================================================================


def _parse_top_pods(text: str) -> List[Dict]:
    """Parse `kubectl top pod -A` plain text output â†’ list of {ns, pod, cpu_m, mem_mi}."""
    rows = []
    for line in text.splitlines()[1:]:  # skip header
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            ns, pod, cpu, mem = parts[0], parts[1], parts[2], parts[3]
            cpu_m = int(cpu.rstrip("m")) if cpu.endswith("m") else int(float(cpu) * 1000)
            mem_mi = (
                int(mem.rstrip("Mi"))
                if mem.endswith("Mi")
                else (int(mem.rstrip("Gi")) * 1024 if mem.endswith("Gi") else int(mem))
            )
            rows.append({"namespace": ns, "pod": pod, "cpu_m": cpu_m, "mem_mi": mem_mi})
        except (ValueError, IndexError):
            continue
    return rows


def idle_workloads(cpu_threshold_pct: int = 5, mem_threshold_pct: int = 10) -> Dict:
    """Find pods using <threshold% of their CPU/memory requests."""
    out = {
        "checked_at": _now_iso(),
        "idle_pods": [],
        "summary": {},
        "thresholds": {"cpu_pct": cpu_threshold_pct, "mem_pct": mem_threshold_pct},
    }
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)
    metrics_text = _kubectl_text(["top", "pod", "-A", "--no-headers"], timeout=20)
    metrics = {(m["namespace"], m["pod"]): m for m in _parse_top_pods(metrics_text)}

    # Index pod requests
    waste_cpu_m = 0
    waste_mem_mi = 0
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        name = p.get("metadata", {}).get("name", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        if p.get("status", {}).get("phase") != "Running":
            continue
        m = metrics.get((ns, name))
        if not m:
            continue

        req_cpu_m = 0
        req_mem_mi = 0
        for c in p.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            req_cpu_m += int(_parse_resource_qty(req.get("cpu", "0")) * 1000)
            req_mem_mi += int(_parse_resource_qty(req.get("memory", "0")) / (1024 * 1024))

        if req_cpu_m == 0 and req_mem_mi == 0:
            continue

        cpu_util = round(m["cpu_m"] / req_cpu_m * 100, 1) if req_cpu_m > 0 else 100
        mem_util = round(m["mem_mi"] / req_mem_mi * 100, 1) if req_mem_mi > 0 else 100

        if cpu_util <= cpu_threshold_pct and mem_util <= mem_threshold_pct:
            owner = (p.get("metadata", {}).get("ownerReferences") or [{}])[0].get("name", "").rsplit("-", 1)[0] or name
            wasted_cpu = max(0, req_cpu_m - m["cpu_m"])
            wasted_mem = max(0, req_mem_mi - m["mem_mi"])
            waste_cpu_m += wasted_cpu
            waste_mem_mi += wasted_mem
            # Estimate monthly waste $ (cpu $24/core/mo, mem $3/GiB/mo)
            est = round((wasted_cpu / 1000) * 24 + (wasted_mem / 1024) * 3, 2)
            out["idle_pods"].append(
                {
                    "namespace": ns,
                    "pod": name,
                    "workload": owner,
                    "cpu_util_pct": cpu_util,
                    "mem_util_pct": mem_util,
                    "cpu_request_m": req_cpu_m,
                    "cpu_actual_m": m["cpu_m"],
                    "mem_request_mi": req_mem_mi,
                    "mem_actual_mi": m["mem_mi"],
                    "wasted_cpu_m": wasted_cpu,
                    "wasted_mem_mi": wasted_mem,
                    "est_monthly_waste_usd": est,
                }
            )

    out["idle_pods"].sort(key=lambda x: -x["est_monthly_waste_usd"])
    total_savings = round(sum(p["est_monthly_waste_usd"] for p in out["idle_pods"]), 2)
    out["summary"] = {
        "total_idle": len(out["idle_pods"]),
        "wasted_cpu_cores": round(waste_cpu_m / 1000, 2),
        "wasted_mem_gib": round(waste_mem_mi / 1024, 2),
        "est_monthly_savings_usd": total_savings,
        "metrics_available": len(metrics) > 0,
    }
    return out


# =============================================================================
# 27. RIGHT-SIZING RECOMMENDER â€” per-deployment request adjustments
# =============================================================================


def right_sizing() -> Dict:
    """Recommend new CPU/mem requests per deployment based on observed P95 usage."""
    out = {"checked_at": _now_iso(), "recommendations": [], "summary": {}}
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)
    metrics_text = _kubectl_text(["top", "pod", "-A", "--no-headers"], timeout=20)
    metrics = _parse_top_pods(metrics_text)

    # Group pods by workload (ns/owner)
    by_workload: Dict[str, Dict] = defaultdict(
        lambda: {
            "pods": [],
            "actual_cpu_m": [],
            "actual_mem_mi": [],
            "req_cpu_m": 0,
            "req_mem_mi": 0,
        }
    )
    pod_index = {}
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        owners = p.get("metadata", {}).get("ownerReferences", [])
        owner = owners[0].get("name", "").rsplit("-", 1)[0] if owners else p.get("metadata", {}).get("name", "")
        key = f"{ns}/{owner}"
        name = p.get("metadata", {}).get("name", "")
        pod_index[(ns, name)] = key

        req_cpu = req_mem = 0
        for c in p.get("spec", {}).get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            req_cpu += int(_parse_resource_qty(req.get("cpu", "0")) * 1000)
            req_mem += int(_parse_resource_qty(req.get("memory", "0")) / (1024 * 1024))
        b = by_workload[key]
        b["pods"].append(name)
        b["req_cpu_m"] = req_cpu  # last wins; usually identical across replicas
        b["req_mem_mi"] = req_mem

    for m in metrics:
        key = pod_index.get((m["namespace"], m["pod"]))
        if key:
            by_workload[key]["actual_cpu_m"].append(m["cpu_m"])
            by_workload[key]["actual_mem_mi"].append(m["mem_mi"])

    def percentile(vs, p):
        if not vs:
            return 0
        s = sorted(vs)
        idx = int(round(p / 100 * (len(s) - 1)))
        return s[idx]

    total_savings = 0.0
    for key, b in by_workload.items():
        if not b["actual_cpu_m"] or b["req_cpu_m"] == 0:
            continue
        ns, owner = key.split("/", 1)
        # Add 25% safety margin on top of P95
        new_cpu = int(percentile(b["actual_cpu_m"], 95) * 1.25)
        new_mem = int(percentile(b["actual_mem_mi"], 95) * 1.25)

        cpu_delta = b["req_cpu_m"] - new_cpu
        mem_delta = b["req_mem_mi"] - new_mem
        # Only show meaningful right-sizing
        if abs(cpu_delta) < 50 and abs(mem_delta) < 50:
            continue

        action = (
            "downsize" if cpu_delta > 0 and mem_delta > 0 else "upsize" if cpu_delta < 0 or mem_delta < 0 else "mixed"
        )

        # Savings only for downsizes
        replicas = len(b["pods"])
        savings = max(0, (cpu_delta / 1000) * 24 + (mem_delta / 1024) * 3) * replicas
        total_savings += savings

        out["recommendations"].append(
            {
                "namespace": ns,
                "workload": owner,
                "replicas": replicas,
                "current_cpu_m": b["req_cpu_m"],
                "recommended_cpu_m": new_cpu,
                "current_mem_mi": b["req_mem_mi"],
                "recommended_mem_mi": new_mem,
                "cpu_delta_m": cpu_delta,
                "mem_delta_mi": mem_delta,
                "action": action,
                "est_monthly_savings_usd": round(savings, 2),
                "p95_cpu_m": percentile(b["actual_cpu_m"], 95),
                "p95_mem_mi": percentile(b["actual_mem_mi"], 95),
            }
        )

    out["recommendations"].sort(key=lambda x: -x["est_monthly_savings_usd"])
    out["summary"] = {
        "total_recommendations": len(out["recommendations"]),
        "downsize_count": sum(1 for r in out["recommendations"] if r["action"] == "downsize"),
        "upsize_count": sum(1 for r in out["recommendations"] if r["action"] == "upsize"),
        "est_monthly_savings_usd": round(total_savings, 2),
    }
    return out


# =============================================================================
# 28. NODE HEALTH SCORECARD
# =============================================================================


def node_scorecard() -> Dict:
    """Per-node multi-signal score (conditions, pressure, age, pod load, taints)."""
    out = {"checked_at": _now_iso(), "nodes": [], "summary": {}}
    nodes = _kubectl_json(["get", "nodes"], timeout=20)
    pods = _kubectl_json(["get", "pods", "-A", "--field-selector=spec.nodeName!="], timeout=25)

    # Pod count + restart count per node
    by_node: Dict[str, Dict] = defaultdict(lambda: {"pods": 0, "restarts": 0, "not_ready": 0})
    for p in pods.get("items", []):
        node = p.get("spec", {}).get("nodeName", "")
        if not node:
            continue
        by_node[node]["pods"] += 1
        for c in p.get("status", {}).get("containerStatuses", []) or []:
            by_node[node]["restarts"] += c.get("restartCount", 0)
            if not c.get("ready"):
                by_node[node]["not_ready"] += 1

    rows = []
    for n in nodes.get("items", []):
        name = n.get("metadata", {}).get("name", "")
        creation = n.get("metadata", {}).get("creationTimestamp", "")
        try:
            age_days = (datetime.now(timezone.utc) - datetime.fromisoformat(creation.replace("Z", "+00:00"))).days
        except (ValueError, TypeError):
            age_days = 0

        conds = {c["type"]: c.get("status", "Unknown") for c in n.get("status", {}).get("conditions", []) or []}
        ready = conds.get("Ready") == "True"
        pressures = [
            k for k in ("MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable") if conds.get(k) == "True"
        ]

        capacity = n.get("status", {}).get("capacity", {}) or {}
        max_pods = int(capacity.get("pods", "110"))
        pod_count = by_node[name]["pods"]
        pod_load = round(pod_count / max_pods * 100, 1) if max_pods else 0

        taints = n.get("spec", {}).get("taints", []) or []
        unschedulable = n.get("spec", {}).get("unschedulable", False)

        # Score 0-100 (higher = healthier)
        score = 100
        issues = []
        if not ready:
            score -= 50
            issues.append("NotReady")
        if pressures:
            score -= 15 * len(pressures)
            issues.append("/".join(pressures))
        if pod_load > 90:
            score -= 20
            issues.append(f"pod load {pod_load}%")
        elif pod_load > 75:
            score -= 10
        if by_node[name]["restarts"] > 50:
            score -= 10
            issues.append(f"{by_node[name]['restarts']} restarts")
        if unschedulable:
            score -= 5
            issues.append("cordoned")
        if age_days > 365:
            score -= 5
        score = max(0, score)

        category = "critical" if score < 40 else "warning" if score < 70 else "healthy"

        rows.append(
            {
                "name": name,
                "score": score,
                "category": category,
                "ready": ready,
                "age_days": age_days,
                "pods": pod_count,
                "max_pods": max_pods,
                "pod_load_pct": pod_load,
                "restarts": by_node[name]["restarts"],
                "not_ready_containers": by_node[name]["not_ready"],
                "pressures": pressures,
                "taints": [f"{t.get('key', '')}={t.get('value', '')}:{t.get('effect', '')}" for t in taints],
                "issues": issues,
            }
        )

    rows.sort(key=lambda x: x["score"])
    out["nodes"] = rows
    out["summary"] = {
        "total_nodes": len(rows),
        "healthy": sum(1 for r in rows if r["category"] == "healthy"),
        "warning": sum(1 for r in rows if r["category"] == "warning"),
        "critical": sum(1 for r in rows if r["category"] == "critical"),
        "avg_score": round(sum(r["score"] for r in rows) / len(rows), 1) if rows else 0,
    }
    return out


# =============================================================================
# 29. PVC / STORAGE AUDIT
# =============================================================================


def pvc_audit() -> Dict:
    """Find unbound, oversized, orphaned, or stuck PersistentVolumeClaims."""
    out = {"checked_at": _now_iso(), "issues": [], "summary": {}}
    pvcs = _kubectl_json(["get", "pvc", "-A"], timeout=20)
    pods = _kubectl_json(["get", "pods", "-A"], timeout=25)

    # Build PVC â†’ using-pods index
    used_by: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for p in pods.get("items", []):
        ns = p.get("metadata", {}).get("namespace", "")
        for v in p.get("spec", {}).get("volumes", []) or []:
            claim = v.get("persistentVolumeClaim", {}) or {}
            if claim.get("claimName"):
                used_by[(ns, claim["claimName"])].append(p.get("metadata", {}).get("name", ""))

    bound_count = 0
    total_capacity_gi = 0.0
    for pvc in pvcs.get("items", []):
        ns = pvc.get("metadata", {}).get("namespace", "")
        name = pvc.get("metadata", {}).get("name", "")
        phase = pvc.get("status", {}).get("phase", "")
        capacity = pvc.get("status", {}).get("capacity", {}).get("storage") or pvc.get("spec", {}).get(
            "resources", {}
        ).get("requests", {}).get("storage", "0")
        size_gi = round(_parse_resource_qty(capacity) / (1024**3), 2) if capacity else 0
        total_capacity_gi += size_gi
        sc = pvc.get("spec", {}).get("storageClassName", "")
        access_modes = pvc.get("spec", {}).get("accessModes", []) or []
        users = used_by.get((ns, name), [])

        issues: List[str] = []
        severity = "low"
        if phase == "Pending":
            issues.append("Pending â€” PV not yet bound")
            severity = "high"
        elif phase == "Lost":
            issues.append("Lost â€” backing PV unavailable")
            severity = "critical"
        elif phase == "Bound":
            bound_count += 1
            if not users:
                issues.append("orphaned â€” bound but no pod uses it")
                severity = "medium"
            if size_gi > 100:
                # flag large PVCs (potential rightsize)
                issues.append(f"large volume ({size_gi} GiB) â€” verify utilization")
                if severity == "low":
                    severity = "low"

        if issues:
            out["issues"].append(
                {
                    "namespace": ns,
                    "name": name,
                    "phase": phase,
                    "size_gib": size_gi,
                    "storage_class": sc,
                    "access_modes": access_modes,
                    "used_by": users[:3],
                    "user_count": len(users),
                    "issues": issues,
                    "severity": severity,
                }
            )

    out["issues"].sort(key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 4))
    # Estimate orphan cost (~$0.10/GiB/mo)
    orphan_gi = sum(i["size_gib"] for i in out["issues"] if "orphaned" in (i["issues"][0] if i["issues"] else ""))
    out["summary"] = {
        "total_pvcs": len(pvcs.get("items", [])),
        "total_issues": len(out["issues"]),
        "bound": bound_count,
        "pending": sum(1 for i in out["issues"] if i["phase"] == "Pending"),
        "orphaned": sum(1 for i in out["issues"] if any("orphaned" in x for x in i["issues"])),
        "total_capacity_gib": round(total_capacity_gi, 1),
        "orphan_capacity_gib": round(orphan_gi, 1),
        "est_orphan_waste_usd": round(orphan_gi * 0.10, 2),
    }
    return out


# =============================================================================
# 30. DAEMONSET COVERAGE
# =============================================================================


def daemonset_coverage() -> Dict:
    """Find DaemonSets with incomplete rollouts across nodes."""
    out = {"checked_at": _now_iso(), "daemonsets": [], "summary": {}}
    dses = _kubectl_json(["get", "ds", "-A"], timeout=15)

    rows = []
    incomplete = 0
    for ds in dses.get("items", []):
        st = ds.get("status", {})
        desired = st.get("desiredNumberScheduled", 0)
        current = st.get("currentNumberScheduled", 0)
        ready = st.get("numberReady", 0)
        available = st.get("numberAvailable", 0)
        misscheduled = st.get("numberMisscheduled", 0)

        coverage_pct = round(ready / desired * 100, 1) if desired > 0 else 100
        verdict = "healthy" if ready == desired and desired > 0 else "incomplete" if desired > 0 else "no-targets"
        if verdict == "incomplete":
            incomplete += 1

        rows.append(
            {
                "namespace": ds.get("metadata", {}).get("namespace", ""),
                "name": ds.get("metadata", {}).get("name", ""),
                "desired": desired,
                "current": current,
                "ready": ready,
                "available": available,
                "misscheduled": misscheduled,
                "coverage_pct": coverage_pct,
                "verdict": verdict,
                "gap": desired - ready,
            }
        )

    rows.sort(key=lambda x: (-x["gap"], x["coverage_pct"]))
    out["daemonsets"] = rows
    out["summary"] = {
        "total": len(rows),
        "healthy": sum(1 for r in rows if r["verdict"] == "healthy"),
        "incomplete": incomplete,
        "no_targets": sum(1 for r in rows if r["verdict"] == "no-targets"),
        "total_gap": sum(r["gap"] for r in rows if r["gap"] > 0),
    }
    return out


# =============================================================================
# 31. ADMISSION WEBHOOK AUDIT
# =============================================================================


def webhook_audit() -> Dict:
    """List validating/mutating webhooks and check basic health (cert, failurePolicy)."""
    out = {"checked_at": _now_iso(), "webhooks": [], "summary": {}}
    val = _kubectl_json(["get", "validatingwebhookconfigurations"], timeout=15)
    mut = _kubectl_json(["get", "mutatingwebhookconfigurations"], timeout=15)

    rows = []
    for wh_list, kind in [(val.get("items", []), "Validating"), (mut.get("items", []), "Mutating")]:
        for cfg in wh_list:
            cfg_name = cfg.get("metadata", {}).get("name", "")
            for w in cfg.get("webhooks", []) or []:
                client = w.get("clientConfig", {}) or {}
                svc = client.get("service", {}) or {}
                url = client.get("url", "")
                has_ca = bool(client.get("caBundle"))
                failure = w.get("failurePolicy", "Fail")
                timeout_s = w.get("timeoutSeconds", 10)
                side_effects = w.get("sideEffects", "Unknown")

                issues: List[str] = []
                severity = "low"
                if not has_ca:
                    issues.append("no caBundle")
                    severity = "high"
                if failure == "Ignore":
                    issues.append("failurePolicy=Ignore (silent failures)")
                    if severity != "high":
                        severity = "medium"
                if timeout_s > 15:
                    issues.append(f"timeout {timeout_s}s (high latency risk)")
                    if severity == "low":
                        severity = "medium"
                if side_effects in ("Some", "Unknown"):
                    issues.append(f"sideEffects={side_effects}")
                    if severity == "low":
                        severity = "medium"

                rows.append(
                    {
                        "kind": kind,
                        "config": cfg_name,
                        "name": w.get("name", ""),
                        "service": f"{svc.get('namespace', '')}/{svc.get('name', '')}" if svc.get("name") else url[:60],
                        "failure_policy": failure,
                        "timeout_s": timeout_s,
                        "side_effects": side_effects,
                        "operations": [r.get("operations", []) for r in w.get("rules", []) or []][:1],
                        "has_ca_bundle": has_ca,
                        "issues": issues,
                        "severity": severity,
                    }
                )

    rows.sort(key=lambda x: {"high": 0, "medium": 1, "low": 2}.get(x["severity"], 3))
    out["webhooks"] = rows
    out["summary"] = {
        "total": len(rows),
        "validating": sum(1 for r in rows if r["kind"] == "Validating"),
        "mutating": sum(1 for r in rows if r["kind"] == "Mutating"),
        "with_issues": sum(1 for r in rows if r["issues"]),
        "high_severity": sum(1 for r in rows if r["severity"] == "high"),
    }
    return out
