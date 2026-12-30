"""
Evidence-based executive scoring for the Kubernetes AI SRE dashboard.

The central invariant is simple: missing data is never healthy. Every score is
derived from checks that either executed against the cluster, reported findings,
or explicitly remained UNKNOWN / NOT_ASSESSED.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import kubectl_tool
from executive_history import get_store
from executive_models import (
    CheckResult,
    DomainScore,
    EvidenceItem,
    ExecutiveSnapshot,
    ScoreExplanation,
    CRITICAL,
    DEGRADED,
    HEALTHY,
    NOT_ASSESSED,
    PARTIALLY_ASSESSED,
    PASSED,
    UNKNOWN,
    clamp_score,
    health_status,
    risk_level,
)


DOMAIN_ORDER = [
    "reliability",
    "capacity",
    "security",
    "compliance",
    "supply_chain",
    "operations",
]

DOMAIN_LABELS = {
    "reliability": "Reliability",
    "capacity": "Capacity",
    "security": "Security",
    "compliance": "Compliance",
    "supply_chain": "Supply Chain",
    "operations": "Operations",
}

DOMAIN_ICONS = {
    "reliability": "heart-pulse",
    "capacity": "cpu",
    "security": "shield",
    "compliance": "check-circle",
    "supply_chain": "package",
    "operations": "settings",
}

SYSTEM_NAMESPACES = set(
    s.strip()
    for s in os.getenv(
        "EXECUTIVE_IGNORED_NAMESPACES",
        "kube-system,kube-public,kube-node-lease,openshift,openshift-apiserver,openshift-authentication,openshift-console,openshift-dns,openshift-etcd,openshift-ingress,openshift-kube-apiserver,openshift-kube-controller-manager,openshift-kube-scheduler,openshift-machine-config-operator,openshift-monitoring",
    ).split(",")
    if s.strip()
)

RECENT_EVENT_LIMIT = int(os.getenv("EXECUTIVE_EVENT_LIMIT", "250"))
MAX_EVIDENCE_PER_CHECK = int(os.getenv("EXECUTIVE_EVIDENCE_LIMIT", "20"))


@dataclass
class ScoringContext:
    ts: str
    cluster_id: str
    checks: List[CheckResult] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    openshift: bool = False

    def checks_for(self, domain: str) -> List[CheckResult]:
        return [c for c in self.checks if c.domain == domain]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _items(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return [i for i in items if isinstance(i, dict)]
    return []


def _metadata(obj: Dict[str, Any]) -> Dict[str, Any]:
    return obj.get("metadata") or {}


def _name(obj: Dict[str, Any]) -> str:
    return str(_metadata(obj).get("name") or "")


def _namespace(obj: Dict[str, Any]) -> str:
    return str(_metadata(obj).get("namespace") or "")


def _ns_name(obj: Dict[str, Any]) -> str:
    ns = _namespace(obj)
    name = _name(obj)
    return f"{ns}/{name}" if ns else name


def _not_system(obj: Dict[str, Any]) -> bool:
    ns = _namespace(obj)
    return not ns or ns not in SYSTEM_NAMESPACES


def _all_containers(pod: Dict[str, Any]) -> List[Dict[str, Any]]:
    spec = pod.get("spec") or {}
    return (
        list(spec.get("initContainers") or [])
        + list(spec.get("containers") or [])
        + list(spec.get("ephemeralContainers") or [])
    )


def _all_container_statuses(pod: Dict[str, Any]) -> List[Dict[str, Any]]:
    status = pod.get("status") or {}
    return (
        list(status.get("initContainerStatuses") or [])
        + list(status.get("containerStatuses") or [])
        + list(status.get("ephemeralContainerStatuses") or [])
    )


def _waiting_reason(pod: Dict[str, Any]) -> str:
    for cs in _all_container_statuses(pod):
        state = cs.get("state") or {}
        waiting = state.get("waiting") or {}
        if waiting.get("reason"):
            return str(waiting.get("reason"))
        terminated = state.get("terminated") or {}
        if terminated.get("reason"):
            return str(terminated.get("reason"))
        last_term = (cs.get("lastState") or {}).get("terminated") or {}
        if last_term.get("reason"):
            return str(last_term.get("reason"))
    status = pod.get("status") or {}
    return str(status.get("reason") or status.get("phase") or "Unknown")


def _restart_sum(pod: Dict[str, Any]) -> int:
    total = 0
    for cs in _all_container_statuses(pod):
        try:
            total += int(cs.get("restartCount") or 0)
        except (TypeError, ValueError):
            pass
    return total


def _oomkilled(pod: Dict[str, Any]) -> bool:
    for cs in _all_container_statuses(pod):
        state = cs.get("state") or {}
        term = state.get("terminated") or {}
        last_term = (cs.get("lastState") or {}).get("terminated") or {}
        if term.get("reason") == "OOMKilled" or last_term.get("reason") == "OOMKilled":
            return True
    return False


def _parse_error_block(raw: str) -> Tuple[str, str, str]:
    command = ""
    stderr = ""
    stdout = ""
    if not raw:
        return command, stderr, stdout
    lines = raw.splitlines()
    section = ""
    for line in lines:
        if line.startswith("COMMAND:"):
            command = line.split(":", 1)[1].strip()
            section = ""
        elif line.startswith("STDERR:"):
            section = "stderr"
        elif line.startswith("STDOUT:"):
            section = "stdout"
        elif line.startswith("EXIT_CODE:"):
            section = ""
        elif line.startswith("ERROR:"):
            stderr = line
        elif section == "stderr":
            stderr += ("\n" if stderr else "") + line
        elif section == "stdout":
            stdout += ("\n" if stdout else "") + line
    return command, stderr.strip(), stdout.strip()


def _resource_from_get_args(args: Sequence[str]) -> str:
    values = [str(a) for a in args]
    if "get" not in values:
        return "resource"
    idx = values.index("get")
    if idx + 1 < len(values):
        return values[idx + 1]
    return "resource"


def _is_permission_error(stderr: str) -> bool:
    s = (stderr or "").lower()
    return "forbidden" in s or "cannot list resource" in s or "is forbidden" in s or "cannot get resource" in s


def _is_resource_missing(stderr: str) -> bool:
    s = (stderr or "").lower()
    return (
        "the server doesn't have a resource type" in s
        or "no matches for kind" in s
        or "not found" in s
        and "resource" in s
    )


def _kubectl_json_check(
    ctx: ScoringContext,
    domain: str,
    check_id: str,
    name: str,
    args: Sequence[str],
    timeout: int = 30,
    optional: bool = False,
    namespaced: bool = True,
) -> Tuple[CheckResult, Optional[Dict[str, Any]]]:
    cmd = kubectl_tool._build_cmd(list(args))
    if not kubectl_tool._has_json_flag(cmd):
        cmd += " -o json"
    raw = kubectl_tool.run(cmd, timeout=timeout, max_output=0)
    if raw.startswith("COMMAND:"):
        command, stderr, _ = _parse_error_block(raw)
        resource = _resource_from_get_args(args)
        status = NOT_ASSESSED if optional and _is_resource_missing(stderr) else UNKNOWN
        remediation_prefix = "oc" if ctx.openshift else "kubectl"
        remediation = ""
        missing_permission = ""
        if _is_permission_error(stderr):
            missing_permission = f"list {resource}"
            remediation = f"{remediation_prefix} auth can-i list {resource}"
            if namespaced:
                remediation += " --all-namespaces"
        elif status == NOT_ASSESSED:
            remediation = f"Install or enable {name} if this check is required."
        check = CheckResult(
            check_id=check_id,
            name=name,
            domain=domain,
            status=status,
            executed=False,
            command=command or cmd,
            error="kubectl command failed",
            stderr=stderr,
            missing_permission=missing_permission,
            remediation=remediation,
        )
        ctx.checks.append(check)
        return check, None
    if raw == "(no output)" or not raw.strip():
        check = CheckResult(
            check_id=check_id,
            name=name,
            domain=domain,
            status=UNKNOWN if not optional else NOT_ASSESSED,
            executed=False,
            command=cmd,
            error="kubectl returned no output",
        )
        ctx.checks.append(check)
        return check, None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        check = CheckResult(
            check_id=check_id,
            name=name,
            domain=domain,
            status=UNKNOWN,
            executed=False,
            command=cmd,
            error=f"kubectl returned invalid JSON: {exc}",
        )
        ctx.checks.append(check)
        return check, None
    check = CheckResult(
        check_id=check_id,
        name=name,
        domain=domain,
        status=PASSED,
        executed=True,
        command=cmd,
        evidence=[EvidenceItem(check_id, f"{name} executed successfully", "info", command=cmd)],
    )
    ctx.checks.append(check)
    return check, data


def _kubectl_text_check(
    ctx: ScoringContext,
    domain: str,
    check_id: str,
    name: str,
    args: Sequence[str],
    timeout: int = 20,
    optional: bool = False,
) -> Tuple[CheckResult, str]:
    cmd = kubectl_tool._build_cmd(list(args))
    raw = kubectl_tool.run(cmd, timeout=timeout, max_output=0)
    if raw.startswith("COMMAND:"):
        command, stderr, _ = _parse_error_block(raw)
        check = CheckResult(
            check_id=check_id,
            name=name,
            domain=domain,
            status=NOT_ASSESSED if optional else UNKNOWN,
            executed=False,
            command=command or cmd,
            error="kubectl command failed",
            stderr=stderr,
            remediation=f"{'oc' if ctx.openshift else 'kubectl'} auth can-i {args[0] if args else 'get'}",
        )
        ctx.checks.append(check)
        return check, ""
    if raw == "(no output)":
        raw = ""
    check = CheckResult(
        check_id=check_id,
        name=name,
        domain=domain,
        status=PASSED,
        executed=True,
        command=cmd,
        evidence=[EvidenceItem(check_id, f"{name} executed successfully", "info", command=cmd)],
    )
    ctx.checks.append(check)
    return check, raw


def _set_check_findings(check: CheckResult, findings: int, status: Optional[str] = None) -> None:
    check.findings = int(findings)
    if status:
        check.status = status
    elif findings > 0:
        check.status = CRITICAL if findings >= 5 else DEGRADED
    elif check.executed:
        check.status = PASSED


def _add_evidence(
    check: CheckResult,
    message: str,
    severity: str = "info",
    resource_kind: str = "",
    namespace: str = "",
    name: str = "",
    value: Any = None,
    data: Optional[Dict[str, Any]] = None,
) -> None:
    if len(check.evidence) >= MAX_EVIDENCE_PER_CHECK:
        return
    check.evidence.append(
        EvidenceItem(
            check_id=check.check_id,
            message=message,
            severity=severity,
            resource_kind=resource_kind,
            namespace=namespace,
            name=name,
            command=check.command,
            value=value,
            data=data or {},
        )
    )


def _percent(num: float, den: float) -> float:
    return round((num / den) * 100, 1) if den else 0.0


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_pct(value: Any) -> float:
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return 0.0


def _registry(image: str) -> str:
    if not image:
        return ""
    first = image.split("/", 1)[0]
    if "/" not in image or ("." not in first and ":" not in first and first != "localhost"):
        return "docker.io"
    return first


def _image_without_registry(image: str) -> str:
    reg = _registry(image)
    if reg == "docker.io" and "/" not in image:
        return image
    if image.startswith(reg + "/"):
        return image[len(reg) + 1 :]
    return image


def _image_tag(image: str) -> str:
    if "@" in image:
        image = image.split("@", 1)[0]
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "latest"
    return last.rsplit(":", 1)[1]


def _has_digest(image: str) -> bool:
    return "@sha256:" in image or re.search(r"@[A-Za-z0-9_+.-]+:[A-Fa-f0-9]{32,}", image) is not None


def _trusted_registry(image: str) -> bool:
    allowlist = [r.strip() for r in os.getenv("TRUSTED_REGISTRIES", "").split(",") if r.strip()]
    if not allowlist:
        return True
    reg = _registry(image)
    return any(image.startswith(a) or reg == a.rstrip("/") for a in allowlist)


def _collect(ctx: ScoringContext) -> None:
    # OpenShift discovery is text-only and optional.
    api_check, api_resources = _kubectl_text_check(
        ctx,
        "cluster",
        "cluster.api_resources",
        "Kubernetes API resources",
        ["api-resources"],
        timeout=20,
        optional=True,
    )
    ctx.openshift = "route.openshift.io" in api_resources
    api_check.domain = "cluster"
    api_check.evidence.append(
        EvidenceItem(
            "cluster.api_resources",
            "OpenShift API resources detected" if ctx.openshift else "OpenShift API resources not detected",
            "info",
            command=api_check.command,
        )
    )

    commands = [
        ("pods", "reliability", "k8s.pods", "Pods", ["get", "pods", "-A", "-o", "json"], 60, False, True),
        ("nodes", "reliability", "k8s.nodes", "Nodes", ["get", "nodes", "-o", "json"], 30, False, False),
        (
            "deployments",
            "reliability",
            "k8s.deployments",
            "Deployments",
            ["get", "deployments", "-A", "-o", "json"],
            45,
            False,
            True,
        ),
        (
            "statefulsets",
            "reliability",
            "k8s.statefulsets",
            "StatefulSets",
            ["get", "statefulsets", "-A", "-o", "json"],
            45,
            False,
            True,
        ),
        (
            "daemonsets",
            "reliability",
            "k8s.daemonsets",
            "DaemonSets",
            ["get", "daemonsets", "-A", "-o", "json"],
            45,
            False,
            True,
        ),
        ("jobs", "reliability", "k8s.jobs", "Jobs", ["get", "jobs", "-A", "-o", "json"], 45, False, True),
        (
            "cronjobs",
            "operations",
            "k8s.cronjobs",
            "CronJobs",
            ["get", "cronjobs", "-A", "-o", "json"],
            45,
            False,
            True,
        ),
        (
            "events",
            "reliability",
            "k8s.events",
            "Events",
            ["get", "events", "-A", "--sort-by=.lastTimestamp", "-o", "json"],
            60,
            True,
            True,
        ),
        (
            "pvcs",
            "reliability",
            "k8s.pvc",
            "PersistentVolumeClaims",
            ["get", "pvc", "-A", "-o", "json"],
            45,
            False,
            True,
        ),
        ("roles", "security", "rbac.roles", "RBAC Roles", ["get", "roles", "-A", "-o", "json"], 60, False, True),
        (
            "rolebindings",
            "security",
            "rbac.rolebindings",
            "RBAC RoleBindings",
            ["get", "rolebindings", "-A", "-o", "json"],
            60,
            False,
            True,
        ),
        (
            "clusterroles",
            "security",
            "rbac.clusterroles",
            "RBAC ClusterRoles",
            ["get", "clusterroles", "-o", "json"],
            60,
            False,
            False,
        ),
        (
            "clusterrolebindings",
            "security",
            "rbac.clusterrolebindings",
            "RBAC ClusterRoleBindings",
            ["get", "clusterrolebindings", "-o", "json"],
            60,
            False,
            False,
        ),
        (
            "serviceaccounts",
            "security",
            "rbac.serviceaccounts",
            "ServiceAccounts",
            ["get", "serviceaccounts", "-A", "-o", "json"],
            60,
            False,
            True,
        ),
        (
            "hpas",
            "capacity",
            "capacity.hpa",
            "HorizontalPodAutoscalers",
            ["get", "hpa", "-A", "-o", "json"],
            45,
            True,
            True,
        ),
        (
            "networkpolicies",
            "security",
            "security.networkpolicies",
            "NetworkPolicies",
            ["get", "networkpolicy", "-A", "-o", "json"],
            45,
            True,
            True,
        ),
        (
            "namespaces",
            "compliance",
            "compliance.namespaces",
            "Namespaces",
            ["get", "ns", "-o", "json"],
            30,
            False,
            False,
        ),
        (
            "replicasets",
            "operations",
            "operations.replicasets",
            "ReplicaSets",
            ["get", "replicasets", "-A", "-o", "json"],
            45,
            True,
            True,
        ),
        (
            "argocd_apps",
            "operations",
            "operations.argocd_apps",
            "ArgoCD Applications",
            ["get", "applications.argoproj.io", "-A", "-o", "json"],
            45,
            True,
            True,
        ),
        (
            "policyreports",
            "compliance",
            "compliance.policyreports",
            "PolicyReports",
            ["get", "policyreports", "-A", "-o", "json"],
            45,
            True,
            True,
        ),
        (
            "clusterpolicyreports",
            "compliance",
            "compliance.clusterpolicyreports",
            "ClusterPolicyReports",
            ["get", "clusterpolicyreports", "-o", "json"],
            45,
            True,
            False,
        ),
        (
            "kyverno_clusterpolicies",
            "compliance",
            "compliance.kyverno",
            "Kyverno ClusterPolicies",
            ["get", "clusterpolicies", "-o", "json"],
            45,
            True,
            False,
        ),
        (
            "gatekeeper_templates",
            "compliance",
            "compliance.gatekeeper",
            "Gatekeeper ConstraintTemplates",
            ["get", "constrainttemplates", "-o", "json"],
            45,
            True,
            False,
        ),
    ]
    if ctx.openshift:
        commands.append(
            (
                "scc",
                "security",
                "security.openshift_scc",
                "OpenShift SCC",
                ["get", "scc", "-o", "json"],
                45,
                True,
                False,
            )
        )

    for key, domain, check_id, name, args, timeout, optional, namespaced in commands:
        check, data = _kubectl_json_check(
            ctx, domain, check_id, name, args, timeout=timeout, optional=optional, namespaced=namespaced
        )
        if data is not None:
            ctx.raw[key] = data
            count = len(_items(data))
            _add_evidence(check, f"{name} scanned: {count}", "info", value=count)

    top_check, top_nodes = _kubectl_text_check(
        ctx,
        "capacity",
        "capacity.top_nodes",
        "kubectl top nodes",
        ["top", "nodes", "--no-headers"],
        timeout=20,
        optional=True,
    )
    ctx.raw["top_nodes_text"] = top_nodes
    if top_nodes:
        _add_evidence(top_check, f"kubectl top nodes returned {len(top_nodes.splitlines())} node rows", "info")

    top_pods_check, top_pods = _kubectl_text_check(
        ctx,
        "capacity",
        "capacity.top_pods",
        "kubectl top pods",
        ["top", "pods", "-A", "--no-headers"],
        timeout=30,
        optional=True,
    )
    ctx.raw["top_pods_text"] = top_pods
    if top_pods:
        _add_evidence(top_pods_check, f"kubectl top pods returned {len(top_pods.splitlines())} pod rows", "info")


def _domain_confidence(checks: List[CheckResult]) -> int:
    total = sum(max(1, c.weight) for c in checks)
    if not total:
        return 0
    executed = sum(max(1, c.weight) for c in checks if c.executed)
    return clamp_score((executed / total) * 100)


def _domain_result(
    ctx: ScoringContext,
    key: str,
    base_score: Optional[int],
    penalties: List[Tuple[str, int]],
    findings: List[str],
    metrics: Dict[str, Any],
    evidence: List[EvidenceItem],
    recommended_action: str,
    detail: str,
    required_checks: Optional[List[str]] = None,
    max_when_partial: int = 85,
) -> DomainScore:
    checks = ctx.checks_for(key)
    if required_checks:
        check_ids = set(required_checks)
        checks = [c for c in checks if c.check_id in check_ids or c.domain == key]
    confidence = _domain_confidence(checks)
    missing = [
        f"{c.name}: {c.status}" + (f" ({c.stderr[:180]})" if c.stderr else "")
        for c in checks
        if not c.executed or c.status in (UNKNOWN, NOT_ASSESSED)
    ]
    executed = [c.name for c in checks if c.executed]
    all_evidence = evidence[:]
    for c in checks:
        all_evidence.extend(c.evidence[:5])
    all_evidence = all_evidence[:80]

    if base_score is None or not executed:
        score = None
        status = UNKNOWN
        calc = "No score calculated because required checks did not execute."
    else:
        penalty_total = sum(p for _, p in penalties)
        score = clamp_score(base_score - penalty_total)
        if missing and score > max_when_partial:
            score = max_when_partial
            penalties.append(("Assessment incomplete cap", base_score - score))
        status = health_status(score, confidence)
        if missing and not findings:
            status = PARTIALLY_ASSESSED
        if findings and score < 60:
            status = CRITICAL
        elif findings and status == HEALTHY:
            status = DEGRADED
        calc = f"{base_score} - {penalty_total} penalties = {score}"
        if missing and score == max_when_partial:
            calc += f"; capped at {max_when_partial} because checks were not assessed"

    explanation = ScoreExplanation(
        checks_executed=executed,
        evidence_collected=[e.message for e in all_evidence[:20]],
        findings=findings,
        penalties_applied=[f"{reason}: -{amount}" for reason, amount in penalties if amount > 0],
        missing_checks=missing,
        final_score_calculation=calc,
        formula="Domain score starts at 100, subtracts evidence-backed penalties, and is capped when required checks are missing.",
    )
    return DomainScore(
        key=key,
        label=DOMAIN_LABELS[key],
        score=score,
        status=status,
        confidence=confidence,
        checks_executed=executed,
        missing_checks=missing,
        evidence=all_evidence,
        findings=findings,
        penalties=[f"{reason}: -{amount}" for reason, amount in penalties if amount > 0],
        explanation=explanation,
        metrics=metrics,
        detail=detail,
        recommended_action=recommended_action,
    )


def _score_reliability(ctx: ScoringContext) -> DomainScore:
    pods = [p for p in _items(ctx.raw.get("pods")) if _not_system(p)]
    nodes = _items(ctx.raw.get("nodes"))
    deployments = [d for d in _items(ctx.raw.get("deployments")) if _not_system(d)]
    statefulsets = [s for s in _items(ctx.raw.get("statefulsets")) if _not_system(s)]
    daemonsets = [d for d in _items(ctx.raw.get("daemonsets")) if _not_system(d)]
    jobs = [j for j in _items(ctx.raw.get("jobs")) if _not_system(j)]
    events = [e for e in _items(ctx.raw.get("events")) if _not_system(e)][-RECENT_EVENT_LIMIT:]

    failing_pods = []
    crashloops = []
    image_pull = []
    pending = []
    oomkilled = []
    high_restarts = []
    evicted = []
    for pod in pods:
        phase = str((pod.get("status") or {}).get("phase") or "")
        reason = _waiting_reason(pod)
        restarts = _restart_sum(pod)
        if phase in ("Failed", "Unknown") or reason in (
            "CrashLoopBackOff",
            "ImagePullBackOff",
            "ErrImagePull",
            "CreateContainerConfigError",
            "RunContainerError",
        ):
            failing_pods.append(pod)
        if reason == "CrashLoopBackOff":
            crashloops.append(pod)
        if reason in ("ImagePullBackOff", "ErrImagePull"):
            image_pull.append(pod)
        if phase == "Pending":
            pending.append(pod)
        if _oomkilled(pod):
            oomkilled.append(pod)
        if restarts >= 20:
            high_restarts.append(pod)
        if phase == "Failed" and str((pod.get("status") or {}).get("reason") or "") == "Evicted":
            evicted.append(pod)

    unavailable_deployments = [
        d for d in deployments if _as_int((d.get("status") or {}).get("unavailableReplicas")) > 0
    ]
    unavailable_statefulsets = [
        s
        for s in statefulsets
        if _as_int((s.get("spec") or {}).get("replicas")) > _as_int((s.get("status") or {}).get("readyReplicas"))
    ]
    unavailable_daemonsets = [
        d
        for d in daemonsets
        if _as_int((d.get("status") or {}).get("desiredNumberScheduled"))
        > _as_int((d.get("status") or {}).get("numberReady"))
    ]
    failed_jobs = [j for j in jobs if _as_int((j.get("status") or {}).get("failed")) > 0]
    warnings = [e for e in events if str(e.get("type") or "").lower() in ("warning", "error")]
    pvc_mount_failures = [
        e
        for e in warnings
        if str(e.get("reason") or "") in ("FailedMount", "FailedAttachVolume")
        or "mount" in str(e.get("message") or "").lower()
        or "pvc" in str(e.get("message") or "").lower()
    ]
    event_evictions = [
        e for e in warnings if str(e.get("reason") or "") == "Evicted" or "evict" in str(e.get("message") or "").lower()
    ]

    nodes_not_ready = 0
    node_pressure = {"DiskPressure": 0, "MemoryPressure": 0, "PIDPressure": 0}
    for node in nodes:
        conditions = (node.get("status") or {}).get("conditions") or []
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)
        if not ready:
            nodes_not_ready += 1
        for cond in conditions:
            ctype = cond.get("type")
            if ctype in node_pressure and cond.get("status") == "True":
                node_pressure[ctype] += 1

    penalties = [
        ("failing pods", min(20, len(failing_pods) * 2)),
        ("CrashLoopBackOff", min(30, len(crashloops) * 6)),
        ("image pull failures", min(24, len(image_pull) * 6)),
        ("pending pods", min(15, len(pending) * 2)),
        ("OOMKilled containers", min(30, len(oomkilled) * 6)),
        ("restart threshold breaches", min(20, len(high_restarts) * 4)),
        ("unavailable deployments", min(20, len(unavailable_deployments) * 5)),
        ("unavailable statefulsets", min(15, len(unavailable_statefulsets) * 5)),
        ("unavailable daemonsets", min(15, len(unavailable_daemonsets) * 5)),
        ("failed jobs", min(15, len(failed_jobs) * 3)),
        ("recent warning/error events", min(20, int(len(warnings) * 0.5))),
        ("Node NotReady", min(40, nodes_not_ready * 20)),
        ("PVC mount failures", min(20, len(pvc_mount_failures) * 4)),
        ("pod evictions", min(15, (len(evicted) + len(event_evictions)) * 3)),
    ]
    findings: List[str] = []
    for label, count in [
        ("failing pods", len(failing_pods)),
        ("CrashLoopBackOff pods", len(crashloops)),
        ("image pull failures", len(image_pull)),
        ("pending pods", len(pending)),
        ("OOMKilled containers", len(oomkilled)),
        ("Node NotReady", nodes_not_ready),
        ("PVC mount failures", len(pvc_mount_failures)),
        ("pod evictions", len(evicted) + len(event_evictions)),
    ]:
        if count:
            findings.append(f"{count} {label}")

    evidence = [
        EvidenceItem("reliability.summary", f"Pods scanned: {len(pods)}", "info", value=len(pods)),
        EvidenceItem(
            "reliability.summary",
            f"Nodes scanned: {len(nodes)}; not ready: {nodes_not_ready}",
            "info",
            value=nodes_not_ready,
        ),
        EvidenceItem("reliability.summary", f"CrashLoopBackOff: {len(crashloops)}", "info", value=len(crashloops)),
        EvidenceItem("reliability.summary", f"Image pull failures: {len(image_pull)}", "info", value=len(image_pull)),
        EvidenceItem("reliability.summary", f"OOMKilled: {len(oomkilled)}", "info", value=len(oomkilled)),
    ]
    for pod in (crashloops + image_pull + oomkilled + pending)[:20]:
        evidence.append(
            EvidenceItem(
                "reliability.pod_findings",
                f"{_ns_name(pod)}: {_waiting_reason(pod)}",
                "warning",
                "Pod",
                _namespace(pod),
                _name(pod),
            )
        )

    metrics = {
        "incidents": len(failing_pods) + nodes_not_ready + len(failed_jobs),
        "active_incidents": len(failing_pods) + nodes_not_ready + len(failed_jobs),
        "failing_pods": len(failing_pods),
        "crashloops": len(crashloops),
        "image_pull_failures": len(image_pull),
        "pending_pods": len(pending),
        "oomkilled": len(oomkilled),
        "high_restart_pods": len(high_restarts),
        "nodes": len(nodes),
        "nodes_not_ready": nodes_not_ready,
        "disk_pressure": node_pressure["DiskPressure"],
        "memory_pressure": node_pressure["MemoryPressure"],
        "pid_pressure": node_pressure["PIDPressure"],
        "pvc_mount_failures": len(pvc_mount_failures),
        "pod_evictions": len(evicted) + len(event_evictions),
        "warning_events": len(warnings),
    }
    return _domain_result(
        ctx,
        "reliability",
        100 if pods or nodes else None,
        penalties,
        findings,
        metrics,
        evidence,
        "Open an RCA for failing workloads and restore node readiness."
        if findings
        else "Maintain current reliability monitoring.",
        f"{metrics['incidents']} incidents, {len(crashloops)} crashloops, {len(image_pull)} image pull failures",
        max_when_partial=80,
    )


def _parse_top_nodes(text: str) -> List[Dict[str, Any]]:
    rows = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        rows.append(
            {
                "node": parts[0],
                "cpu_used": parts[1],
                "cpu_pct": _parse_pct(parts[2]),
                "memory_used": parts[3],
                "memory_pct": _parse_pct(parts[4]),
            }
        )
    return rows


def _score_capacity(ctx: ScoringContext) -> DomainScore:
    nodes = _items(ctx.raw.get("nodes"))
    pods = [p for p in _items(ctx.raw.get("pods")) if _not_system(p)]
    hpas = [h for h in _items(ctx.raw.get("hpas")) if _not_system(h)]
    pvcs = [p for p in _items(ctx.raw.get("pvcs")) if _not_system(p)]
    events = [e for e in _items(ctx.raw.get("events")) if _not_system(e)][-RECENT_EVENT_LIMIT:]
    top_nodes = _parse_top_nodes(ctx.raw.get("top_nodes_text") or "")

    node_pressure = {"DiskPressure": 0, "MemoryPressure": 0, "PIDPressure": 0}
    nodes_not_ready = 0
    for node in nodes:
        conditions = (node.get("status") or {}).get("conditions") or []
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)
        if not ready:
            nodes_not_ready += 1
        for cond in conditions:
            ctype = cond.get("type")
            if ctype in node_pressure and cond.get("status") == "True":
                node_pressure[ctype] += 1

    cpu_avg = round(sum(n["cpu_pct"] for n in top_nodes) / len(top_nodes), 1) if top_nodes else None
    mem_avg = round(sum(n["memory_pct"] for n in top_nodes) / len(top_nodes), 1) if top_nodes else None
    worst_cpu = max((n["cpu_pct"] for n in top_nodes), default=0.0)
    worst_mem = max((n["memory_pct"] for n in top_nodes), default=0.0)
    top_cpu_nodes = sorted(top_nodes, key=lambda n: n["cpu_pct"], reverse=True)[:10]
    top_mem_nodes = sorted(top_nodes, key=lambda n: n["memory_pct"], reverse=True)[:10]
    cpu_above_80 = [n for n in top_nodes if n["cpu_pct"] >= 80]
    mem_above_80 = [n for n in top_nodes if n["memory_pct"] >= 80]
    cpu_above_90 = [n for n in top_nodes if n["cpu_pct"] >= 90]
    mem_above_90 = [n for n in top_nodes if n["memory_pct"] >= 90]

    pending_resource_pods = []
    for pod in pods:
        if str((pod.get("status") or {}).get("phase") or "") != "Pending":
            continue
        text = json.dumps(pod.get("status") or {}).lower()
        if "insufficient cpu" in text or "insufficient memory" in text:
            pending_resource_pods.append(pod)
    for event in events:
        msg = str(event.get("message") or "").lower()
        if str(event.get("reason") or "") == "FailedScheduling" and (
            "insufficient cpu" in msg or "insufficient memory" in msg
        ):
            pending_resource_pods.append(event)

    hpa_at_max = []
    for hpa in hpas:
        spec = hpa.get("spec") or {}
        status = hpa.get("status") or {}
        if _as_int(status.get("currentReplicas")) >= _as_int(spec.get("maxReplicas"), 10**9):
            hpa_at_max.append(hpa)
            continue
        for cond in status.get("conditions") or []:
            if cond.get("type") == "ScalingLimited" and cond.get("status") == "True":
                hpa_at_max.append(hpa)
                break

    pvc_pending = [p for p in pvcs if str((p.get("status") or {}).get("phase") or "") != "Bound"]
    pvc_usage_unknown = len(pvcs) > 0

    penalties = [
        ("cluster CPU average above 75%", min(15, max(0, (cpu_avg or 0) - 75) * 0.6)),
        ("cluster memory average above 75%", min(15, max(0, (mem_avg or 0) - 75) * 0.6)),
        ("worst node CPU above 80%", min(25, max(0, worst_cpu - 80) * 1.5)),
        ("worst node memory above 80%", min(25, max(0, worst_mem - 80) * 1.5)),
        ("nodes above 90% CPU", min(20, len(cpu_above_90) * 10)),
        ("nodes above 90% memory", min(20, len(mem_above_90) * 10)),
        ("resource-insufficient pending pods", min(30, len(pending_resource_pods) * 8)),
        ("HPAs at max replicas", min(30, len(hpa_at_max) * 10)),
        ("PVCs not bound", min(15, len(pvc_pending) * 5)),
        ("node pressure conditions", min(35, sum(node_pressure.values()) * 12)),
        ("Node NotReady", min(35, nodes_not_ready * 18)),
    ]
    findings = []
    for label, count in [
        ("nodes above 80% CPU", len(cpu_above_80)),
        ("nodes above 80% memory", len(mem_above_80)),
        ("resource-insufficient pending pods", len(pending_resource_pods)),
        ("HPAs at max replicas", len(hpa_at_max)),
        ("PVCs not bound", len(pvc_pending)),
        ("node pressure signals", sum(node_pressure.values())),
    ]:
        if count:
            findings.append(f"{count} {label}")
    if pvc_usage_unknown:
        missing_msg = "PVC usage percentage is not available from native kubectl objects; CSI/kubelet volume metrics are required."
        pvc_check = next((c for c in ctx.checks if c.check_id == "k8s.pvc"), None)
        if pvc_check:
            pvc_check.status = PARTIALLY_ASSESSED
            _add_evidence(pvc_check, missing_msg, "warning")

    evidence = [
        EvidenceItem(
            "capacity.aggregate",
            f"Cluster CPU average: {cpu_avg if cpu_avg is not None else 'UNKNOWN'}%",
            "info",
            value=cpu_avg,
        ),
        EvidenceItem(
            "capacity.aggregate",
            f"Cluster memory average: {mem_avg if mem_avg is not None else 'UNKNOWN'}%",
            "info",
            value=mem_avg,
        ),
        EvidenceItem("capacity.nodes", f"Worst node CPU: {worst_cpu:g}%; worst node memory: {worst_mem:g}%", "info"),
        EvidenceItem("capacity.nodes", f"Nodes above 80% CPU/memory: {len(cpu_above_80)}/{len(mem_above_80)}", "info"),
        EvidenceItem("capacity.hpa", f"HPAs at max replicas: {len(hpa_at_max)}", "info", value=len(hpa_at_max)),
    ]
    for node in top_cpu_nodes[:5]:
        evidence.append(
            EvidenceItem(
                "capacity.top_cpu_nodes",
                f"{node['node']} CPU {node['cpu_pct']:g}%, memory {node['memory_pct']:g}%",
                "warning" if node["cpu_pct"] >= 80 else "info",
                "Node",
                name=node["node"],
                data=node,
            )
        )
    for node in top_mem_nodes[:5]:
        evidence.append(
            EvidenceItem(
                "capacity.top_memory_nodes",
                f"{node['node']} memory {node['memory_pct']:g}%, CPU {node['cpu_pct']:g}%",
                "warning" if node["memory_pct"] >= 80 else "info",
                "Node",
                name=node["node"],
                data=node,
            )
        )

    metrics = {
        "cpu_used_pct": cpu_avg if cpu_avg is not None else 0,
        "mem_used_pct": mem_avg if mem_avg is not None else 0,
        "cluster_aggregate": {"cpu_avg_pct": cpu_avg, "memory_avg_pct": mem_avg},
        "node_distribution": {
            "nodes_with_metrics": len(top_nodes),
            "total_nodes": len(nodes),
            "cpu_above_80": len(cpu_above_80),
            "memory_above_80": len(mem_above_80),
            "cpu_above_90": len(cpu_above_90),
            "memory_above_90": len(mem_above_90),
        },
        "worst_node_pressure": {
            "cpu_pct": worst_cpu,
            "memory_pct": worst_mem,
            "disk_pressure": node_pressure["DiskPressure"],
            "memory_pressure": node_pressure["MemoryPressure"],
            "pid_pressure": node_pressure["PIDPressure"],
        },
        "top_risky_nodes": top_cpu_nodes[:10],
        "top_memory_nodes": top_mem_nodes[:10],
        "hpa_at_max": len(hpa_at_max),
        "pvc_saturation": {"not_bound": len(pvc_pending), "usage_unknown": pvc_usage_unknown},
        "resource_pending_pods": len(pending_resource_pods),
        "nodes": len(nodes),
        "nodes_not_ready": nodes_not_ready,
        "disk_pressure": node_pressure["DiskPressure"],
        "memory_pressure": node_pressure["MemoryPressure"],
        "pid_pressure": node_pressure["PIDPressure"],
    }
    return _domain_result(
        ctx,
        "capacity",
        100 if nodes else None,
        [(name, int(round(amount))) for name, amount in penalties],
        findings,
        metrics,
        evidence,
        "Relieve saturated nodes, resource scheduling failures, and HPA ceilings."
        if findings
        else "Capacity is not showing evidence of saturation.",
        f"CPU {metrics['cpu_used_pct']}%, memory {metrics['mem_used_pct']}%, worst node CPU {worst_cpu:g}%, worst node memory {worst_mem:g}%",
        max_when_partial=85,
    )


def _rule_flags(rule: Dict[str, Any]) -> Dict[str, bool]:
    verbs = set(rule.get("verbs") or [])
    resources = set(rule.get("resources") or [])
    api_groups = set(rule.get("apiGroups") or [])
    return {
        "wildcard_verbs": "*" in verbs,
        "wildcard_resources": "*" in resources,
        "wildcard_api_groups": "*" in api_groups,
        "secrets_access": bool(
            ({"get", "list", "watch", "*"} & verbs) and ("secrets" in resources or "*" in resources)
        ),
        "impersonate": "impersonate" in verbs,
        "bind_escalate": bool({"bind", "escalate"} & verbs),
    }


def _score_security(ctx: ScoringContext) -> DomainScore:
    pods = [p for p in _items(ctx.raw.get("pods")) if _not_system(p)]
    namespaces = _items(ctx.raw.get("namespaces"))
    networkpolicies = [n for n in _items(ctx.raw.get("networkpolicies")) if _not_system(n)]
    clusterroles = _items(ctx.raw.get("clusterroles"))
    roles = _items(ctx.raw.get("roles"))
    crbs = _items(ctx.raw.get("clusterrolebindings"))
    rbs = _items(ctx.raw.get("rolebindings"))
    sas = [s for s in _items(ctx.raw.get("serviceaccounts")) if _not_system(s)]

    privileged = host_network = host_pid = host_ipc = host_path = root = ape = seccomp_missing = ro_missing = (
        token_auto
    ) = default_sa = pss_violations = 0
    pod_findings: List[str] = []
    for pod in pods:
        spec = pod.get("spec") or {}
        pod_sc = spec.get("securityContext") or {}
        pod_bad = False
        if spec.get("hostNetwork"):
            host_network += 1
            pod_bad = True
        if spec.get("hostPID"):
            host_pid += 1
            pod_bad = True
        if spec.get("hostIPC"):
            host_ipc += 1
            pod_bad = True
        if any((v.get("hostPath") or {}) for v in spec.get("volumes") or []):
            host_path += 1
            pod_bad = True
        if spec.get("automountServiceAccountToken", True):
            token_auto += 1
        if spec.get("serviceAccountName", "default") == "default":
            default_sa += 1
        pod_seccomp = (pod_sc.get("seccompProfile") or {}).get("type")
        for c in _all_containers(pod):
            sc = c.get("securityContext") or {}
            if sc.get("privileged"):
                privileged += 1
                pod_bad = True
            run_as_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
            run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
            if run_as_non_root is not True and (run_as_user in (None, 0, "0")):
                root += 1
                pod_bad = True
            if sc.get("allowPrivilegeEscalation") is True:
                ape += 1
                pod_bad = True
            if not ((sc.get("seccompProfile") or {}).get("type") or pod_seccomp):
                seccomp_missing += 1
            if sc.get("readOnlyRootFilesystem") is not True:
                ro_missing += 1
        if pod_bad:
            pss_violations += 1
            pod_findings.append(_ns_name(pod))

    role_lookup = {("ClusterRole", _name(r), ""): r for r in clusterroles}
    role_lookup.update({("Role", _name(r), _namespace(r)): r for r in roles})
    cluster_admin_bindings = 0
    wildcard_verbs = wildcard_resources = wildcard_api_groups = secrets_access = impersonate = bind_escalate = (
        sa_high_priv
    ) = 0
    high_priv_roles = set()
    for role in clusterroles + roles:
        role_kind = "ClusterRole" if role in clusterroles else "Role"
        role_key = (role_kind, _name(role), _namespace(role))
        role_high = False
        for rule in role.get("rules") or []:
            flags = _rule_flags(rule)
            wildcard_verbs += int(flags["wildcard_verbs"])
            wildcard_resources += int(flags["wildcard_resources"])
            wildcard_api_groups += int(flags["wildcard_api_groups"])
            secrets_access += int(flags["secrets_access"])
            impersonate += int(flags["impersonate"])
            bind_escalate += int(flags["bind_escalate"])
            if (
                flags["wildcard_verbs"]
                or flags["wildcard_resources"]
                or flags["secrets_access"]
                or flags["impersonate"]
                or flags["bind_escalate"]
            ):
                role_high = True
        if role_high or _name(role) == "cluster-admin":
            high_priv_roles.add(role_key)
    for binding in crbs + rbs:
        ref = binding.get("roleRef") or {}
        ref_kind = ref.get("kind") or ""
        ref_name = ref.get("name") or ""
        binding_ns = _namespace(binding)
        if ref_name == "cluster-admin":
            cluster_admin_bindings += 1
        ref_key = (ref_kind, ref_name, "" if ref_kind == "ClusterRole" else binding_ns)
        if ref_key in high_priv_roles or ref_name == "cluster-admin":
            for subject in binding.get("subjects") or []:
                if subject.get("kind") == "ServiceAccount":
                    sa_high_priv += 1

    rbac_checks = [c for c in ctx.checks if c.check_id.startswith("rbac.")]
    rbac_executed = all(c.executed for c in rbac_checks) and bool(rbac_checks)
    rbac_findings = (
        cluster_admin_bindings
        + wildcard_verbs
        + wildcard_resources
        + wildcard_api_groups
        + secrets_access
        + impersonate
        + bind_escalate
        + sa_high_priv
    )
    rbac_status = UNKNOWN
    if rbac_executed and rbac_findings == 0:
        rbac_status = PASSED
    elif rbac_executed:
        rbac_status = CRITICAL if cluster_admin_bindings or impersonate or bind_escalate else DEGRADED
    for c in rbac_checks:
        if c.executed:
            c.status = rbac_status
            c.findings = rbac_findings
            _add_evidence(
                c,
                f"RBAC scanner executed; findings detected by implemented checks: {rbac_findings}",
                "info",
                value=rbac_findings,
            )

    vuln_check = CheckResult(
        "security.vulnerability_scanner",
        "Image vulnerability scanner",
        "security",
        NOT_ASSESSED,
        False,
        remediation="Configure Trivy, Wiz, Snyk, Grype, or another supported scanner and run the supply chain analysis.",
    )
    try:
        import scanner_integrations

        scanners = scanner_integrations.get_configured_scanners()
        configured = [k for k, v in scanners.items() if v.get("configured")]
        if shutil.which("trivy") or configured:
            vuln_check.status = PASSED
            vuln_check.executed = False
            vuln_check.error = "scanner configured but no current scan result attached to this executive snapshot"
            vuln_check.remediation = "Run the image vulnerability scan to attach findings to this score."
    except Exception:
        pass
    ctx.checks.append(vuln_check)

    signature_check = CheckResult(
        "security.signature_scanner",
        "Image signature scanner",
        "security",
        NOT_ASSESSED,
        False,
        remediation="Install/configure cosign or another signature scanner and run the supply chain analysis.",
    )
    if os.getenv("COSIGN_VERIFY_ENABLED", "true").lower() == "false":
        signature_check.error = "COSIGN_VERIFY_ENABLED=false"
    elif shutil.which("cosign"):
        signature_check.status = PASSED
        signature_check.error = "cosign available but signature scan results are not attached to this snapshot"
    ctx.checks.append(signature_check)

    openshift_scc_risky = 0
    if ctx.openshift and ctx.raw.get("scc"):
        for scc in _items(ctx.raw.get("scc")):
            if (
                scc.get("allowPrivilegedContainer")
                or scc.get("allowHostNetwork")
                or scc.get("allowHostDirVolumePlugin")
            ):
                openshift_scc_risky += 1

    penalties = [
        ("privileged containers", min(35, privileged * 10)),
        ("hostNetwork pods", min(20, host_network * 5)),
        ("hostPID pods", min(20, host_pid * 5)),
        ("hostIPC pods", min(15, host_ipc * 4)),
        ("hostPath volumes", min(20, host_path * 4)),
        ("containers may run as root", min(30, root * 3)),
        ("allowPrivilegeEscalation=true", min(25, ape * 5)),
        ("missing seccomp profile", min(15, seccomp_missing * 1)),
        ("missing readOnlyRootFilesystem", min(10, ro_missing * 1)),
        ("service account token automount", min(10, token_auto * 1)),
        ("default service account usage", min(10, default_sa * 1)),
        ("cluster-admin bindings", min(45, cluster_admin_bindings * 20)),
        ("wildcard RBAC verbs", min(30, wildcard_verbs * 4)),
        ("wildcard RBAC resources", min(30, wildcard_resources * 4)),
        ("wildcard RBAC apiGroups", min(20, wildcard_api_groups * 3)),
        ("secrets get/list/watch permissions", min(30, secrets_access * 5)),
        ("impersonate permissions", min(35, impersonate * 15)),
        ("bind/escalate permissions", min(35, bind_escalate * 15)),
        ("serviceaccounts bound to high privilege roles", min(30, sa_high_priv * 8)),
        ("Pod Security Standards violations", min(35, pss_violations * 5)),
        ("risky OpenShift SCCs", min(25, openshift_scc_risky * 5)),
    ]
    findings = []
    for label, count in [
        ("privileged containers", privileged),
        ("hostNetwork pods", host_network),
        ("hostPath volumes", host_path),
        ("containers that may run as root", root),
        ("cluster-admin bindings", cluster_admin_bindings),
        ("wildcard RBAC rules", wildcard_verbs + wildcard_resources + wildcard_api_groups),
        ("secrets access RBAC rules", secrets_access),
        ("impersonate/bind/escalate RBAC rules", impersonate + bind_escalate),
    ]:
        if count:
            findings.append(f"{count} {label}")
    evidence = [
        EvidenceItem(
            "security.pod_security", f"Pods scanned for securityContext risks: {len(pods)}", "info", value=len(pods)
        ),
        EvidenceItem("security.rbac", f"ClusterRoles scanned: {len(clusterroles)}", "info", value=len(clusterroles)),
        EvidenceItem("security.rbac", f"Roles scanned: {len(roles)}", "info", value=len(roles)),
        EvidenceItem("security.rbac", f"ClusterRoleBindings scanned: {len(crbs)}", "info", value=len(crbs)),
        EvidenceItem("security.rbac", f"RoleBindings scanned: {len(rbs)}", "info", value=len(rbs)),
        EvidenceItem("security.rbac", f"ServiceAccounts scanned: {len(sas)}", "info", value=len(sas)),
        EvidenceItem(
            "security.rbac",
            "RBAC scanner executed successfully and found 0 critical/high-risk findings"
            if rbac_executed and rbac_findings == 0
            else f"RBAC findings detected by implemented checks: {rbac_findings}",
            "info" if rbac_findings == 0 else "warning",
            value=rbac_findings,
        ),
    ]
    for item in pod_findings[:15]:
        evidence.append(
            EvidenceItem(
                "security.pod_findings",
                f"Pod violates implemented Pod Security checks: {item}",
                "warning",
                "Pod",
                name=item,
            )
        )

    metrics = {
        "privileged_containers": privileged,
        "host_network": host_network,
        "host_pid": host_pid,
        "host_ipc": host_ipc,
        "host_path": host_path,
        "containers_running_as_root": root,
        "allow_privilege_escalation": ape,
        "missing_seccomp": seccomp_missing,
        "missing_read_only_root_fs": ro_missing,
        "sa_token_automount": token_auto,
        "default_service_account_usage": default_sa,
        "rbac_critical": cluster_admin_bindings + impersonate + bind_escalate,
        "rbac_overprivileged": wildcard_verbs + wildcard_resources + secrets_access + sa_high_priv,
        "rbac_status": rbac_status,
        "rbac_counts": {
            "cluster_roles": len(clusterroles),
            "roles": len(roles),
            "cluster_role_bindings": len(crbs),
            "role_bindings": len(rbs),
            "service_accounts": len(sas),
        },
        "cluster_admin_bindings": cluster_admin_bindings,
        "wildcard_verbs": wildcard_verbs,
        "wildcard_resources": wildcard_resources,
        "wildcard_api_groups": wildcard_api_groups,
        "secrets_access": secrets_access,
        "impersonate_permissions": impersonate,
        "bind_escalate_permissions": bind_escalate,
        "serviceaccounts_high_privilege": sa_high_priv,
        "pss_violations": pss_violations,
        "openshift_scc_risk": openshift_scc_risky,
        "netpol_unprotected": max(
            0,
            len([n for n in namespaces if _name(n) not in SYSTEM_NAMESPACES])
            - len({_namespace(n) for n in networkpolicies}),
        ),
    }
    return _domain_result(
        ctx,
        "security",
        100 if pods or rbac_executed else None,
        penalties,
        findings,
        metrics,
        evidence,
        "Reduce RBAC blast radius and fix pod security settings."
        if findings
        else "No findings detected by implemented security checks.",
        f"{metrics['rbac_critical']} critical RBAC signals, {metrics['rbac_overprivileged']} overprivileged RBAC signals",
        max_when_partial=85,
    )


def _score_compliance(ctx: ScoringContext) -> DomainScore:
    pods = [p for p in _items(ctx.raw.get("pods")) if _not_system(p)]
    namespaces = [n for n in _items(ctx.raw.get("namespaces")) if _name(n) not in SYSTEM_NAMESPACES]
    networkpolicies = [n for n in _items(ctx.raw.get("networkpolicies")) if _not_system(n)]
    reports = _items(ctx.raw.get("policyreports")) + _items(ctx.raw.get("clusterpolicyreports"))
    kyverno_installed = bool(_items(ctx.raw.get("kyverno_clusterpolicies")))
    gatekeeper_installed = bool(_items(ctx.raw.get("gatekeeper_templates")))

    pss_missing = 0
    restricted_v2_missing = 0
    for ns in namespaces:
        labels = _metadata(ns).get("labels") or {}
        enforce = labels.get("pod-security.kubernetes.io/enforce", "")
        if enforce not in ("baseline", "restricted"):
            pss_missing += 1
        if ctx.openshift and enforce != "restricted":
            restricted_v2_missing += 1

    policy_violations = 0
    for report in reports:
        for result in report.get("results") or []:
            if str(result.get("result") or "").lower() in ("fail", "error", "warn"):
                policy_violations += 1

    required_label_keys = [
        k.strip() for k in os.getenv("REQUIRED_WORKLOAD_LABELS", "app.kubernetes.io/name").split(",") if k.strip()
    ]
    missing_labels = 0
    missing_requests = 0
    missing_limits = 0
    secret_env_refs = 0
    for pod in pods:
        labels = _metadata(pod).get("labels") or {}
        if any(k not in labels for k in required_label_keys):
            missing_labels += 1
        for c in _all_containers(pod):
            resources = c.get("resources") or {}
            requests = resources.get("requests") or {}
            limits = resources.get("limits") or {}
            if not requests.get("cpu") or not requests.get("memory"):
                missing_requests += 1
            if not limits.get("cpu") or not limits.get("memory"):
                missing_limits += 1
            for env in c.get("env") or []:
                if (env.get("valueFrom") or {}).get("secretKeyRef"):
                    secret_env_refs += 1
    netpol_ns = {_namespace(n) for n in networkpolicies}
    namespaces_with_pods = {_namespace(p) for p in pods}
    unisolated_namespaces = [ns for ns in namespaces_with_pods if ns and ns not in netpol_ns]

    policy_engine_check = CheckResult(
        "compliance.policy_engine_status",
        "Kyverno/Gatekeeper/OPA policy engine status",
        "compliance",
        PASSED if (kyverno_installed or gatekeeper_installed or reports) else NOT_ASSESSED,
        bool(kyverno_installed or gatekeeper_installed or reports),
        remediation="Install Kyverno, Gatekeeper, OPA, or PolicyReport CRDs for policy-engine-backed compliance.",
    )
    if policy_engine_check.executed:
        policy_engine_check.evidence.append(
            EvidenceItem(policy_engine_check.check_id, "Policy engine or PolicyReport CRDs detected", "info")
        )
    else:
        policy_engine_check.error = "No Kyverno, Gatekeeper, OPA, or PolicyReport evidence detected."
    ctx.checks.append(policy_engine_check)

    penalties = [
        ("namespaces missing Pod Security Standards labels", min(25, pss_missing * 4)),
        ("OpenShift restricted-v2 compatibility gaps", min(20, restricted_v2_missing * 4)),
        ("policy report violations", min(35, policy_violations * 5)),
        ("workloads missing required labels", min(20, missing_labels * 1)),
        ("containers missing resource requests", min(20, missing_requests * 1)),
        ("containers missing resource limits", min(20, missing_limits * 1)),
        ("namespaces without NetworkPolicy isolation", min(20, len(unisolated_namespaces) * 4)),
        ("secret values exposed as environment variables", min(15, secret_env_refs * 2)),
    ]
    findings = []
    for label, count in [
        ("namespaces missing PSS labels", pss_missing),
        ("policy violations", policy_violations),
        ("pods missing required labels", missing_labels),
        ("containers missing resource requests", missing_requests),
        ("containers missing resource limits", missing_limits),
        ("unisolated namespaces", len(unisolated_namespaces)),
    ]:
        if count:
            findings.append(f"{count} {label}")
    evidence = [
        EvidenceItem(
            "compliance.pss",
            f"Namespaces scanned for Pod Security Standards: {len(namespaces)}",
            "info",
            value=len(namespaces),
        ),
        EvidenceItem(
            "compliance.policy_engine",
            f"Policy engine detected: {bool(kyverno_installed or gatekeeper_installed)}",
            "info",
        ),
        EvidenceItem(
            "compliance.policy_reports",
            f"Policy report violations: {policy_violations}",
            "info",
            value=policy_violations,
        ),
        EvidenceItem(
            "compliance.resources", f"Containers missing requests/limits: {missing_requests}/{missing_limits}", "info"
        ),
    ]
    metrics = {
        "policy_violations": policy_violations,
        "compliance_failures": pss_missing
        + policy_violations
        + missing_requests
        + missing_limits
        + len(unisolated_namespaces),
        "pss_missing_namespaces": pss_missing,
        "openshift_restricted_v2_missing": restricted_v2_missing,
        "missing_required_labels": missing_labels,
        "missing_resource_requests": missing_requests,
        "missing_resource_limits": missing_limits,
        "unisolated_namespaces": len(unisolated_namespaces),
        "secret_env_refs": secret_env_refs,
        "policy_engine": {
            "kyverno": kyverno_installed,
            "gatekeeper": gatekeeper_installed,
            "policyreports": bool(reports),
        },
    }
    return _domain_result(
        ctx,
        "compliance",
        100 if pods or namespaces else None,
        penalties,
        findings,
        metrics,
        evidence,
        "Remediate failed controls and enable a policy engine for full compliance assessment."
        if findings or not policy_engine_check.executed
        else "No findings detected by implemented compliance checks.",
        f"{policy_violations} policy violations, {metrics['compliance_failures']} native compliance failures",
        max_when_partial=90,
    )


def _running_images(pods: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    images: Dict[str, Dict[str, Any]] = {}
    for pod in pods:
        if str((pod.get("status") or {}).get("phase") or "") not in ("Running", "Pending"):
            continue
        for c in _all_containers(pod):
            image = c.get("image")
            if not image:
                continue
            entry = images.setdefault(image, {"image": image, "pods": [], "namespaces": set()})
            entry["pods"].append(_ns_name(pod))
            entry["namespaces"].add(_namespace(pod))
    for entry in images.values():
        entry["namespaces"] = sorted(entry["namespaces"])
        entry["pod_count"] = len(entry["pods"])
        entry["pods"] = entry["pods"][:20]
    return images


def _score_supply_chain(ctx: ScoringContext) -> DomainScore:
    pods = [p for p in _items(ctx.raw.get("pods")) if _not_system(p)]
    images = _running_images(pods)
    latest = []
    no_digest = []
    untrusted = []
    for image in images:
        if _image_tag(image) == "latest":
            latest.append(image)
        if not _has_digest(image):
            no_digest.append(image)
        if not _trusted_registry(image):
            untrusted.append(image)

    last_supply = None
    try:
        import supply_chain

        last_supply = supply_chain.get_last_analysis()
    except Exception:
        last_supply = None

    unsigned = eol = vuln_critical = vuln_high = sbom_missing = 0
    scanned_images = 0
    if isinstance(last_supply, dict):
        scanned_images = _as_int(last_supply.get("scanned_images"))
        unsigned = _as_int(last_supply.get("unsigned_count"))
        eol = _as_int(last_supply.get("eol_count"))
        for item in last_supply.get("images") or []:
            vulns = item.get("vulns") or {}
            vuln_critical += _as_int(vulns.get("critical"))
            vuln_high += _as_int(vulns.get("high"))
            if not ((item.get("sbom") or {}).get("available")):
                sbom_missing += 1

    vuln_scanner_available = bool(shutil.which("trivy"))
    try:
        import scanner_integrations

        scanners = scanner_integrations.get_configured_scanners()
        vuln_scanner_available = vuln_scanner_available or any(v.get("configured") for v in scanners.values())
    except Exception:
        pass
    cosign_available = bool(shutil.which("cosign")) and os.getenv("COSIGN_VERIFY_ENABLED", "true").lower() != "false"
    sbom_available = bool(shutil.which("syft") or shutil.which("trivy"))

    for check_id, name, available, ran, remediation in [
        (
            "supply_chain.vulnerability_scanner",
            "Trivy/Wiz vulnerability scanner",
            vuln_scanner_available,
            scanned_images > 0 and (vuln_critical or vuln_high or scanned_images),
            "Configure Trivy/Wiz/Snyk/Grype and run supply chain analysis.",
        ),
        (
            "supply_chain.signature_scanner",
            "Cosign/signature scanner",
            cosign_available,
            scanned_images > 0 and unsigned >= 0 and isinstance(last_supply, dict),
            "Install/configure cosign and run signature verification.",
        ),
        (
            "supply_chain.image_metadata_scanner",
            "Image metadata/EOL scanner",
            isinstance(last_supply, dict),
            isinstance(last_supply, dict),
            "Run supply chain image metadata analysis.",
        ),
        (
            "supply_chain.sbom_scanner",
            "SBOM presence scanner",
            sbom_available,
            scanned_images > 0 and isinstance(last_supply, dict),
            "Install syft/trivy and run SBOM collection.",
        ),
    ]:
        status = PASSED if ran else (PARTIALLY_ASSESSED if available else NOT_ASSESSED)
        ctx.checks.append(
            CheckResult(
                check_id,
                name,
                "supply_chain",
                status,
                bool(ran),
                remediation=remediation,
                error="" if ran else "scanner missing or scan result not attached to this snapshot",
            )
        )

    penalties = [
        ("images using latest tag", min(20, len(latest) * 4)),
        ("images without digest pinning", min(25, len(no_digest) * 2)),
        ("untrusted registries", min(30, len(untrusted) * 8)),
        ("unsigned images", min(35, unsigned * 10)),
        ("deprecated/EOL images", min(30, eol * 8)),
        ("critical vulnerability findings", min(40, vuln_critical * 12)),
        ("high vulnerability findings", min(25, vuln_high * 5)),
        ("SBOM missing", min(15, sbom_missing * 2)),
    ]
    findings = []
    for label, count in [
        ("images using latest tag", len(latest)),
        ("images without digest pinning", len(no_digest)),
        ("untrusted registry images", len(untrusted)),
        ("unsigned images", unsigned),
        ("EOL images", eol),
        ("critical CVEs", vuln_critical),
        ("high CVEs", vuln_high),
    ]:
        if count:
            findings.append(f"{count} {label}")
    evidence = [
        EvidenceItem(
            "supply_chain.images", f"Unique running/pending images observed: {len(images)}", "info", value=len(images)
        ),
        EvidenceItem("supply_chain.images", f"Images using latest tag: {len(latest)}", "info", value=len(latest)),
        EvidenceItem(
            "supply_chain.images", f"Images without digest pinning: {len(no_digest)}", "info", value=len(no_digest)
        ),
        EvidenceItem(
            "supply_chain.scanners",
            f"Vulnerability scanner assessed images: {scanned_images}",
            "info",
            value=scanned_images,
        ),
    ]
    for image in (latest + no_digest + untrusted)[:20]:
        evidence.append(EvidenceItem("supply_chain.image_findings", image, "warning", "Image", name=image))
    metrics = {
        "total_images": len(images),
        "scanned_images": scanned_images,
        "latest_tag_images": len(latest),
        "images_without_digest": len(no_digest),
        "untrusted_images": len(untrusted),
        "unsigned_images": unsigned,
        "eol_images": eol,
        "vulnerability_critical": vuln_critical,
        "vulnerability_high": vuln_high,
        "sbom_missing": sbom_missing,
    }
    return _domain_result(
        ctx,
        "supply_chain",
        100 if images else None,
        penalties,
        findings,
        metrics,
        evidence,
        "Pin images by digest and run missing supply chain scanners."
        if findings or scanned_images == 0
        else "No findings detected by implemented supply chain checks.",
        f"{len(latest)} latest tags, {len(no_digest)} unpinned images, {unsigned} unsigned images, {eol} EOL images",
        max_when_partial=85,
    )


def _managed_by_source(obj: Dict[str, Any]) -> bool:
    meta = _metadata(obj)
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    keys = {**labels, **annotations}
    if labels.get("app.kubernetes.io/managed-by") == "Helm":
        return True
    known = [
        "argocd.argoproj.io/instance",
        "app.kubernetes.io/instance",
        "helm.sh/chart",
        "kustomize.toolkit.fluxcd.io/name",
        "helm.toolkit.fluxcd.io/name",
        "fluxcd.io/sync-gc-mark",
        "meta.helm.sh/release-name",
    ]
    return any(k in keys for k in known)


def _score_operations(ctx: ScoringContext) -> DomainScore:
    deployments = [d for d in _items(ctx.raw.get("deployments")) if _not_system(d)]
    statefulsets = [s for s in _items(ctx.raw.get("statefulsets")) if _not_system(s)]
    daemonsets = [d for d in _items(ctx.raw.get("daemonsets")) if _not_system(d)]
    jobs = [j for j in _items(ctx.raw.get("jobs")) if _not_system(j)]
    cronjobs = [c for c in _items(ctx.raw.get("cronjobs")) if _not_system(c)]
    replicasets = [r for r in _items(ctx.raw.get("replicasets")) if _not_system(r)]
    argocd_apps = [a for a in _items(ctx.raw.get("argocd_apps")) if _not_system(a)]
    events = [e for e in _items(ctx.raw.get("events")) if _not_system(e)][-RECENT_EVENT_LIMIT:]

    workloads = deployments + statefulsets + daemonsets + cronjobs
    shadows = [w for w in workloads if not _managed_by_source(w)]
    missing_ownership = [
        w
        for w in workloads
        if not (_metadata(w).get("labels") or {}).get("app.kubernetes.io/part-of")
        and not (_metadata(w).get("labels") or {}).get("app.kubernetes.io/name")
    ]
    failed_rollouts = []
    for d in deployments:
        status = d.get("status") or {}
        if _as_int(status.get("unavailableReplicas")) > 0:
            failed_rollouts.append(d)
            continue
        for cond in status.get("conditions") or []:
            if cond.get("type") == "Progressing" and cond.get("status") == "False":
                failed_rollouts.append(d)
                break
    failed_jobs = [j for j in jobs if _as_int((j.get("status") or {}).get("failed")) > 0]
    failed_cronjobs = []
    for cj in cronjobs:
        status = cj.get("status") or {}
        if status.get("lastScheduleTime") and not status.get("lastSuccessfulTime"):
            failed_cronjobs.append(cj)
    stale_rs = [
        r
        for r in replicasets
        if _as_int((r.get("spec") or {}).get("replicas")) == 0 and _as_int((r.get("status") or {}).get("replicas")) == 0
    ]
    failed_apps = []
    drift = 0
    for app in argocd_apps:
        status = app.get("status") or {}
        sync = (status.get("sync") or {}).get("status", "")
        health = (status.get("health") or {}).get("status", "")
        if sync and sync != "Synced":
            drift += 1
        if health in ("Degraded", "Missing", "Suspended") or any(
            (c.get("type") or "").lower().endswith("error") for c in status.get("conditions") or []
        ):
            failed_apps.append(app)
    warning_events = [e for e in events if str(e.get("type") or "").lower() in ("warning", "error")]

    gitops_check = CheckResult(
        "operations.gitops_reconciliation",
        "GitOps/ArgoCD/Helm source mapping",
        "operations",
        PASSED if argocd_apps or any(_managed_by_source(w) for w in workloads) else PARTIALLY_ASSESSED,
        bool(workloads),
        remediation="Install/configure ArgoCD, Flux, Helm metadata, or approved ownership labels so shadow workloads can be justified.",
    )
    gitops_check.evidence.append(
        EvidenceItem(
            gitops_check.check_id,
            f"Workloads mapped to an approved source: {len(workloads) - len(shadows)}/{len(workloads)}",
            "info",
        )
    )
    ctx.checks.append(gitops_check)

    penalties = [
        ("shadow workloads", min(45, len(shadows) * 3)),
        ("GitOps drift", min(30, drift * 8)),
        ("failed ArgoCD applications", min(30, len(failed_apps) * 12)),
        ("workloads missing ownership labels", min(20, len(missing_ownership) * 2)),
        ("failed rollouts", min(30, len(failed_rollouts) * 10)),
        ("stale ReplicaSets", min(10, len(stale_rs) * 1)),
        ("failed Jobs", min(20, len(failed_jobs) * 4)),
        ("failed CronJobs", min(15, len(failed_cronjobs) * 5)),
        ("recent operational warning events", min(15, int(len(warning_events) * 0.5))),
    ]
    findings = []
    for label, count in [
        ("shadow workloads", len(shadows)),
        ("GitOps drift items", drift),
        ("failed ArgoCD applications", len(failed_apps)),
        ("failed rollouts", len(failed_rollouts)),
        ("failed Jobs", len(failed_jobs)),
    ]:
        if count:
            findings.append(f"{count} {label}")
    evidence = [
        EvidenceItem("operations.shadow_workloads", f"Shadow workloads: {len(shadows)}", "info", value=len(shadows)),
        EvidenceItem("operations.gitops", f"GitOps drift count: {drift}", "info", value=drift),
        EvidenceItem("operations.argocd", f"Failed ArgoCD apps: {len(failed_apps)}", "info", value=len(failed_apps)),
        EvidenceItem(
            "operations.rollouts", f"Failed rollouts: {len(failed_rollouts)}", "info", value=len(failed_rollouts)
        ),
    ]
    for w in shadows[:20]:
        evidence.append(
            EvidenceItem(
                "operations.shadow_workloads",
                f"{w.get('kind', 'Workload')}/{_ns_name(w)} has no approved source mapping",
                "warning",
                w.get("kind", "Workload"),
                _namespace(w),
                _name(w),
            )
        )
    metrics = {
        "shadow_deployments": len(shadows),
        "shadows": len(shadows),
        "drift_total": drift,
        "failed_argocd_apps": len(failed_apps),
        "failed_applies": len(failed_apps),
        "failed_rollouts": len(failed_rollouts),
        "stale_replicasets": len(stale_rs),
        "failed_jobs": len(failed_jobs),
        "failed_cronjobs": len(failed_cronjobs),
        "operational_warning_events": len(warning_events),
        "missing_ownership_labels": len(missing_ownership),
    }
    return _domain_result(
        ctx,
        "operations",
        100 if workloads or jobs else None,
        penalties,
        findings,
        metrics,
        evidence,
        "Reconcile shadow workloads and failed rollouts against the source of truth."
        if findings
        else "No findings detected by implemented operations checks.",
        f"{len(shadows)} shadow workloads, {drift} drift items, {len(failed_apps)} failed ArgoCD apps",
        max_when_partial=85,
    )


def _merge_metrics(domains: Dict[str, DomainScore]) -> Dict[str, Any]:
    stats: Dict[str, Any] = {}
    for domain in domains.values():
        for key, value in (domain.metrics or {}).items():
            if isinstance(value, (int, float, str)) or value is None:
                stats[key] = value
    # Compatibility aliases expected by existing UI and LLM prompts.
    rel = domains["reliability"].metrics
    sec = domains["security"].metrics
    cap = domains["capacity"].metrics
    comp = domains["compliance"].metrics
    supp = domains["supply_chain"].metrics
    ops = domains["operations"].metrics
    stats.update(
        {
            "incidents": rel.get("incidents", 0),
            "crashloops": rel.get("crashloops", 0),
            "oomkilled": rel.get("oomkilled", 0),
            "image_pull_failures": rel.get("image_pull_failures", 0),
            "nodes": cap.get("nodes", rel.get("nodes", 0)),
            "nodes_not_ready": cap.get("nodes_not_ready", rel.get("nodes_not_ready", 0)),
            "hpa_at_max": cap.get("hpa_at_max", 0),
            "rbac_critical": sec.get("rbac_critical", 0),
            "rbac_overprivileged": sec.get("rbac_overprivileged", 0),
            "policy_violations": comp.get("policy_violations", 0),
            "compliance_failures": comp.get("compliance_failures", 0),
            "unsigned_images": supp.get("unsigned_images", 0),
            "eol_images": supp.get("eol_images", 0),
            "shadows": ops.get("shadow_deployments", 0),
            "shadow_deployments": ops.get("shadow_deployments", 0),
            "failed_argocd_apps": ops.get("failed_argocd_apps", 0),
            "failed_applies": ops.get("failed_applies", 0),
            "netpol_unprotected": sec.get("netpol_unprotected", comp.get("unisolated_namespaces", 0)),
            "cpu_used_pct": cap.get("cpu_used_pct", 0),
            "mem_used_pct": cap.get("mem_used_pct", 0),
        }
    )
    return stats


def _composite(domains: Dict[str, DomainScore], checks: List[CheckResult]) -> Dict[str, Any]:
    weights = {
        "reliability": 0.25,
        "capacity": 0.16,
        "security": 0.18,
        "compliance": 0.14,
        "supply_chain": 0.14,
        "operations": 0.13,
    }
    known_weight = 0.0
    weighted = 0.0
    unknown_domains = []
    for key, weight in weights.items():
        score = domains[key].score
        if score is None:
            unknown_domains.append(DOMAIN_LABELS[key])
            continue
        weighted += score * weight
        known_weight += weight
    composite_score = clamp_score(weighted / known_weight) if known_weight else 0
    executed = sum(1 for c in checks if c.executed)
    unknown = sum(1 for c in checks if not c.executed or c.status in (UNKNOWN, NOT_ASSESSED))
    total = executed + unknown
    confidence = clamp_score((executed / total) * 100) if total else 0
    status = health_status(composite_score if known_weight else None, confidence)
    hard_caps = []
    for key, domain in domains.items():
        if domain.status == CRITICAL:
            hard_caps.append(f"{domain.label} is CRITICAL.")
            if status == HEALTHY:
                status = DEGRADED
    if unknown_domains and status == HEALTHY:
        status = PARTIALLY_ASSESSED
    return {
        "score": composite_score,
        "status": status,
        "confidence": confidence,
        "unknown_domains": unknown_domains,
        "hard_caps": hard_caps,
        "evidence": [
            f"Weighted known-domain composite: {composite_score}",
            f"Executed checks: {executed}/{total}",
            *hard_caps,
        ],
        "primary_drivers": [
            f"{d.label} {d.score if d.score is not None else 'UNKNOWN'}"
            for d in domains.values()
            if d.score is None or d.score < 75
        ],
        "healthy_signals": [
            f"{d.label} {d.score}"
            for d in domains.values()
            if d.score is not None and d.score >= 90 and d.confidence == 100
        ],
        "recommended_action": "Resolve unknown checks before treating the composite as fully trusted."
        if unknown_domains or confidence < 100
        else "Address the lowest scoring domains first.",
    }


def _risk(domains: Dict[str, DomainScore], composite: Dict[str, Any], checks: List[CheckResult]) -> Dict[str, Any]:
    base = 100 - int(composite.get("score") or 0)
    total = len(checks) or 1
    unknown = sum(1 for c in checks if not c.executed or c.status in (UNKNOWN, NOT_ASSESSED))
    unknown_penalty = min(25, round((unknown / total) * 30))
    critical_floor = 0
    drivers = []
    details = []
    for domain in domains.values():
        if domain.status == CRITICAL:
            critical_floor = max(critical_floor, 75)
        elif domain.status == DEGRADED:
            critical_floor = max(critical_floor, 25)
        if domain.findings:
            drivers.append(domain.label)
            details.append(
                {
                    "label": domain.label,
                    "value": len(domain.findings),
                    "impact": max(1, 100 - (domain.score or 0)),
                    "evidence": "; ".join(domain.findings[:3]),
                    "recommended_action": domain.recommended_action,
                    "category": domain.key,
                }
            )
    score = clamp_score(max(base + unknown_penalty, critical_floor))
    evidence = [f"Risk starts from inverse composite: {base}", f"Unknown-check penalty: +{unknown_penalty}"]
    if critical_floor:
        evidence.append(f"Critical/degraded domain floor applied: {critical_floor}")
    if unknown:
        evidence.append(f"{unknown} checks were UNKNOWN or NOT_ASSESSED")
    return {
        "score": score,
        "raw_score": clamp_score(base + unknown_penalty),
        "level": risk_level(score).lower(),
        "status": risk_level(score),
        "confidence": composite.get("confidence", 0),
        "unknown_checks_count": unknown,
        "executed_checks_count": sum(1 for c in checks if c.executed),
        "primary_drivers": drivers[:5] or (["Assessment gaps"] if unknown else []),
        "driver_details": sorted(details, key=lambda d: d["impact"], reverse=True)[:8],
        "healthy_signals": composite.get("healthy_signals", []),
        "evidence": evidence,
        "recommended_action": details[0]["recommended_action"]
        if details
        else (
            "Complete missing checks before relying on a low risk score."
            if unknown
            else "No immediate risk action required."
        ),
        "reason": "Unknown domains and checks are visible in confidence and add risk penalty; they do not improve the score.",
    }


def _top_risks(domains: Dict[str, DomainScore], risk: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for domain in domains.values():
        impact = 100 - (domain.score if domain.score is not None else 50)
        if domain.status in (UNKNOWN, NOT_ASSESSED, PARTIALLY_ASSESSED) and domain.missing_checks:
            rows.append(
                {
                    "key": f"{domain.key}_unknown",
                    "category": f"{domain.label} assessment gaps",
                    "count": len(domain.missing_checks),
                    "value": len(domain.missing_checks),
                    "impact_score": clamp_score(max(10, 100 - domain.confidence)),
                    "impact": clamp_score(max(10, 100 - domain.confidence)),
                    "severity": "Medium" if domain.confidence >= 50 else "High",
                    "evidence": "; ".join(domain.missing_checks[:2]),
                    "recommended_action": "Grant scanner permissions or configure the missing integration.",
                }
            )
        if domain.findings:
            rows.append(
                {
                    "key": domain.key,
                    "category": f"{domain.label} risk",
                    "count": len(domain.findings),
                    "value": len(domain.findings),
                    "impact_score": clamp_score(max(impact, sum(1 for _ in domain.findings) * 5)),
                    "impact": clamp_score(max(impact, sum(1 for _ in domain.findings) * 5)),
                    "severity": risk_level(clamp_score(max(impact, 25))),
                    "evidence": "; ".join(domain.findings[:3]),
                    "recommended_action": domain.recommended_action,
                }
            )
    rows.sort(key=lambda r: r["impact_score"], reverse=True)
    return rows[:10]


def _score_explanations(
    domains: Dict[str, DomainScore], composite: Dict[str, Any], risk: Dict[str, Any]
) -> Dict[str, Any]:
    out = {key: value.to_dict() for key, value in domains.items()}
    out["overall_composite"] = {
        "label": "Overall Composite",
        "score": composite.get("score"),
        "status": composite.get("status"),
        "confidence": composite.get("confidence"),
        "primary_drivers": composite.get("primary_drivers", []),
        "healthy_signals": composite.get("healthy_signals", []),
        "evidence": composite.get("evidence", []),
        "missing_checks": [f"Unknown domains: {', '.join(composite.get('unknown_domains') or [])}"]
        if composite.get("unknown_domains")
        else [],
        "checks_executed": [],
        "penalties": composite.get("hard_caps", []),
        "explanation": {
            "checks_executed": [],
            "evidence_collected": composite.get("evidence", []),
            "findings": composite.get("primary_drivers", []),
            "penalties_applied": composite.get("hard_caps", []),
            "missing_checks": [f"Unknown domains: {', '.join(composite.get('unknown_domains') or [])}"]
            if composite.get("unknown_domains")
            else [],
            "final_score_calculation": "Weighted average of assessed domains; unknown domains excluded from health math and reflected in confidence/risk.",
            "formula": "sum(domain score * weight) / sum(assessed weights)",
        },
        "recommended_action": composite.get("recommended_action", ""),
    }
    out["risk_score"] = {
        "label": "Risk Score",
        "score": risk.get("score"),
        "status": risk.get("status"),
        "confidence": risk.get("confidence"),
        "primary_drivers": risk.get("primary_drivers", []),
        "healthy_signals": risk.get("healthy_signals", []),
        "evidence": risk.get("evidence", []),
        "missing_checks": [],
        "checks_executed": [],
        "penalties": [e for e in risk.get("evidence", []) if "penalty" in str(e).lower() or "floor" in str(e).lower()],
        "explanation": {
            "checks_executed": [],
            "evidence_collected": risk.get("evidence", []),
            "findings": risk.get("primary_drivers", []),
            "penalties_applied": [
                e for e in risk.get("evidence", []) if "penalty" in str(e).lower() or "floor" in str(e).lower()
            ],
            "missing_checks": [],
            "final_score_calculation": risk.get("reason", ""),
            "formula": "risk = inverse composite + unknown-check penalty, with severity floors for critical domains",
        },
        "recommended_action": risk.get("recommended_action", ""),
    }
    return out


def _diagnosis(
    domains: Dict[str, DomainScore], composite: Dict[str, Any], risk: Dict[str, Any], trend_summary: Dict[str, Any]
) -> Dict[str, Any]:
    lines = [
        f"Composite score is {composite.get('score')} with {composite.get('confidence')}% evidence confidence.",
        f"Risk score is {risk.get('score')} ({risk.get('status')}).",
    ]
    unknown_domains = composite.get("unknown_domains") or []
    if unknown_domains:
        lines.append("Unknown domains/checks do not count as healthy: " + ", ".join(unknown_domains) + ".")
    critical = [d.label for d in domains.values() if d.status == CRITICAL]
    degraded = [d.label for d in domains.values() if d.status == DEGRADED]
    if critical:
        lines.append("Critical domains: " + ", ".join(critical) + ".")
    elif degraded:
        lines.append("Degraded domains: " + ", ".join(degraded) + ".")
    else:
        lines.append("No critical findings detected by implemented checks.")
    if trend_summary.get("status") == "OK":
        lines.append(f"Trend is {trend_summary.get('direction')} versus the previous persisted snapshot.")
    else:
        lines.append("Trend: Not enough data.")
    return {
        "title": "Executive Diagnosis",
        "status": composite.get("status"),
        "risk_level": risk.get("status"),
        "lines": lines,
        "immediate_action": risk.get("recommended_action", ""),
        "trend": trend_summary,
    }


def _trend_explanation(current: ExecutiveSnapshot, previous: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not previous:
        return {
            "change": 0,
            "previous_score": None,
            "current_score": current.risk_score,
            "changed_metrics": [],
            "top_contributors": [],
            "unchanged_risks": [],
            "conclusion": "Trend correlation needs at least one previous persisted snapshot.",
        }
    current_dict = current.to_dict()
    changed = []
    unchanged = []
    contributors = []
    fields = [
        ("active_incidents", "Active incidents", "reliability"),
        ("crashloops", "CrashLoops", "reliability"),
        ("image_pull_failures", "Image pull failures", "reliability"),
        ("oomkilled", "OOMKilled", "reliability"),
        ("shadow_deployments", "Shadow deployments", "operations"),
        ("failed_argocd_apps", "Failed ArgoCD apps", "operations"),
        ("hpa_at_max", "HPA at max", "capacity"),
        ("nodes_not_ready", "Nodes not ready", "capacity"),
        ("unknown_checks_count", "Unknown checks", "confidence"),
    ]
    for key, label, category in fields:
        cur = _as_int(current_dict.get(key))
        prev = _as_int(previous.get(key))
        if cur != prev:
            delta = cur - prev
            item = {
                "metric": key,
                "label": label,
                "from": prev,
                "to": cur,
                "delta": delta,
                "category": category,
                "direction": "increased" if delta > 0 else "decreased",
            }
            changed.append(item)
            if delta > 0:
                contributors.append({**item, "impact": abs(delta) * (3 if category == "reliability" else 1)})
        elif cur > 0:
            unchanged.append({"metric": key, "label": label, "value": cur, "category": category})
    contributors.sort(key=lambda i: i.get("impact", 0), reverse=True)
    change = current.risk_score - _as_int(previous.get("risk_score"))
    if change > 0 and contributors:
        conclusion = "Risk worsened due to " + ", ".join(i["label"] for i in contributors[:3]) + "."
    elif change < 0:
        conclusion = "Risk improved because one or more previously elevated signals decreased."
    elif change == 0:
        conclusion = "Risk is unchanged from the previous persisted snapshot."
    else:
        conclusion = "Risk changed without a matching tracked metric delta."
    return {
        "change": change,
        "previous_score": _as_int(previous.get("risk_score")),
        "current_score": current.risk_score,
        "changed_metrics": changed,
        "top_contributors": contributors[:5],
        "unchanged_risks": unchanged[:5],
        "conclusion": conclusion,
    }


def _cluster_id(ctx: Optional[ScoringContext] = None) -> str:
    env_id = os.getenv("CLUSTER_ID") or os.getenv("K8S_CLUSTER_ID")
    if env_id:
        return env_id
    try:
        text = kubectl_tool.run_text(["config", "current-context"], timeout=10)
        if text:
            return text.strip()
    except Exception:
        pass
    return "default"


def build_report(ts: Optional[str] = None, persist_snapshot: bool = True) -> Dict[str, Any]:
    ts = ts or _now_iso()
    cluster_id = _cluster_id()
    ctx = ScoringContext(ts=ts, cluster_id=cluster_id)
    _collect(ctx)

    domains = {
        "reliability": _score_reliability(ctx),
        "capacity": _score_capacity(ctx),
        "security": _score_security(ctx),
        "compliance": _score_compliance(ctx),
        "supply_chain": _score_supply_chain(ctx),
        "operations": _score_operations(ctx),
    }
    summary_stats = _merge_metrics(domains)
    composite = _composite(domains, ctx.checks)
    risk = _risk(domains, composite, ctx.checks)

    snapshot = ExecutiveSnapshot(
        timestamp=ts,
        cluster_id=cluster_id,
        reliability_score=domains["reliability"].score,
        security_score=domains["security"].score,
        capacity_score=domains["capacity"].score,
        compliance_score=domains["compliance"].score,
        supply_chain_score=domains["supply_chain"].score,
        operations_score=domains["operations"].score,
        risk_score=risk["score"],
        confidence_score=composite["confidence"],
        active_incidents=_as_int(summary_stats.get("incidents")),
        crashloops=_as_int(summary_stats.get("crashloops")),
        image_pull_failures=_as_int(summary_stats.get("image_pull_failures")),
        oomkilled=_as_int(summary_stats.get("oomkilled")),
        shadow_deployments=_as_int(summary_stats.get("shadow_deployments")),
        failed_argocd_apps=_as_int(summary_stats.get("failed_argocd_apps")),
        hpa_at_max=_as_int(summary_stats.get("hpa_at_max")),
        nodes_not_ready=_as_int(summary_stats.get("nodes_not_ready")),
        unknown_checks_count=risk["unknown_checks_count"],
        executed_checks_count=risk["executed_checks_count"],
    )

    store = get_store()
    previous = store.previous_snapshot(cluster_id)
    if persist_snapshot:
        store.insert_snapshot(snapshot)
    trend = store.list_snapshots(cluster_id, limit=30)
    trend_summary = store.trend_summary(cluster_id, limit=30).to_dict()
    trend_explanation = _trend_explanation(snapshot, previous)

    report = {
        "ts": ts,
        "cluster_id": cluster_id,
        "last_scanned": ts,
        "evidence_available": risk["executed_checks_count"] > 0,
        "backend_status": "OK" if risk["executed_checks_count"] > 0 else "NO_EVIDENCE",
        "openshift": ctx.openshift,
        "summary_stats": summary_stats,
        "domain_scores": {key: domain.to_dict() for key, domain in domains.items()},
        "composite": composite,
        "composite_score": composite["score"],
        "composite_status": composite["status"],
        "confidence": composite["confidence"],
        "cluster_risk_score": risk["score"],
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "risk": risk,
        "top_risks": _top_risks(domains, risk),
        "score_explanations": _score_explanations(domains, composite, risk),
        "checks": [c.to_dict() for c in ctx.checks],
        "checks_executed": [c.name for c in ctx.checks if c.executed],
        "missing_checks": [
            {
                "check_id": c.check_id,
                "name": c.name,
                "domain": c.domain,
                "status": c.status,
                "command": c.command,
                "stderr": c.stderr,
                "missing_permission": c.missing_permission,
                "remediation": c.remediation,
                "reason": c.error,
            }
            for c in ctx.checks
            if not c.executed or c.status in (UNKNOWN, NOT_ASSESSED)
        ],
        "penalties": {key: domain.penalties for key, domain in domains.items()},
        "evidence": {key: [e.to_dict() for e in domain.evidence[:30]] for key, domain in domains.items()},
        "trend": trend,
        "trend_summary": trend_summary,
        "trend_explanation": trend_explanation,
        "executive_diagnosis": _diagnosis(domains, composite, risk, trend_summary),
        "trend_snapshot": snapshot.to_dict(),
        "capacity_rca": _capacity_rca(summary_stats, domains["capacity"]),
        "by_namespace": _namespace_summary(ctx),
    }
    return report


def _capacity_rca(stats: Dict[str, Any], capacity: DomainScore) -> Dict[str, Any]:
    risky = bool(capacity.findings)
    evidence = [
        f"CPU usage: {stats.get('cpu_used_pct', 0)}%",
        f"Memory usage: {stats.get('mem_used_pct', 0)}%",
        f"Nodes ready: {_as_int(stats.get('nodes')) - _as_int(stats.get('nodes_not_ready'))}/{_as_int(stats.get('nodes'))}",
        f"OOMKilled: {stats.get('oomkilled', 0)}",
        f"HPA at max: {stats.get('hpa_at_max', 0)}",
    ]
    return {
        "status": "Capacity risk present" if risky else "Not capacity-related",
        "severity": "High" if capacity.status == CRITICAL else ("Medium" if risky else "Low"),
        "evidence": evidence,
        "conclusion": "Current incidents may be capacity-related based on capacity findings."
        if risky
        else "Current incidents are unlikely to be caused by CPU, memory, node readiness, HPA ceiling, or OOMKilled conditions.",
        "recommended_action": capacity.recommended_action,
    }


def _namespace_summary(ctx: ScoringContext) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for pod in [p for p in _items(ctx.raw.get("pods")) if _not_system(p)]:
        ns = _namespace(pod) or "unknown"
        out.setdefault(ns, {"incidents": 0, "crashloops": 0, "oomkilled": 0})
        reason = _waiting_reason(pod)
        phase = str((pod.get("status") or {}).get("phase") or "")
        if reason == "CrashLoopBackOff":
            out[ns]["crashloops"] += 1
            out[ns]["incidents"] += 1
        elif _oomkilled(pod):
            out[ns]["oomkilled"] += 1
            out[ns]["incidents"] += 1
        elif phase in ("Failed", "Unknown"):
            out[ns]["incidents"] += 1
    return dict(sorted(out.items()))


def get_trend(cluster_id: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
    try:
        return get_store().list_snapshots(cluster_id or _cluster_id(), limit=limit)
    except Exception:
        return []


def sample_response() -> Dict[str, Any]:
    """Small static example used by docs/tests, not by the dashboard route."""
    return {
        "cluster_id": "kind-prod",
        "composite": {"score": 92, "status": PARTIALLY_ASSESSED, "confidence": 64},
        "risk": {
            "score": 13,
            "status": "Low",
            "confidence": 64,
            "reason": "Signature and Wiz checks were not assessed, so they reduce confidence and add assessment-gap risk.",
        },
        "domain_scores": {
            "security": {
                "score": 85,
                "status": PARTIALLY_ASSESSED,
                "confidence": 70,
                "missing_checks": ["Image signature scanner: NOT_ASSESSED"],
                "explanation": {
                    "checks_executed": ["Pods", "RBAC Roles", "RBAC RoleBindings"],
                    "evidence_collected": [
                        "RBAC scanner executed successfully and found 0 critical/high-risk findings"
                    ],
                    "findings": [],
                    "penalties_applied": ["Assessment incomplete cap: -15"],
                    "missing_checks": ["Image signature scanner: NOT_ASSESSED"],
                    "final_score_calculation": "100 - 0 penalties = 100; capped at 85 because checks were not assessed",
                },
            }
        },
    }


def build_error_report(exc: Exception, ts: Optional[str] = None) -> Dict[str, Any]:
    """Return a deterministic UNKNOWN report when an unexpected scorer error occurs."""
    ts = ts or _now_iso()
    message = f"{type(exc).__name__}: {exc}"
    trend = get_trend()
    missing = {
        "check_id": "executive.scoring_exception",
        "name": "Executive scoring engine",
        "domain": "executive",
        "status": UNKNOWN,
        "reason": message,
        "remediation": "Check backend logs, scanner permissions, and SQLite storage path.",
    }
    domains = {}
    for key in DOMAIN_ORDER:
        domains[key] = {
            "key": key,
            "label": DOMAIN_LABELS[key],
            "score": None,
            "status": UNKNOWN,
            "confidence": 0,
            "checks_executed": [],
            "missing_checks": [message],
            "evidence": [],
            "findings": ["Executive scoring did not complete"],
            "penalties": [],
            "explanation": {
                "checks_executed": [],
                "evidence_collected": [],
                "findings": ["Executive scoring did not complete"],
                "penalties_applied": [],
                "missing_checks": [message],
                "final_score_calculation": "No score calculated because the scoring engine raised an unexpected exception.",
                "formula": "UNKNOWN reports do not treat missing or failed data as healthy.",
            },
            "metrics": {},
            "detail": "Scoring engine error",
            "recommended_action": missing["remediation"],
            "primary_drivers": ["Executive scoring did not complete"],
            "healthy_signals": [],
        }
    composite = {
        "label": "Overall Composite",
        "score": 0,
        "status": UNKNOWN,
        "confidence": 0,
        "unknown_domains": [DOMAIN_LABELS[k] for k in DOMAIN_ORDER],
        "hard_caps": ["Executive scoring engine failed."],
        "evidence": [message],
        "primary_drivers": ["Executive scoring engine failed"],
        "healthy_signals": [],
        "recommended_action": missing["remediation"],
    }
    risk = {
        "label": "Risk Score",
        "score": 100,
        "raw_score": 100,
        "level": "critical",
        "status": "Critical",
        "confidence": 0,
        "unknown_checks_count": 1,
        "executed_checks_count": 0,
        "primary_drivers": ["Executive scoring engine failed"],
        "driver_details": [],
        "healthy_signals": [],
        "evidence": [message],
        "recommended_action": missing["remediation"],
        "reason": "Unexpected scoring failure is treated as UNKNOWN/critical confidence, not healthy.",
    }
    return {
        "ts": ts,
        "cluster_id": _cluster_id(),
        "last_scanned": ts,
        "evidence_available": False,
        "backend_status": "ERROR",
        "summary_stats": {},
        "domain_scores": domains,
        "composite": composite,
        "composite_score": 0,
        "composite_status": UNKNOWN,
        "confidence": 0,
        "cluster_risk_score": 100,
        "risk_score": 100,
        "risk_level": "critical",
        "risk": risk,
        "top_risks": [
            {
                "key": "executive_scoring_exception",
                "category": "Executive scoring unavailable",
                "count": 1,
                "value": 1,
                "impact_score": 100,
                "impact": 100,
                "severity": "Critical",
                "evidence": message,
                "recommended_action": missing["remediation"],
            }
        ],
        "score_explanations": {**domains, "overall_composite": composite, "risk_score": risk},
        "checks": [],
        "checks_executed": [],
        "missing_checks": [missing],
        "penalties": {},
        "evidence": {},
        "trend": trend,
        "trend_summary": {
            "status": "NOT_ENOUGH_DATA",
            "reason": "Trend not updated because scoring failed.",
            "snapshots": trend,
        },
        "trend_explanation": {
            "change": 0,
            "previous_score": None,
            "current_score": 100,
            "changed_metrics": [],
            "top_contributors": [],
            "unchanged_risks": [],
            "conclusion": "Trend not updated because scoring failed.",
        },
        "executive_diagnosis": {
            "title": "Executive Diagnosis",
            "status": UNKNOWN,
            "risk_level": "Critical",
            "lines": [
                "Executive scoring did not complete.",
                "Missing or failed scanner data is not treated as healthy.",
                message,
            ],
            "immediate_action": missing["remediation"],
        },
        "capacity_rca": {
            "status": "UNKNOWN",
            "severity": "High",
            "evidence": [message],
            "conclusion": "Capacity RCA was not assessed because executive scoring failed.",
            "recommended_action": missing["remediation"],
        },
        "by_namespace": {},
        "error": message,
    }
