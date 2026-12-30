"""
Unified Kubernetes cluster audit.

Runs a local, rule-based scan across cached kubectl JSON and returns findings
grouped by security, reliability, and efficiency. This complements the existing
specialized analyzers with one broad "operator checklist" endpoint.
"""

from __future__ import annotations

import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import kubectl_tool


_lock = threading.Lock()
_last_report: Optional[Dict[str, Any]] = None
_IGNORED_NS = {
    ns.strip()
    for ns in os.environ.get("CLUSTER_AUDIT_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if ns.strip()
}
_SECRETISH = re.compile(r"(password|passwd|token|secret|apikey|api_key|private[_-]?key)", re.I)
_DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH", "BPF", "PERFMON"}
_SENSITIVE_HOST_PATHS = ("/var/run/docker.sock", "/var/lib/kubelet", "/etc", "/proc", "/sys", "/root")


def _items(data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    return data.get("items", []) if isinstance(data.get("items"), list) else [data]


def _get(resource: str) -> List[Dict[str, Any]]:
    return _items(kubectl_tool.run_json(["get", resource, "-A"], timeout=35))


def _get_cluster(resource: str) -> List[Dict[str, Any]]:
    return _items(kubectl_tool.run_json(["get", resource], timeout=25))


def _ns(item: Dict[str, Any]) -> str:
    return (item.get("metadata", {}) or {}).get("namespace", "")


def _name(item: Dict[str, Any]) -> str:
    return (item.get("metadata", {}) or {}).get("name", "")


def _labels(item: Dict[str, Any]) -> Dict[str, str]:
    return (item.get("metadata", {}) or {}).get("labels", {}) or {}


def _pod_containers(pod: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    spec = pod.get("spec", {}) or {}
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for container in spec.get(key, []) or []:
            yield container


def _workload_template(workload: Dict[str, Any]) -> Dict[str, Any]:
    spec = workload.get("spec", {}) or {}
    if "template" in spec:
        return spec.get("template", {}) or {}
    return workload


def _template_containers(workload: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    tmpl = _workload_template(workload)
    spec = tmpl.get("spec", {}) or {}
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for container in spec.get(key, []) or []:
            yield container


def _selector(workload: Dict[str, Any]) -> Dict[str, str]:
    return (workload.get("spec", {}) or {}).get("selector", {}).get("matchLabels", {}) or {}


def _matches(selector: Dict[str, str], labels: Dict[str, str]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _severity_weight(sev: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(sev, 1)


def _add(
    findings: List[Dict[str, Any]],
    check_id: str,
    category: str,
    severity: str,
    namespace: str,
    kind: str,
    name: str,
    message: str,
    remediation: str,
    framework: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> None:
    if namespace in _IGNORED_NS:
        return
    findings.append(
        {
            "id": f"{check_id}:{namespace}:{kind}:{name}:{len(findings)}",
            "check_id": check_id,
            "category": category,
            "severity": severity,
            "framework": framework,
            "namespace": namespace,
            "kind": kind,
            "name": name,
            "resource": f"{namespace}/{kind}/{name}" if namespace else f"{kind}/{name}",
            "message": message,
            "remediation": remediation,
            "details": details or {},
        }
    )


def _referenced_config(secret: bool, pods: List[Dict[str, Any]]) -> Set[Tuple[str, str]]:
    refs: Set[Tuple[str, str]] = set()
    key = "secret" if secret else "configMap"
    name_key = "secretName" if secret else "name"
    for pod in pods:
        ns = _ns(pod)
        spec = pod.get("spec", {}) or {}
        for vol in spec.get("volumes", []) or []:
            ref = vol.get(key)
            if ref and ref.get(name_key):
                refs.add((ns, ref[name_key]))
        for container in _pod_containers(pod):
            for env_from in container.get("envFrom", []) or []:
                ref = env_from.get(f"{key}Ref")
                if ref and ref.get("name"):
                    refs.add((ns, ref["name"]))
            for env in container.get("env", []) or []:
                value_from = env.get("valueFrom", {}) or {}
                ref = value_from.get(f"{key}KeyRef")
                if ref and ref.get("name"):
                    refs.add((ns, ref["name"]))
    return refs


def run_scan() -> Dict[str, Any]:
    pods = _get("pods")
    deployments = _get("deployments")
    statefulsets = _get("statefulsets")
    daemonsets = _get("daemonsets")
    services = _get("services")
    endpoints = _get("endpoints")
    pdbs = _get("poddisruptionbudgets")
    netpols = _get("networkpolicies")
    configmaps = _get("configmaps")
    secrets = _get("secrets")
    pvcs = _get("persistentvolumeclaims")
    nodes = _get_cluster("nodes")

    findings: List[Dict[str, Any]] = []
    workloads = [("Deployment", deployments), ("StatefulSet", statefulsets), ("DaemonSet", daemonsets)]
    pdb_selectors = [(_ns(p), (p.get("spec", {}) or {}).get("selector", {}).get("matchLabels", {}) or {}) for p in pdbs]
    namespaces_with_netpol = {_ns(n) for n in netpols}
    endpoint_ready = _endpoint_ready_map(endpoints)

    for pod in pods:
        ns = _ns(pod)
        name = _name(pod)
        spec = pod.get("spec", {}) or {}
        if spec.get("hostNetwork"):
            _add(
                findings,
                "host-network",
                "security",
                "high",
                ns,
                "Pod",
                name,
                "Pod uses hostNetwork.",
                "Disable hostNetwork unless the workload truly needs node networking.",
                "NSA/CISA",
            )
        if spec.get("hostPID") or spec.get("hostIPC"):
            _add(
                findings,
                "host-namespace",
                "security",
                "high",
                ns,
                "Pod",
                name,
                "Pod shares host PID or IPC namespace.",
                "Remove hostPID/hostIPC or isolate the workload.",
                "NSA/CISA",
            )
        if spec.get("automountServiceAccountToken", True):
            _add(
                findings,
                "automount-sa-token",
                "security",
                "low",
                ns,
                "Pod",
                name,
                "Service account token is auto-mounted.",
                "Set automountServiceAccountToken=false for pods that do not call the Kubernetes API.",
                "CIS",
            )
        for vol in spec.get("volumes", []) or []:
            host_path = (vol.get("hostPath") or {}).get("path", "")
            if host_path and any(host_path.startswith(p) for p in _SENSITIVE_HOST_PATHS):
                _add(
                    findings,
                    "sensitive-hostpath",
                    "security",
                    "critical",
                    ns,
                    "Pod",
                    name,
                    f"Pod mounts sensitive host path {host_path}.",
                    "Replace hostPath with PVC/projected volumes or restrict it to a narrow read-only path.",
                    "NSA/CISA",
                    {"path": host_path},
                )
        for container in _pod_containers(pod):
            cname = container.get("name", "")
            sc = container.get("securityContext", {}) or {}
            if sc.get("privileged"):
                _add(
                    findings,
                    "privileged-container",
                    "security",
                    "critical",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} is privileged.",
                    "Run without privileged mode and grant only required capabilities.",
                    "NSA/CISA",
                    {"container": cname},
                )
            if sc.get("allowPrivilegeEscalation") is not False:
                _add(
                    findings,
                    "privilege-escalation",
                    "security",
                    "high",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} does not disable privilege escalation.",
                    "Set allowPrivilegeEscalation=false.",
                    "NSA/CISA",
                    {"container": cname},
                )
            added_caps = set(((sc.get("capabilities") or {}).get("add") or []))
            risky = sorted(added_caps & _DANGEROUS_CAPS)
            if risky:
                _add(
                    findings,
                    "dangerous-capability",
                    "security",
                    "high",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} adds dangerous capabilities: {', '.join(risky)}.",
                    "Drop Linux capabilities by default and add only the minimum required.",
                    "NSA/CISA",
                    {"container": cname, "capabilities": risky},
                )
            if sc.get("runAsNonRoot") is not True:
                _add(
                    findings,
                    "missing-run-as-non-root",
                    "security",
                    "medium",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} does not require non-root execution.",
                    "Set runAsNonRoot=true and a non-zero runAsUser.",
                    "CIS",
                    {"container": cname},
                )
            image = container.get("image", "")
            if image.endswith(":latest") or ":" not in image.split("/")[-1]:
                _add(
                    findings,
                    "mutable-image-tag",
                    "reliability",
                    "medium",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} uses a mutable image tag.",
                    "Pin images to immutable versions or digests.",
                    "CIS",
                    {"container": cname, "image": image},
                )
            resources = container.get("resources", {}) or {}
            requests = resources.get("requests", {}) or {}
            limits = resources.get("limits", {}) or {}
            if "cpu" not in requests:
                _add(
                    findings,
                    "missing-cpu-request",
                    "efficiency",
                    "medium",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} has no CPU request.",
                    "Set CPU requests from observed p95 usage.",
                    "",
                    {"container": cname},
                )
            if "memory" not in requests:
                _add(
                    findings,
                    "missing-memory-request",
                    "efficiency",
                    "medium",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} has no memory request.",
                    "Set memory requests from observed working set plus headroom.",
                    "",
                    {"container": cname},
                )
            if "cpu" not in limits:
                _add(
                    findings,
                    "missing-cpu-limit",
                    "efficiency",
                    "low",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} has no CPU limit.",
                    "Add a CPU limit only when throttling tradeoffs are understood.",
                    "",
                    {"container": cname},
                )
            if "memory" not in limits:
                _add(
                    findings,
                    "missing-memory-limit",
                    "efficiency",
                    "medium",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} has no memory limit.",
                    "Add a memory limit to avoid node-wide pressure from runaway processes.",
                    "",
                    {"container": cname},
                )
            if not container.get("readinessProbe"):
                _add(
                    findings,
                    "missing-readiness-probe",
                    "reliability",
                    "medium",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} has no readiness probe.",
                    "Add a readiness probe so traffic only reaches ready pods.",
                    "",
                    {"container": cname},
                )
            if not container.get("livenessProbe"):
                _add(
                    findings,
                    "missing-liveness-probe",
                    "reliability",
                    "low",
                    ns,
                    "Pod",
                    name,
                    f"Container {cname} has no liveness probe.",
                    "Add a liveness probe for deadlock recovery where safe.",
                    "",
                    {"container": cname},
                )

        for st in (pod.get("status", {}) or {}).get("containerStatuses", []) or []:
            waiting = (st.get("state") or {}).get("waiting") or {}
            reason = waiting.get("reason", "")
            if reason == "CrashLoopBackOff":
                _add(
                    findings,
                    "crashlooping-pod",
                    "reliability",
                    "high",
                    ns,
                    "Pod",
                    name,
                    "Pod has a CrashLoopBackOff container.",
                    "Inspect previous logs and recent events; roll back or fix the failing startup path.",
                    "",
                    {"container": st.get("name", "")},
                )
            if reason in {"ImagePullBackOff", "ErrImagePull"}:
                _add(
                    findings,
                    "image-pull-failure",
                    "reliability",
                    "high",
                    ns,
                    "Pod",
                    name,
                    f"Pod cannot pull an image ({reason}).",
                    "Check image name, registry auth, tag existence, and imagePullSecrets.",
                    "",
                    {"container": st.get("name", "")},
                )

    for kind, rows in workloads:
        for workload in rows:
            ns = _ns(workload)
            name = _name(workload)
            spec = workload.get("spec", {}) or {}
            replicas = int(spec.get("replicas", 1) or 0)
            selector = _selector(workload)
            if kind in {"Deployment", "StatefulSet"} and replicas == 1:
                _add(
                    findings,
                    "single-replica-workload",
                    "reliability",
                    "medium",
                    ns,
                    kind,
                    name,
                    "Workload has a single replica.",
                    "Use at least two replicas for production services or document why singleton is required.",
                    "",
                )
            if kind in {"Deployment", "StatefulSet"} and not any(
                pns == ns and _matches(psel, selector) for pns, psel in pdb_selectors
            ):
                _add(
                    findings,
                    "missing-pdb",
                    "reliability",
                    "medium",
                    ns,
                    kind,
                    name,
                    "Workload has no matching PodDisruptionBudget.",
                    "Add a PDB to preserve availability during voluntary disruptions.",
                    "",
                )
            tmpl_spec = _workload_template(workload).get("spec", {}) or {}
            if kind in {"Deployment", "StatefulSet"} and not tmpl_spec.get("topologySpreadConstraints"):
                _add(
                    findings,
                    "missing-topology-spread",
                    "reliability",
                    "low",
                    ns,
                    kind,
                    name,
                    "Workload has no topology spread constraints.",
                    "Add topologySpreadConstraints or pod anti-affinity for zone/node resilience.",
                    "",
                )

    for svc in services:
        ns = _ns(svc)
        name = _name(svc)
        spec = svc.get("spec", {}) or {}
        if spec.get("type") == "ExternalName":
            continue
        if spec.get("selector") and not endpoint_ready.get((ns, name), False):
            _add(
                findings,
                "service-without-endpoints",
                "reliability",
                "high",
                ns,
                "Service",
                name,
                "Service has no ready endpoints.",
                "Check selectors, pod readiness, and target ports.",
                "",
            )

    for pvc in pvcs:
        phase = ((pvc.get("status", {}) or {}).get("phase") or "").lower()
        if phase and phase != "bound":
            _add(
                findings,
                "unbound-pvc",
                "reliability",
                "high",
                _ns(pvc),
                "PersistentVolumeClaim",
                _name(pvc),
                f"PVC is {phase}.",
                "Check StorageClass, capacity, access mode, and provisioner events.",
                "",
            )

    for node in nodes:
        for cond in (node.get("status", {}) or {}).get("conditions", []) or []:
            ctype = cond.get("type", "")
            cstatus = cond.get("status", "")
            if ctype == "Ready" and cstatus != "True":
                _add(
                    findings,
                    "node-not-ready",
                    "reliability",
                    "critical",
                    "",
                    "Node",
                    _name(node),
                    "Node is not Ready.",
                    "Inspect kubelet, runtime, network, and node pressure conditions.",
                    "",
                )
            if ctype.endswith("Pressure") and cstatus == "True":
                _add(
                    findings,
                    "node-pressure",
                    "reliability",
                    "high",
                    "",
                    "Node",
                    _name(node),
                    f"Node reports {ctype}.",
                    "Reduce pressure, evict noisy workloads, or add capacity.",
                    "",
                )

    for cm in configmaps:
        data = cm.get("data", {}) or {}
        keys = [k for k in data if _SECRETISH.search(k)]
        if keys:
            _add(
                findings,
                "secret-like-configmap-data",
                "security",
                "high",
                _ns(cm),
                "ConfigMap",
                _name(cm),
                "ConfigMap has keys that look secret-like.",
                "Move sensitive values to Secret or an external secret manager.",
                "CIS",
                {"keys": keys[:10]},
            )

    referenced_cms = _referenced_config(False, pods)
    referenced_secrets = _referenced_config(True, pods)
    for cm in configmaps:
        if _ns(cm) not in _IGNORED_NS and (_ns(cm), _name(cm)) not in referenced_cms:
            _add(
                findings,
                "orphan-configmap",
                "efficiency",
                "low",
                _ns(cm),
                "ConfigMap",
                _name(cm),
                "ConfigMap is not referenced by current pod specs.",
                "Confirm it is unused, then delete or move it into Git cleanup.",
                "",
            )
    for secret in secrets:
        if secret.get("type") == "kubernetes.io/service-account-token":
            continue
        if _ns(secret) not in _IGNORED_NS and (_ns(secret), _name(secret)) not in referenced_secrets:
            _add(
                findings,
                "orphan-secret",
                "efficiency",
                "low",
                _ns(secret),
                "Secret",
                _name(secret),
                "Secret is not referenced by current pod specs.",
                "Confirm it is unused before deleting; check controllers that reference secrets dynamically.",
                "",
            )

    for ns in {_ns(p) for p in pods if _ns(p) and _ns(p) not in _IGNORED_NS}:
        if ns not in namespaces_with_netpol:
            _add(
                findings,
                "namespace-without-networkpolicy",
                "security",
                "medium",
                ns,
                "Namespace",
                ns,
                "Namespace has pods but no NetworkPolicy.",
                "Add default-deny and explicit allow policies for namespace traffic.",
                "NSA/CISA",
            )

    report = _build_report(findings)
    with _lock:
        global _last_report
        _last_report = report
    return report


def _endpoint_ready_map(endpoints: List[Dict[str, Any]]) -> Dict[Tuple[str, str], bool]:
    result: Dict[Tuple[str, str], bool] = {}
    for ep in endpoints:
        ready = False
        for subset in ep.get("subsets") or []:
            if subset.get("addresses"):
                ready = True
                break
        result[(_ns(ep), _name(ep))] = ready
    return result


def _build_report(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    findings.sort(key=lambda f: (-_severity_weight(f["severity"]), f["category"], f["namespace"], f["kind"], f["name"]))
    by_severity: Dict[str, int] = {}
    by_category: Dict[str, int] = {}
    by_namespace: Dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
        by_category[finding["category"]] = by_category.get(finding["category"], 0) + 1
        if finding["namespace"]:
            by_namespace[finding["namespace"]] = by_namespace.get(finding["namespace"], 0) + 1

    score = max(
        0,
        100
        - by_severity.get("critical", 0) * 10
        - by_severity.get("high", 0) * 5
        - by_severity.get("medium", 0) * 2
        - by_severity.get("low", 0),
    )
    return {
        "scanned": True,
        "ts": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_category": by_category,
        "by_namespace": sorted(
            [{"namespace": ns, "findings": count} for ns, count in by_namespace.items()],
            key=lambda row: (-row["findings"], row["namespace"]),
        ),
        "checks": sorted({f["check_id"] for f in findings}),
        "findings": findings,
    }


def get_last_report() -> Optional[Dict[str, Any]]:
    with _lock:
        return _last_report


def get_summary() -> Dict[str, Any]:
    report = get_last_report()
    if not report:
        return {"scanned": False, "total_findings": 0, "score": None}
    return {
        "scanned": True,
        "ts": report.get("ts"),
        "score": report.get("score"),
        "total_findings": report.get("total_findings", 0),
        "by_severity": report.get("by_severity", {}),
        "by_category": report.get("by_category", {}),
        "checks": report.get("checks", []),
    }
