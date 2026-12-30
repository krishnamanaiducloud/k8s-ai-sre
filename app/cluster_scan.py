import time
import json
import re
import concurrent.futures
from kubectl_tool import run as _base_run

# Patterns that reliably indicate a transient kubectl/API failure.
# Deliberately narrow — "error" and "failed" alone appear in legitimate
# pod status / event output and must NOT trigger a retry.
_TRANSIENT_ERRORS = (
    "connection refused",
    "context deadline exceeded",
    "unable to connect to the server",
    "the server is currently unable",
    "i/o timeout",
    "net/http: request canceled",
    "transport is closing",
    "dial tcp",
    "etcdserver: request timed out",
    "service unavailable",
)


def run(cmd: str, retries: int = 2, timeout: int = 20) -> str:
    """
    Reliable kubectl wrapper:
    - Enforces a per-command timeout (default 20 s) so no single call
      can block the entire scan.
    - Retries up to `retries` times on transient API/network errors.
    - Uses _base_run so WSL-on-Windows routing is fully preserved.
    """
    result = _base_run(cmd, timeout=timeout)

    # kubectl_tool.run() prefixes failures with "COMMAND:" — use that as the
    # error signal instead of fragile keyword matching on stdout content.
    if "COMMAND:" not in result:
        return result  # success on first try

    err_lower = result.lower()
    if not any(pat in err_lower for pat in _TRANSIENT_ERRORS):
        return result  # permanent error (e.g. NotFound, Forbidden) — don't retry

    for attempt in range(retries):
        time.sleep(1 + attempt)  # 1 s, then 2 s
        result = _base_run(cmd, timeout=timeout)
        if "COMMAND:" not in result:
            return result  # recovered
        err_lower = result.lower()
        if not any(pat in err_lower for pat in _TRANSIENT_ERRORS):
            break  # different error type — stop retrying

    return result  # return final result after all retries


def _par(tasks: dict, default_timeout: int = 20, retries: int = 1) -> dict:
    """Run multiple kubectl commands concurrently.

    tasks: {key: cmd_string}  or  {key: (cmd_string, timeout_int)}
    Returns {key: output_string}
    """
    if not tasks:
        return {}
    items = []
    for key, val in tasks.items():
        if isinstance(val, tuple):
            cmd, timeout = val
        else:
            cmd, timeout = val, default_timeout
        items.append((key, cmd, timeout))
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(items), 32)) as pool:
        fmap = {pool.submit(run, cmd, retries, timeout): key for key, cmd, timeout in items}
        for fut in concurrent.futures.as_completed(fmap):
            key = fmap[fut]
            try:
                results[key] = fut.result()
            except Exception:
                results[key] = ""
    return results


FAILING_PODS_FILTER = r"""kubectl get pods -A --no-headers | awk '{status=$4; ready=$3; restarts=$5; split(ready,r,"/"); if (status ~ /CrashLoopBackOff|ImagePullBackOff|ErrImagePull|Error|OOMKilled|Pending|ContainerCreating|CreateContainerConfigError|RunContainerError/ || (r[1] != r[2] && status != "Completed" && status != "Succeeded") || (restarts+0 > 10)) print}' | sort -u | head -500""".strip()

FAILING_POD_KEYS = r"""kubectl get pods -A --no-headers | awk '{status=$4; ready=$3; restarts=$5; split(ready,r,"/"); if (status ~ /CrashLoopBackOff|ImagePullBackOff|ErrImagePull|Error|OOMKilled|Pending|ContainerCreating|CreateContainerConfigError|RunContainerError/ || (r[1] != r[2] && status != "Completed" && status != "Succeeded") || (restarts+0 > 10)) print $1":"$2}' | sort -u | head -100""".strip()

# Large-cluster optimization: use server-side filtering to avoid scanning all pods.
# --field-selector reduces API response size from 259K pods to only non-Running/non-Succeeded.
FAILING_PODS_FAST = r"""(
  kubectl get pods -A --no-headers --field-selector=status.phase=Pending 2>/dev/null;
  kubectl get pods -A --no-headers --field-selector=status.phase=Failed 2>/dev/null;
  kubectl get pods -A --no-headers --field-selector=status.phase=Unknown 2>/dev/null;
  kubectl get pods -A --no-headers --field-selector=status.phase=Running 2>/dev/null | awk '{ready=$3; restarts=$5; split(ready,r,"/"); if (r[1] != r[2] || restarts+0 > 10) print}'
) | sort -u | head -500""".strip()

# Namespace-level aggregation: shows failing pod counts per namespace for large-cluster summaries
FAILING_NS_SUMMARY = r"""kubectl get pods -A --no-headers | awk '{status=$4; ready=$3; restarts=$5; split(ready,r,"/"); if (status ~ /CrashLoopBackOff|ImagePullBackOff|ErrImagePull|Error|OOMKilled|Pending|ContainerCreating|CreateContainerConfigError|RunContainerError/ || (r[1] != r[2] && status != "Completed" && status != "Succeeded") || (restarts+0 > 10)) print $1, $4}' | sort | uniq -c | sort -rn | head -50""".strip()

# Total pod count for choosing scan strategy
POD_COUNT_CMD = "kubectl get pods -A --no-headers 2>/dev/null | wc -l"


# =========================================================
# QUICK CLUSTER SCAN (KEEP LIGHTWEIGHT)
# =========================================================


def scan_quick_cluster():
    # Probe pod count to select scan strategy
    pod_count_str = run(POD_COUNT_CMD, retries=1, timeout=15).strip()
    try:
        pod_count = int(pod_count_str)
    except (ValueError, TypeError):
        pod_count = 0

    # Large cluster (>5000 pods): use server-side filtering to avoid full pod list scan
    failing_cmd = FAILING_PODS_FAST if pod_count > 5000 else FAILING_PODS_FILTER

    tasks = {
        "cluster_info": "kubectl cluster-info",
        "nodes": "kubectl get nodes -o wide",
        "node_usage": ("kubectl top nodes 2>/dev/null || true", 10),
        "failing_pods": (failing_cmd, 30),
        "recent_events": "kubectl get events -A --sort-by=.metadata.creationTimestamp | tail -100",
        "ai_namespace_resources": ("kubectl get all -n ai 2>/dev/null || true", 10),
        "default_namespace_resources": ("kubectl get all -n default 2>/dev/null || true", 10),
    }
    # For large clusters, also get namespace-level aggregation for the summary
    if pod_count > 5000:
        tasks["failing_ns_summary"] = (FAILING_NS_SUMMARY, 30)
        tasks["pod_count"] = f"echo {pod_count}"

    return _par(tasks)


# =========================================================
# NODE SCAN (ADVANCED STORAGE / EVICTION SIGNALS)
# =========================================================


def scan_nodes():
    return _par(
        {
            "nodes": "kubectl get nodes -o wide",
            "node_describe": "kubectl describe nodes",
            "node_usage": ("kubectl top nodes 2>/dev/null || true", 10),
            "system_pods": "kubectl get pods -n kube-system -o wide",
            "recent_events": "kubectl get events -A --sort-by=.metadata.creationTimestamp | tail -100",
            "failing_pods": FAILING_PODS_FILTER,
            "nodes_json": "kubectl get nodes -o json",
            "node_conditions": "kubectl describe nodes | grep -A8 Conditions",
            "node_allocatable": (
                'kubectl get nodes -o jsonpath=\'{range .items[*]}{.metadata.name}{" allocatable="}{.status.allocatable.ephemeral-storage}{" capacity="}{.status.capacity.ephemeral-storage}{" taints="}{.spec.taints}{"\\n"}{end}\'',
                15,
            ),
            "node_filesystem": ("df -h || echo 'no access'", 8),
            "inode_usage": ("df -ih || echo 'no access'", 8),
            "pod_distribution": ("kubectl get pods -A -o wide --no-headers | awk '{print $8}' | sort | uniq -c", 15),
            "pods_by_node": ("kubectl get pods -A -o wide --no-headers | awk '{print $1, $2, $4, $8}'", 15),
            "pods_json": "kubectl get pods -A -o json",
            "pods_with_emptydir": (
                'kubectl get pods -A -o jsonpath=\'{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" emptyDir="}{.spec.volumes[*].emptyDir}{"\\n"}{end}\' | grep -v \'<no value>\' || true',
                15,
            ),
            "pods_with_pvc_claims": (
                'kubectl get pods -A -o jsonpath=\'{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" pvc="}{.spec.volumes[*].persistentVolumeClaim.claimName}{"\\n"}{end}\' | grep -v \'<no value>\' || true',
                15,
            ),
            "pods_ephemeral_limits": (
                'kubectl get pods -A -o jsonpath=\'{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" requests="}{.spec.containers[*].resources.requests.ephemeral-storage}{" limits="}{.spec.containers[*].resources.limits.ephemeral-storage}{"\\n"}{end}\'',
                15,
            ),
            "pods_without_limits": (
                'kubectl get pods -A -o jsonpath=\'{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" limits="}{.spec.containers[*].resources.limits}{"\\n"}{end}\' | grep -i \'<no value>\' || true',
                15,
            ),
            "pod_storage_usage": ("kubectl top pods -A --containers 2>/dev/null || true", 10),
            "pvcs": "kubectl get pvc -A -o wide",
            "pvcs_json": "kubectl get pvc -A -o json",
            "pvc_describe": "kubectl describe pvc -A",
            "pvs": "kubectl get pv -o wide",
            "pvs_json": "kubectl get pv -o json",
            "pv_describe": "kubectl describe pv",
            "storage_classes": "kubectl get storageclass",
            "storage_classes_yaml": ("kubectl get storageclass -o yaml", 10),
            "default_storage_class": (
                r"kubectl get storageclass -o jsonpath='{range .items[*]}{.metadata.name}{\" default=\"}{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}{\"\n\"}{end}'",
                10,
            ),
            "volume_attachments": ("kubectl get volumeattachments 2>/dev/null || true", 8),
            "volume_attachments_yaml": ("kubectl get volumeattachments -o yaml 2>/dev/null || true", 8),
            "csi_drivers": ("kubectl get csidrivers 2>/dev/null || true", 8),
            "csi_nodes": ("kubectl get csinodes 2>/dev/null || true", 8),
            "evictions": ("kubectl get events -A | grep -i Evicted || true", 8),
            "mount_failures": ("kubectl get events -A | grep -i 'FailedMount\\|Unable to attach or mount' || true", 8),
            "pvc_warning_events": (
                "kubectl get events -A --field-selector type=Warning | grep -i 'persistentvolumeclaim\\|failedbinding\\|provisioning\\|attach\\|mount\\|evict\\|ephemeral-storage' || true",
                8,
            ),
            "warning_events": ("kubectl get events -A --field-selector type=Warning | tail -100", 15),
            "pending_pod_events": (
                "kubectl get events -A --field-selector type=Warning | grep -i 'FailedScheduling\\|didn.t have free ports\\|unbound immediate PersistentVolumeClaims\\|node(s) had volume node affinity conflict' || true",
                8,
            ),
        }
    )


# =========================================================
# FULL CLUSTER SCAN (ADVANCED STORAGE LAYER)
# =========================================================


def scan_cluster():
    """Collect comprehensive cluster diagnostics — all commands run in parallel."""

    # ── Probe pod count for scan strategy selection ───────────────────────────
    pod_count_str = run(POD_COUNT_CMD, retries=1, timeout=15).strip()
    try:
        pod_count = int(pod_count_str)
    except (ValueError, TypeError):
        pod_count = 0

    # Large cluster (>5000 pods): use server-side filtering + skip full pod list
    use_fast = pod_count > 5000
    failing_cmd = FAILING_PODS_FAST if use_fast else FAILING_PODS_FILTER

    # ── Phase 1: fire ALL independent kubectl commands simultaneously ──────────
    # Core commands (20 s timeout) + optional/supplemental (8 s timeout)
    base_tasks = {
        # Core data — skip full all_pods on large clusters (too expensive)
        "raw_failing_pods": (failing_cmd, 30),
        "raw_nodes": "kubectl get nodes -o json",
        "raw_pvcs": "kubectl get pvc -A -o json",
        "raw_deployments": "kubectl get deployments -A -o json",
        "raw_evictions": ("kubectl get events -A -o json || true", 15),
        "cluster_info": "kubectl cluster-info",
        "nodes": "kubectl get nodes -o wide",
        "node_usage": ("kubectl top nodes 2>/dev/null || true", 10),
        # Workloads
        "deployments": "kubectl get deployments -A -o wide",
        "replicasets": "kubectl get replicasets -A -o wide",
        "statefulsets": "kubectl get statefulsets -A -o wide",
        "daemonsets": "kubectl get daemonsets -A -o wide",
        # Storage
        "pvcs": "kubectl get pvc -A -o wide",
        "pvs": ("kubectl get pv -o wide", 15),
        "storage_classes": ("kubectl get storageclass -o wide", 8),
        "csi_drivers": ("kubectl get csidrivers -o wide 2>/dev/null || echo 'not available'", 8),
        # Network
        "services": "kubectl get services -A -o wide",
        "endpoints": "kubectl get endpoints -A -o wide",
        "ingress": ("kubectl get ingress -A -o wide 2>/dev/null || echo 'ingress not available'", 8),
        "network_policies": ("kubectl get networkpolicies -A -o wide 2>/dev/null || echo 'not available'", 8),
        # System pods
        "kube_system_pods": "kubectl get pods -n kube-system -o wide",
        "monitoring_pods": ("kubectl get pods -n monitoring -o wide 2>/dev/null || echo 'not available'", 8),
        "cert_manager_pods": ("kubectl get pods -n cert-manager -o wide 2>/dev/null || true", 8),
        # Events
        "recent_events": "kubectl get events -A --sort-by=.metadata.creationTimestamp | uniq | tail -200",
        "warning_events": ("kubectl get events -A --field-selector type=Warning | tail -100", 15),
        "evictions": ("kubectl get events -A | grep -i Evicted || true", 8),
        "mount_failures": ("kubectl get events -A | grep -i 'FailedMount\\|Unable to attach or mount' || true", 8),
        "pvc_warning_events": (
            "kubectl get events -A --field-selector type=Warning | grep -i 'persistentvolumeclaim\\|failedbinding\\|provisioning\\|attach\\|mount\\|evict\\|ephemeral-storage' || true",
            8,
        ),
        "pending_pod_events": (
            "kubectl get events -A --field-selector type=Warning | grep -i 'FailedScheduling\\|unbound immediate PersistentVolumeClaims\\|node(s) had volume node affinity conflict' || true",
            8,
        ),
        # Change detection
        "recent_deployments": (
            "kubectl get deployments -A -o custom-columns=NAME:.metadata.name,NAMESPACE:.metadata.namespace,CREATED:.metadata.creationTimestamp --sort-by=.metadata.creationTimestamp | tail -10",
            15,
        ),
        "recent_image_changes": (
            'kubectl get pods -A -o jsonpath=\'{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.containers[*].image}{" "}{.metadata.creationTimestamp}{"\\n"}{end}\' | sort -k4 | tail -20',
            15,
        ),
        # DNS (optional, short timeout)
        "coredns_pods": ("kubectl get pods -n kube-system -l k8s-app=kube-dns -o wide 2>/dev/null || true", 8),
        "coredns_logs": (
            "kubectl logs -n kube-system -l k8s-app=kube-dns --tail=50 2>/dev/null || kubectl logs -n kube-system -l k8s-app=coredns --tail=50 2>/dev/null || true",
            8,
        ),
        "dns_service": (
            "kubectl get service -n kube-system kube-dns -o wide 2>/dev/null || kubectl get service -n kube-system coredns -o wide 2>/dev/null || true",
            8,
        ),
        "dns_configmap": ("kubectl get configmap -n kube-system coredns -o yaml 2>/dev/null || true", 8),
        # Istio (optional, short timeout)
        "istio_pods": ("kubectl get pods -n istio-system -o wide 2>/dev/null || true", 8),
        "virtualservices": ("kubectl get virtualservices -A -o yaml 2>/dev/null || true", 8),
        "destinationrules": ("kubectl get destinationrules -A -o yaml 2>/dev/null || true", 8),
        "gateways": ("kubectl get gateways -A -o yaml 2>/dev/null || true", 8),
        "serviceentries": ("kubectl get serviceentries -A -o yaml 2>/dev/null || true", 8),
        "peerauthentications": ("kubectl get peerauthentications -A -o wide 2>/dev/null || true", 8),
        "authorizationpolicies": ("kubectl get authorizationpolicies -A -o wide 2>/dev/null || true", 8),
        # TLS / cert-manager (optional)
        "cert_manager_certs": ("kubectl get certificates -A -o wide 2>/dev/null || true", 8),
        "cert_manager_issuers": ("kubectl get issuers,clusterissuers -A -o wide 2>/dev/null || true", 8),
        "cert_manager_orders": ("kubectl get orders -A -o wide 2>/dev/null || true", 8),
        "tls_secrets": ("kubectl get secrets -A --field-selector type=kubernetes.io/tls 2>/dev/null || true", 8),
        # GitOps tool auto-detection (ArgoCD, Flux, Helm) — short timeout so missing CRDs don't block
        "argocd_apps": ("kubectl get applications.argoproj.io -A -o wide 2>/dev/null || echo ''", 5),
        "flux_kustomizations": (
            "kubectl get kustomizations.kustomize.toolkit.fluxcd.io -A -o wide 2>/dev/null || echo ''",
            5,
        ),
        "flux_helmreleases": ("kubectl get helmreleases.helm.toolkit.fluxcd.io -A -o wide 2>/dev/null || echo ''", 5),
        "helm_releases": ("helm list -A --output table 2>/dev/null || echo ''", 5),
    }

    # Only fetch full pod list on small clusters — too expensive at scale
    if not use_fast:
        base_tasks["all_pods"] = "kubectl get pods -A -o wide"
    else:
        base_tasks["failing_ns_summary"] = (FAILING_NS_SUMMARY, 30)
        base_tasks["pod_count"] = f"echo {pod_count}"

    p = _par(base_tasks)

    # ── In-process parsing (fast) ──────────────────────────────────────────────
    structured_failing_pods = parse_failing_pods(p["raw_failing_pods"])
    node_issues = detect_node_issues(p["raw_nodes"])
    pvc_issues = detect_pvc_issues(p["raw_pvcs"])
    eviction_data = parse_evictions(p["raw_evictions"])
    deployment_status = parse_deployment_status(p["raw_deployments"])

    failing_pod_keys = "\n".join(f"{pod['namespace']}:{pod['pod']}" for pod in structured_failing_pods)

    # ── Phase 2: per-pod analysis — one parallel task per (pod × command type) ──
    # This gives ~10s wall time regardless of pod count (vs N×10s with loops).
    if structured_failing_pods:
        pod_tasks: dict = {}
        # Priority-sort: CRITICAL first, then HIGH, then by restart count descending
        _SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_pods = sorted(
            structured_failing_pods, key=lambda x: (_SEV_ORDER.get(x.get("severity", "LOW"), 3), -x.get("restarts", 0))
        )
        for fp in sorted_pods[:25]:  # cap at 25 pods (up from 10) for better RCA coverage
            ns = fp.get("namespace", "unknown")
            pod = fp.get("pod", "unknown")
            key = f"{ns}__{pod}"  # safe dict key

            pod_tasks[f"__desc__{key}"] = (
                f"kubectl describe pod {pod} -n {ns} 2>/dev/null || echo 'Failed: {ns}/{pod}'",
                12,
            )
            pod_tasks[f"__logs__{key}"] = (
                f"kubectl logs {pod} -n {ns} --tail=100 2>/dev/null || echo 'No logs: {ns}/{pod}'",
                12,
            )
            pod_tasks[f"__prev__{key}"] = (
                f"kubectl logs {pod} -n {ns} -p --tail=50 2>/dev/null || echo 'No previous logs: {ns}/{pod}'",
                12,
            )
            pod_tasks[f"__evts__{key}"] = (
                f"kubectl get events -n {ns} --field-selector involvedObject.name={pod} "
                f"--sort-by=.metadata.creationTimestamp 2>/dev/null || echo 'No events: {ns}/{pod}'",
                12,
            )
            pod_tasks[f"__rout__{key}"] = (
                f"""rs=$(kubectl get pod {pod} -n {ns} -o jsonpath='{{{{.metadata.ownerReferences[?(@.kind=="ReplicaSet")].name}}}}' 2>/dev/null || true)
[ -z "$rs" ] && exit 0
deploy=$(kubectl get rs "$rs" -n {ns} -o jsonpath='{{{{.metadata.ownerReferences[?(@.kind=="Deployment")].name}}}}' 2>/dev/null || true)
[ -z "$deploy" ] && exit 0
echo "===== ROLLOUT HISTORY: {ns}/$deploy ====="
kubectl rollout history deployment/"$deploy" -n {ns} 2>/dev/null || true
latest=$(kubectl rollout history deployment/"$deploy" -n {ns} 2>/dev/null | awk 'NR>2 && /^[0-9]/{{last=$1}} END{{print last+0}}' || echo 0)
prev=$((latest-1))
[ "$prev" -gt 0 ] && kubectl rollout history deployment/"$deploy" -n {ns} --revision="$prev" 2>/dev/null | grep -E "Image:" || true
[ "$prev" -gt 0 ] && echo "ROLLBACK_CMD: kubectl rollout undo deployment/$deploy -n {ns}" """,
                15,
            )

        raw = _par(pod_tasks, default_timeout=12, retries=0)

        # Aggregate per-type across all pods, preserving section headers
        describes_parts, logs_parts, prev_parts, evts_parts, rout_parts = [], [], [], [], []
        for fp in sorted_pods[:25]:
            ns = fp.get("namespace", "unknown")
            pod = fp.get("pod", "unknown")
            key = f"{ns}__{pod}"
            header_d = f"===== DESCRIBE POD: {ns}/{pod} ====="
            header_l = f"===== LOGS: {ns}/{pod} ====="
            header_p = f"===== PREVIOUS LOGS: {ns}/{pod} ====="
            header_e = f"===== EVENTS POD: {ns}/{pod} ====="
            describes_parts.append(f"{header_d}\n{raw.get(f'__desc__{key}', '')}")
            logs_parts.append(f"{header_l}\n{raw.get(f'__logs__{key}', '')}")
            prev_parts.append(f"{header_p}\n{raw.get(f'__prev__{key}', '')}")
            evts_parts.append(f"{header_e}\n{raw.get(f'__evts__{key}', '')}")
            rout_parts.append(raw.get(f"__rout__{key}", ""))

        failing_analysis = {
            "failing_pod_keys": failing_pod_keys,
            "pod_describes": "\n\n".join(describes_parts),
            "pod_logs": "\n\n".join(logs_parts),
            "pod_previous_logs": "\n\n".join(prev_parts),
            "pod_events": "\n\n".join(evts_parts),
            "rollout_history": "\n\n".join(p for p in rout_parts if p.strip()),
        }
    else:
        failing_analysis = {
            "failing_pod_keys": "",
            "pod_describes": "",
            "pod_logs": "",
            "pod_previous_logs": "",
            "pod_events": "",
            "rollout_history": "",
        }

    # ── Assemble result (same structure as before) ─────────────────────────────
    result = {
        "cluster_info": p.get("cluster_info", ""),
        "nodes": p.get("nodes", ""),
        "node_usage": p.get("node_usage", ""),
        "workloads": {
            "all_pods": p.get("all_pods", ""),
            "failing_pods_raw": p.get("raw_failing_pods", ""),
            "failing_pods_structured": structured_failing_pods,
            "deployments": p.get("deployments", ""),
            "replicasets": p.get("replicasets", ""),
            "statefulsets": p.get("statefulsets", ""),
            "daemonsets": p.get("daemonsets", ""),
        },
        "failing_analysis": failing_analysis,
        "storage": {
            "pvcs": p.get("pvcs", ""),
            "pvcs_json": p.get("raw_pvcs", ""),
            "pvc_issues": pvc_issues,
            "pvs": p.get("pvs", ""),
            "storage_classes": p.get("storage_classes", ""),
            "csi_drivers": p.get("csi_drivers", ""),
        },
        "nodes_structured": {
            "nodes_json": p.get("raw_nodes", ""),
            "node_issues": node_issues,
        },
        "network": {
            "services": p.get("services", ""),
            "endpoints": p.get("endpoints", ""),
            "ingress": p.get("ingress", ""),
            "network_policies": p.get("network_policies", ""),
        },
        "dns": {
            "coredns_pods": p.get("coredns_pods", ""),
            "coredns_logs": p.get("coredns_logs", ""),
            "dns_service": p.get("dns_service", ""),
            "dns_configmap": p.get("dns_configmap", ""),
        },
        "istio": {
            "istio_pods": p.get("istio_pods", ""),
            "virtualservices": p.get("virtualservices", ""),
            "destinationrules": p.get("destinationrules", ""),
            "gateways": p.get("gateways", ""),
            "serviceentries": p.get("serviceentries", ""),
            "peerauthentications": p.get("peerauthentications", ""),
            "authorizationpolicies": p.get("authorizationpolicies", ""),
        },
        "tls_certificates": {
            "tls_secrets": p.get("tls_secrets", ""),
            "cert_manager_certificates": p.get("cert_manager_certs", ""),
            "cert_manager_issuers": p.get("cert_manager_issuers", ""),
            "cert_manager_orders": p.get("cert_manager_orders", ""),
        },
        "deployments_structured": deployment_status,
        "system": {
            "kube_system_pods": p.get("kube_system_pods", ""),
            "monitoring_pods": p.get("monitoring_pods", ""),
            "cert_manager_pods": p.get("cert_manager_pods", ""),
        },
        "recent_events": p.get("recent_events", ""),
        "evictions": p.get("evictions", ""),
        "mount_failures": p.get("mount_failures", ""),
        "warning_events": p.get("warning_events", ""),
        "pvc_warning_events": p.get("pvc_warning_events", ""),
        "pending_pod_events": p.get("pending_pod_events", ""),
        "change_detection": {
            "recent_deployments": p.get("recent_deployments", ""),
            "recent_image_changes": p.get("recent_image_changes", ""),
            "deployment_correlation": bool(deployment_status["failed_rollouts"] > 0 and structured_failing_pods),
        },
        "evidence": {
            "node_issues": node_issues,
            "pvc_issues": pvc_issues,
            "failing_pods": structured_failing_pods[:20],
            "evictions": eviction_data["evictions"][:10],
            "deployment_failures": deployment_status["failed_rollouts"],
            "recent_deployments": p.get("recent_deployments", ""),
            "recent_image_changes": p.get("recent_image_changes", ""),
        },
    }

    # Primary RCA selection (deterministic decision engine)
    # Compute RCA once to avoid double computation
    primary_rca = select_primary_rca(
        structured_failing_pods,
        node_issues,
        pvc_issues,
        eviction_data["evictions_detected"],
        deployment_status["failed_rollouts"],
    )

    # Count signals for smarter confidence scoring
    critical_pods_count = len([fp for fp in structured_failing_pods if fp.get("severity") == "CRITICAL"])

    confidence = compute_confidence(
        primary_rca,
        node_issues_count=len(node_issues),
        evictions_count=eviction_data["eviction_count"],
        critical_pods_count=critical_pods_count,
    )

    # Add RCA results to the return dictionary
    result["primary_rca"] = primary_rca
    result["rca_confidence"] = confidence
    result["correlations"] = {
        "node_pressure_causing_pod_failure": correlate_node_pod(node_issues, structured_failing_pods),
        "storage_issue_causing_pending": bool(
            pvc_issues and any(fp["status"] == "Pending" for fp in structured_failing_pods)
        ),
        "evictions_correlating_with_pressure": bool(eviction_data["evictions_detected"] and node_issues),
        "deployment_failures_correlating_with_pod_issues": bool(
            deployment_status["failed_rollouts"] > 0 and structured_failing_pods
        ),
    }

    # Large-cluster metadata for LLM summary context
    if use_fast:
        result["large_cluster"] = {
            "pod_count": pod_count,
            "failing_ns_summary": p.get("failing_ns_summary", ""),
        }

    # GitOps tool state (auto-detected via kubectl CRDs + Helm CLI)
    _argo_raw = p.get("argocd_apps", "")
    _flux_kust = p.get("flux_kustomizations", "")
    _flux_helm = p.get("flux_helmreleases", "")
    _helm_raw = p.get("helm_releases", "")

    result["gitops"] = {
        "argocd_detected": bool(
            _argo_raw.strip() and "error" not in _argo_raw.lower() and "no resources" not in _argo_raw.lower()
        ),
        "argocd_apps_raw": _argo_raw if _argo_raw.strip() and "error" not in _argo_raw.lower() else "",
        "flux_detected": bool(
            (_flux_kust.strip() and "error" not in _flux_kust.lower() and "no resources" not in _flux_kust.lower())
            or (_flux_helm.strip() and "error" not in _flux_helm.lower() and "no resources" not in _flux_helm.lower())
        ),
        "flux_kustomizations_raw": _flux_kust if _flux_kust.strip() and "error" not in _flux_kust.lower() else "",
        "flux_helmreleases_raw": _flux_helm if _flux_helm.strip() and "error" not in _flux_helm.lower() else "",
        "helm_detected": bool(_helm_raw.strip() and "error" not in _helm_raw.lower()),
        "helm_releases_raw": _helm_raw if _helm_raw.strip() and "error" not in _helm_raw.lower() else "",
    }

    # Add evidence for LLM accuracy
    result["evidence"] = {
        "node_issues": node_issues,
        "pvc_issues": pvc_issues,
        "failing_pods": structured_failing_pods[:20],
        "evictions": eviction_data["evictions"][:10],
        "deployment_failures": deployment_status["failed_rollouts"],
        "recent_deployments": p.get("recent_deployments", ""),
        "recent_image_changes": p.get("recent_image_changes", ""),
    }

    return result


# =========================================================
# STRUCTURED PARSING LAYER - Convert raw text to structured data
# =========================================================


def classify_severity(pod_status: str, restarts: int = 0) -> str:
    """Classify pod failure severity for RCA prioritization."""
    if pod_status in ["OOMKilled", "Error", "RunContainerError"]:
        return "CRITICAL"
    if pod_status in ["CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull"]:
        return "HIGH"
    if pod_status in ["Pending", "ContainerCreating", "PodInitializing"]:
        return "MEDIUM"
    if restarts > 10:
        return "HIGH"
    if restarts > 5:
        return "MEDIUM"
    return "LOW"


def parse_failing_pods(raw: str) -> list:
    """Parse raw kubectl output into structured pod data with severity."""
    results = []

    for line in raw.splitlines():
        if not line.strip():
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        namespace = parts[0]
        pod = parts[1]
        ready = parts[2]
        status = parts[3]
        restarts = parts[4]
        age = parts[5] if len(parts) > 5 else ""

        restart_count = int(restarts) if restarts.isdigit() else 0
        severity = classify_severity(status, restart_count)
        node = parts[6] if len(parts) > 6 else None  # Node column in kubectl output (corrected from 7 to 6)

        results.append(
            {
                "namespace": namespace,
                "pod": pod,
                "status": status,
                "ready": ready,
                "restarts": restart_count,
                "age": age,
                "severity": severity,
                "node": node,
            }
        )

    return results


def detect_node_issues(nodes_json_str: str) -> list:
    """Detect node pressure conditions from JSON output."""
    # Safety check for kubectl failures
    if nodes_json_str.startswith("COMMAND:") or not nodes_json_str.strip():
        return []

    try:
        data = json.loads(nodes_json_str)
    except json.JSONDecodeError:
        return []

    issues = []

    for node in data.get("items", []):
        name = node["metadata"]["name"]
        for condition in node.get("status", {}).get("conditions", []):
            if condition.get("status") == "True" and condition.get("type") in [
                "DiskPressure",
                "MemoryPressure",
                "PIDPressure",
            ]:
                issues.append(
                    {
                        "node": name,
                        "issue": condition["type"],
                        "status": condition["status"],
                        "reason": condition.get("reason", ""),
                        "message": condition.get("message", ""),
                    }
                )

    return issues


def detect_pvc_issues(pvc_json_str: str) -> list:
    """Detect PVC issues from JSON output."""
    # Safety check for kubectl failures
    if pvc_json_str.startswith("COMMAND:") or not pvc_json_str.strip():
        return []

    try:
        data = json.loads(pvc_json_str)
    except json.JSONDecodeError:
        return []

    issues = []

    for pvc in data.get("items", []):
        phase = pvc.get("status", {}).get("phase", "Unknown")
        if phase != "Bound":
            issues.append(
                {
                    "namespace": pvc["metadata"]["namespace"],
                    "pvc": pvc["metadata"]["name"],
                    "status": phase,
                    "storage_class": pvc.get("spec", {}).get("storageClassName", ""),
                    "capacity": pvc.get("status", {}).get("capacity", {}).get("storage", ""),
                    "access_modes": pvc.get("spec", {}).get("accessModes", []),
                }
            )

    return issues


def parse_evictions(raw: str) -> dict:
    """Parse eviction events from JSON and detect if evictions occurred."""
    evictions = []

    # Safety check for kubectl failures
    if raw.startswith("COMMAND:") or not raw.strip():
        return {"evictions_detected": False, "eviction_count": 0, "evictions": []}

    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            if item.get("reason") == "Evicted":
                evictions.append(
                    {
                        "namespace": item.get("metadata", {}).get("namespace", ""),
                        "last_seen": item.get("lastTimestamp", ""),
                        "type": item.get("type", ""),
                        "reason": item.get("reason", ""),
                        "object": item.get("involvedObject", {}).get("name", ""),
                        "message": item.get("message", ""),
                    }
                )
    except json.JSONDecodeError:
        # Fallback to text parsing if JSON fails
        for line in raw.splitlines():
            if "Evicted" in line:
                parts = line.split()
                if len(parts) >= 5:
                    evictions.append(
                        {
                            "namespace": parts[0],
                            "last_seen": parts[1],
                            "type": parts[2],
                            "reason": parts[3],
                            "object": parts[4],
                            "message": " ".join(parts[5:]) if len(parts) > 5 else "",
                        }
                    )

    return {"evictions_detected": len(evictions) > 0, "eviction_count": len(evictions), "evictions": evictions}


def parse_deployment_status(deployments_json_str: str) -> dict:
    """Parse deployment status and detect rollout issues."""
    # Safety check for kubectl failures
    if deployments_json_str.startswith("COMMAND:") or not deployments_json_str.strip():
        return {"deployments": [], "failed_rollouts": 0}

    try:
        data = json.loads(deployments_json_str)
    except json.JSONDecodeError:
        return {"deployments": [], "failed_rollouts": 0}

    deployments = []
    failed_rollouts = 0

    for deploy in data.get("items", []):
        name = deploy["metadata"]["name"]
        namespace = deploy["metadata"]["namespace"]

        status = deploy.get("status", {})
        replicas = status.get("replicas", 0)
        ready = status.get("readyReplicas", 0)
        updated = status.get("updatedReplicas", 0)
        available = status.get("availableReplicas", 0)

        # Check if deployment is healthy
        is_healthy = replicas > 0 and ready == replicas and updated == replicas and available == replicas

        deployment_info = {
            "namespace": namespace,
            "deployment": name,
            "replicas": replicas,
            "ready": ready,
            "updated": updated,
            "available": available,
            "healthy": is_healthy,
        }

        if not is_healthy:
            failed_rollouts += 1

        deployments.append(deployment_info)

    return {"deployments": deployments, "failed_rollouts": failed_rollouts, "total_deployments": len(deployments)}


def select_primary_rca(
    pods: list, node_issues: list, pvc_issues: list, evictions_detected: bool, failed_rollouts: int
) -> dict:
    """Select primary root cause with deterministic logic (improved priority order)."""
    # Priority 1: Node issues (CRITICAL infrastructure)
    if node_issues:
        return {
            "root_cause": "Node pressure causing cascading failures",
            "category": "infrastructure",
            "severity": "CRITICAL",
            "affected_nodes": [issue["node"] for issue in node_issues],
            "impact": "Pod evictions and rescheduling",
        }

    # Priority 2: Storage issues (often cause pending pods before evictions)
    if pvc_issues:
        return {
            "root_cause": "Storage provisioning issue",
            "category": "storage",
            "severity": "HIGH",
            "affected_pvcs": [f"{pvc['namespace']}/{pvc['pvc']}" for pvc in pvc_issues],
            "impact": "Pods unable to mount storage",
        }

    # Priority 3: Evictions (resource pressure)
    if evictions_detected:
        return {
            "root_cause": "Resource pressure causing pod evictions",
            "category": "resources",
            "severity": "HIGH",
            "impact": "Pod termination and service degradation",
        }

    # Priority 4: Critical pod failures
    critical_pods = [p for p in pods if p.get("severity") == "CRITICAL"]
    if critical_pods:
        return {
            "root_cause": f"Critical pod failures ({len(critical_pods)} pods)",
            "category": "application",
            "severity": "CRITICAL",
            "affected_pods": [p["pod"] for p in critical_pods],
            "impact": "Service unavailability and restart storms",
        }

    # Priority 5: Deployment-related issues (change-based RCA)
    crashloop_pods = [p for p in pods if p.get("status") == "CrashLoopBackOff"]
    if crashloop_pods and failed_rollouts > 0:
        return {
            "root_cause": "Recent deployment or image change likely caused CrashLoopBackOff failures",
            "category": "deployment",
            "severity": "HIGH",
            "affected_pods": [p["pod"] for p in crashloop_pods],
            "impact": "New version instability causing restart storms",
        }

    # Priority 6: Deployment rollouts
    if failed_rollouts > 0:
        return {
            "root_cause": f"Deployment rollout failures ({failed_rollouts} deployments)",
            "category": "deployment",
            "severity": "HIGH",
            "impact": "Application updates failing to deploy",
        }

    # Priority 6: High severity pod issues
    high_pods = [p for p in pods if p.get("severity") == "HIGH"]
    if high_pods:
        return {
            "root_cause": f"High severity pod issues ({len(high_pods)} pods)",
            "category": "application",
            "severity": "HIGH",
            "affected_pods": [p["pod"] for p in high_pods],
            "impact": "Service instability",
        }

    # Default: No clear root cause
    return {
        "root_cause": "No clear root cause detected",
        "category": "unknown",
        "severity": "INFO",
        "impact": "System appears stable",
    }


def compute_confidence(
    rca: dict, node_issues_count: int = 0, evictions_count: int = 0, critical_pods_count: int = 0
) -> str:
    """Compute confidence score for RCA based on multiple signals."""
    category = rca.get("category", "")
    severity = rca.get("severity", "")

    # Multiple strong signals = HIGH confidence
    signal_strength = 0
    if node_issues_count > 0:
        signal_strength += 2
    if evictions_count > 0:
        signal_strength += 2
    if critical_pods_count > 0:
        signal_strength += 1

    # Infrastructure issues with multiple signals = very high confidence
    if category in ["infrastructure", "storage"] and severity == "CRITICAL" and signal_strength >= 3:
        return "HIGH"

    # Single strong signal = HIGH confidence
    if category in ["infrastructure", "storage"] and severity == "CRITICAL":
        return "HIGH"
    if category == "application" and severity == "CRITICAL" and signal_strength >= 2:
        return "HIGH"

    # Multiple weak signals = MEDIUM confidence
    if signal_strength >= 2:
        return "HIGH"
    if signal_strength == 1:
        return "MEDIUM"

    # Single weak signal = LOW confidence
    if severity == "HIGH":
        return "MEDIUM"
    if severity == "MEDIUM":
        return "MEDIUM"
    if category == "unknown":
        return "LOW"

    return "LOW"


def correlate_node_pod(node_issues: list, pods: list) -> bool:
    """Accurate node-pod correlation using node information with threshold logic."""
    if not node_issues or not pods:
        return False

    affected_nodes = {n["node"] for n in node_issues}
    matched_pods = [p for p in pods if p.get("node") in affected_nodes]

    # Require at least 30% of failing pods to be on affected nodes for correlation
    # This prevents false positives when only 1 pod happens to be on a problematic node
    return len(matched_pods) >= max(1, len(pods) * 0.3)
