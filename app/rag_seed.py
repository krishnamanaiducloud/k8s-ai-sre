"""
rag_seed.py — Auto-seed the RAG store with K8s/SRE knowledge.

Populates the local knowledge store with common troubleshooting runbooks,
best practices, and operational patterns so the AI SRE can retrieve
relevant context without manual document ingestion.

Usage:
    python rag_seed.py          # Seed if empty
    python rag_seed.py --force  # Re-seed (wipe + re-index)

Called automatically on server startup if RAG store is empty.
"""

import logging
import sys

log = logging.getLogger(__name__)

# KnowledgeDocuments

_SRE_KNOWLEDGE = [
    # --- CrashLoopBackOff Troubleshooting ---
    {
        "id": "sre_crashloop_01",
        "title": "Troubleshooting CrashLoopBackOff",
        "text": (
            "CrashLoopBackOff occurs when a container repeatedly crashes after starting. "
            "Kubernetes restarts it with exponential backoff (10s, 20s, 40s, up to 5min). "
            "Common causes: 1) Application error (check logs: kubectl logs <pod> --previous), "
            "2) Missing config (ConfigMap/Secret not found), 3) Failed liveness probe, "
            "4) OOMKilled (memory limit too low), 5) Missing dependencies (DB connection refused). "
            "Fix: Check logs first, then describe pod for events, verify env vars and mounts."
        ),
        "labels": ["kubernetes", "troubleshooting", "crashloop"],
    },
    # --- OOMKilled Troubleshooting ---
    {
        "id": "sre_oom_01",
        "title": "Troubleshooting OOMKilled Pods",
        "text": (
            "OOMKilled (exit code 137) means the container exceeded its memory limit. "
            "Kubernetes terminates it to protect the node. Diagnosis: "
            "1) kubectl describe pod <name> — check Last State: Terminated, Reason: OOMKilled. "
            "2) kubectl top pod <name> — check current memory usage. "
            "3) Check if memory limit is too low for the workload. "
            "Fix: Increase memory limits (kubectl set resources deployment/<name> --limits=memory=<value>), "
            "investigate memory leaks in application, add JVM -Xmx flags for Java apps, "
            "or use VPA (Vertical Pod Autoscaler) for automatic right-sizing."
        ),
        "labels": ["kubernetes", "troubleshooting", "oom", "memory"],
    },
    # --- ImagePullBackOff ---
    {
        "id": "sre_imagepull_01",
        "title": "Troubleshooting ImagePullBackOff",
        "text": (
            "ImagePullBackOff means Kubernetes cannot pull the container image. "
            "Common causes: 1) Image tag doesn't exist (typo, deleted tag), "
            "2) Private registry without imagePullSecret, "
            "3) Network/DNS issues (node can't reach registry), "
            "4) Rate limiting (Docker Hub: 100 pulls/6hr for anonymous). "
            "Fix: Verify image exists (docker pull <image>), create imagePullSecret "
            "(kubectl create secret docker-registry), check node egress/DNS, "
            "use a mirror or pull-through cache for rate limit issues."
        ),
        "labels": ["kubernetes", "troubleshooting", "image"],
    },
    # --- Pod Pending / Scheduling Failures ---
    {
        "id": "sre_pending_01",
        "title": "Troubleshooting Pending Pods (Scheduling Failures)",
        "text": (
            "Pods stuck in Pending state cannot be scheduled to any node. "
            "Common causes: 1) Insufficient CPU/memory (no node can fit the request), "
            "2) Node affinity/anti-affinity constraints, 3) Taints without tolerations, "
            "4) PVC not bound (storage class missing or exhausted), "
            "5) ResourceQuota exceeded in namespace. "
            "Diagnosis: kubectl describe pod <name> — check Events section for FailedScheduling. "
            "Fix: Lower resource requests, add nodes, remove taints, fix PVC binding, "
            "or increase ResourceQuota."
        ),
        "labels": ["kubernetes", "troubleshooting", "scheduling", "pending"],
    },
    # --- Node NotReady ---
    {
        "id": "sre_node_notready_01",
        "title": "Troubleshooting Node NotReady",
        "text": (
            "Node in NotReady state means kubelet is not reporting healthy. "
            "Common causes: 1) kubelet crash (systemctl status kubelet), "
            "2) Network partition (node can't reach API server), "
            "3) Resource exhaustion (DiskPressure, MemoryPressure, PIDPressure), "
            "4) Container runtime failure (docker/containerd crash), "
            "5) Certificate expiry (kubelet TLS cert expired). "
            "Diagnosis: kubectl describe node <name> — check Conditions section. "
            "SSH to node: journalctl -u kubelet -f. "
            "Fix: Restart kubelet, free disk space, renew certs, fix network."
        ),
        "labels": ["kubernetes", "troubleshooting", "node"],
    },
    # --- HPA (Horizontal Pod Autoscaler) ---
    {
        "id": "sre_hpa_01",
        "title": "Horizontal Pod Autoscaler (HPA) Best Practices",
        "text": (
            "HPA automatically scales pod replicas based on CPU/memory/custom metrics. "
            "Best practices: 1) Always set resource requests (HPA uses request-based utilization), "
            "2) Set minReplicas >= 2 for availability, 3) Use targetAverageUtilization 60-80%, "
            "4) Add behavior.scaleDown.stabilizationWindowSeconds to avoid flapping (300s recommended), "
            "5) Consider multiple metrics (CPU + custom business metric). "
            "Troubleshooting: kubectl describe hpa — check for 'unable to get metrics' errors. "
            "Requires metrics-server running. For custom metrics, need Prometheus Adapter."
        ),
        "labels": ["kubernetes", "autoscaling", "hpa", "best-practices"],
    },
    # --- Service Mesh / Istio ---
    {
        "id": "sre_istio_01",
        "title": "Istio Service Mesh Troubleshooting",
        "text": (
            "Istio adds sidecar proxies (Envoy) to every pod for traffic management. "
            "Common issues: 1) Sidecar not injected (check namespace label: istio-injection=enabled), "
            "2) 503 errors (upstream connect error — usually misconfigured DestinationRule), "
            "3) mTLS failures (PeerAuthentication mode mismatch), "
            "4) High latency (sidecar resource limits too low). "
            "Diagnosis: istioctl analyze, kubectl logs <pod> -c istio-proxy, "
            "istioctl proxy-status. Fix: Check VirtualService/DestinationRule configs, "
            "verify mTLS mode, increase sidecar resources."
        ),
        "labels": ["kubernetes", "istio", "service-mesh", "troubleshooting"],
    },
    # --- Prometheus & Alerting ---
    {
        "id": "sre_prometheus_01",
        "title": "Prometheus Monitoring & Alerting Runbook",
        "text": (
            "Prometheus scrapes metrics from targets at regular intervals. "
            "Key SRE patterns: 1) USE method (Utilization, Saturation, Errors) for resources, "
            "2) RED method (Rate, Errors, Duration) for services, "
            "3) Golden Signals (latency, traffic, errors, saturation). "
            "Alert best practices: Page only on symptoms (not causes), "
            "set meaningful thresholds with for: duration (avoid flapping), "
            "use recording rules for complex queries, "
            "have clear runbooks linked in alert annotations. "
            "Common queries: rate(http_requests_total[5m]), histogram_quantile(0.99, ...)."
        ),
        "labels": ["prometheus", "monitoring", "alerting", "sre"],
    },
    # --- Helm Troubleshooting ---
    {
        "id": "sre_helm_01",
        "title": "Helm Chart Troubleshooting",
        "text": (
            "Helm manages Kubernetes applications as charts (versioned packages). "
            "Common issues: 1) helm upgrade failed (check: helm history <release>), "
            "2) Values not applied (helm get values <release> vs expected), "
            "3) Hook failures (pre-install/post-install jobs timing out), "
            "4) CRD conflicts (helm doesn't update CRDs by default). "
            "Rollback: helm rollback <release> <revision>. "
            "Debug: helm template <chart> --debug, helm install --dry-run --debug. "
            "Best practices: Use helm diff plugin before upgrade, pin chart versions, "
            "store values in git (GitOps)."
        ),
        "labels": ["kubernetes", "helm", "troubleshooting"],
    },
    # --- GitOps / ArgoCD ---
    {
        "id": "sre_argocd_01",
        "title": "ArgoCD GitOps Troubleshooting",
        "text": (
            "ArgoCD syncs Kubernetes manifests from Git to cluster (GitOps). "
            "Common issues: 1) OutOfSync (drift between Git and cluster — check diff), "
            "2) Degraded health (app resources unhealthy — check pod events), "
            "3) Sync failed (RBAC, invalid manifests, webhook rejection), "
            "4) App stuck in Progressing (deployment rollout not completing). "
            "Diagnosis: argocd app get <name>, argocd app diff <name>. "
            "Fix: argocd app sync <name> --force for manual sync, "
            "check ApplicationSet for template issues, verify Git credentials."
        ),
        "labels": ["kubernetes", "argocd", "gitops", "troubleshooting"],
    },
    # --- Network Policies ---
    {
        "id": "sre_netpol_01",
        "title": "Kubernetes Network Policy Troubleshooting",
        "text": (
            "NetworkPolicies control pod-to-pod and pod-to-external traffic. "
            "Default: all traffic allowed. Once a policy selects a pod, unmatched traffic is denied. "
            "Common issues: 1) Pod can't reach another pod (missing ingress/egress rule), "
            "2) DNS not working (need to allow egress to kube-dns on UDP 53), "
            "3) Policy not taking effect (CNI doesn't support NetworkPolicy — e.g., flannel). "
            "Debug: kubectl get netpol -A, test with ephemeral pod: "
            "kubectl run test --rm -it --image=busybox -- wget -qO- http://service:port. "
            "Supported CNIs: Calico, Cilium, Antrea, Weave Net."
        ),
        "labels": ["kubernetes", "network", "security", "troubleshooting"],
    },
    # --- RBAC ---
    {
        "id": "sre_rbac_01",
        "title": "Kubernetes RBAC Troubleshooting",
        "text": (
            "RBAC (Role-Based Access Control) controls who can do what in a cluster. "
            "Components: Role/ClusterRole (permissions), RoleBinding/ClusterRoleBinding (assignments). "
            "Common issues: 1) 'forbidden' errors (missing verb/resource in role), "
            "2) ServiceAccount can't access API (missing RoleBinding), "
            "3) User can't create pods (need 'create' verb on 'pods' resource). "
            "Debug: kubectl auth can-i <verb> <resource> --as=<user> --namespace=<ns>. "
            "kubectl get clusterrolebinding -o wide | grep <user/sa>. "
            "Fix: Create appropriate Role + RoleBinding, use kubectl create clusterrolebinding."
        ),
        "labels": ["kubernetes", "rbac", "security", "troubleshooting"],
    },
    # --- PVC / Storage ---
    {
        "id": "sre_storage_01",
        "title": "Kubernetes PVC and Storage Troubleshooting",
        "text": (
            "PersistentVolumeClaims (PVC) provide storage to pods. "
            "Common issues: 1) PVC stuck in Pending (no matching PV, StorageClass not found, "
            "provisioner not running), 2) Volume mount timeout (cloud disk attach limit — "
            "AWS: 28 EBS volumes per node), 3) Volume node affinity conflict (PV in zone-a, "
            "pod scheduled to zone-b). "
            "Diagnosis: kubectl describe pvc <name>, kubectl get sc, kubectl get pv. "
            "Fix: Check StorageClass exists and provisioner is running, "
            "use WaitForFirstConsumer binding mode for topology-aware provisioning, "
            "resize PVC with allowVolumeExpansion."
        ),
        "labels": ["kubernetes", "storage", "pvc", "troubleshooting"],
    },
    # --- DNS / CoreDNS ---
    {
        "id": "sre_dns_01",
        "title": "Kubernetes DNS (CoreDNS) Troubleshooting",
        "text": (
            "CoreDNS provides DNS resolution inside the cluster. "
            "Every pod resolves services via <service>.<namespace>.svc.cluster.local. "
            "Common issues: 1) DNS resolution failures (CoreDNS pods crashlooping or OOM), "
            "2) Slow DNS (ndots:5 default causes many failed lookups — add ndots:2 to pod spec), "
            "3) External DNS not resolving (CoreDNS forward plugin misconfigured). "
            "Debug: kubectl run dns-test --rm -it --image=busybox -- nslookup kubernetes.default. "
            "Check: kubectl logs -n kube-system -l k8s-app=kube-dns. "
            "Fix: Scale CoreDNS (kubectl scale -n kube-system deployment/coredns --replicas=3), "
            "add node-local DNS cache for performance."
        ),
        "labels": ["kubernetes", "dns", "coredns", "troubleshooting"],
    },
    # --- Deployment Rollout ---
    {
        "id": "sre_rollout_01",
        "title": "Kubernetes Deployment Rollout Strategies",
        "text": (
            "Deployment rollouts update pods to a new version. "
            "Strategies: 1) RollingUpdate (default: maxSurge=25%, maxUnavailable=25%), "
            "2) Recreate (all old pods killed before new ones start — causes downtime). "
            "Monitoring rollout: kubectl rollout status deployment/<name>. "
            "Rollback: kubectl rollout undo deployment/<name> (or --to-revision=N). "
            "Common issues: 1) Rollout stuck (new pods not Ready — check probes), "
            "2) progressDeadlineExceeded (default 600s — increase for slow-starting apps), "
            "3) Surge pods can't schedule (insufficient resources). "
            "Best practice: Set readinessProbe, use PodDisruptionBudget, "
            "add preStop hook (sleep 5) for graceful drain."
        ),
        "labels": ["kubernetes", "deployment", "rollout", "best-practices"],
    },
    # --- Incident Response SRE ---
    {
        "id": "sre_incident_01",
        "title": "SRE Incident Response Playbook",
        "text": (
            "Incident response phases: 1) Detect (alerts fire, user reports), "
            "2) Triage (severity classification: P1=customer-facing outage, P2=degraded, P3=minor), "
            "3) Mitigate (stop the bleeding: rollback, scale up, failover, feature flag off), "
            "4) Resolve (fix root cause), 5) Postmortem (blameless review, action items). "
            "Key commands during incident: kubectl get events -A --sort-by=.metadata.creationTimestamp, "
            "kubectl rollout undo deployment/<name>, kubectl scale deployment/<name> --replicas=<N>. "
            "Communication: Update status page, notify stakeholders every 15min. "
            "Always mitigate first, investigate root cause second."
        ),
        "labels": ["sre", "incident-response", "playbook"],
    },
    # --- Resource Requests and Limits ---
    {
        "id": "sre_resources_01",
        "title": "Kubernetes Resource Requests and Limits Best Practices",
        "text": (
            "Resource requests guarantee minimum CPU/memory; limits cap maximum. "
            "Best practices: 1) Always set requests (needed for scheduling + HPA), "
            "2) Set memory limit = request (avoid OOM surprises), "
            "3) CPU limit optional (throttling > killing), "
            "4) Use LimitRange for namespace defaults, 5) Use ResourceQuota for team budgets. "
            "Typical ratios: request:limit = 1:2 for CPU, 1:1 for memory. "
            "Right-sizing: Use VPA recommendations, kubectl top pod, or Prometheus metrics "
            "(container_memory_working_set_bytes, container_cpu_usage_seconds_total). "
            "QoS classes: Guaranteed (req=lim), Burstable (req<lim), BestEffort (no req/lim)."
        ),
        "labels": ["kubernetes", "resources", "best-practices", "capacity"],
    },
    # --- Log Aggregation (Loki/ELK) ---
    {
        "id": "sre_logging_01",
        "title": "Kubernetes Log Aggregation with Loki and Elasticsearch",
        "text": (
            "Centralized logging collects logs from all pods for search and analysis. "
            "Loki: Lightweight, label-based log aggregation (pairs with Grafana). "
            "Query: {namespace='production', app='my-service'} |= 'error' | json. "
            "Elasticsearch/Kibana (ELK): Full-text search, structured logging, dashboards. "
            "Best practices: 1) Use structured logging (JSON), 2) Add correlation IDs, "
            "3) Set log retention policies (cost management), "
            "4) Use log-based alerts for error rate spikes. "
            "kubectl logs <pod> -f --since=1h, kubectl logs <pod> --previous (crashed containers)."
        ),
        "labels": ["kubernetes", "logging", "loki", "elasticsearch", "observability"],
    },
    # --- Certificate Management ---
    {
        "id": "sre_certs_01",
        "title": "Kubernetes TLS Certificate Management",
        "text": (
            "cert-manager automates TLS certificate lifecycle in Kubernetes. "
            "Common issues: 1) Certificate not ready (check: kubectl describe certificate <name>), "
            "2) ACME challenge failed (DNS propagation, ingress misconfigured), "
            "3) Expired certs (check: kubectl get certificate -A — look for 'False' Ready). "
            "Diagnosis: kubectl describe certificaterequest, kubectl logs -n cert-manager deploy/cert-manager. "
            "Kubelet certs: Check expiry with kubeadm certs check-expiration. "
            "Renew: kubeadm certs renew all, restart kubelet. "
            "Best practice: Set renewBefore: 720h (30 days), monitor cert expiry with Prometheus."
        ),
        "labels": ["kubernetes", "security", "certificates", "cert-manager"],
    },
    # --- Capacity Planning ---
    {
        "id": "sre_capacity_01",
        "title": "Kubernetes Capacity Planning",
        "text": (
            "Capacity planning ensures the cluster can handle current and future workloads. "
            "Key metrics: 1) Node CPU/Memory allocatable vs requested, "
            "2) Pod density per node (max 110 pods/node default), "
            "3) Headroom (20-30% free capacity for burst/failover). "
            "Tools: kubectl describe nodes (check Allocated resources section), "
            "Prometheus queries: sum(kube_pod_container_resource_requests{resource='cpu'}), "
            "Cluster Autoscaler (adds nodes when pods can't schedule). "
            "Warning signs: Pods in Pending, nodes at >80% allocation, "
            "frequent OOM kills, scheduling latency > 10s."
        ),
        "labels": ["kubernetes", "capacity", "planning", "sre"],
    },
]


_DOC_URLS = {
    "sre_crashloop_01": "https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/",
    "sre_oom_01": "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/",
    "sre_imagepull_01": "https://kubernetes.io/docs/concepts/containers/images/",
    "sre_pending_01": "https://kubernetes.io/docs/concepts/scheduling-eviction/kube-scheduler/",
    "sre_node_notready_01": "https://kubernetes.io/docs/concepts/architecture/nodes/",
    "sre_hpa_01": "https://kubernetes.io/docs/concepts/workloads/autoscaling/horizontal-pod-autoscale/",
    "sre_istio_01": "https://istio.io/latest/docs/ops/common-problems/network-issues/",
    "sre_prometheus_01": "https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/",
    "sre_helm_01": "https://helm.sh/docs/helm/helm_rollback/",
    "sre_argocd_01": "https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/",
    "sre_netpol_01": "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
    "sre_rbac_01": "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
    "sre_storage_01": "https://kubernetes.io/docs/concepts/storage/persistent-volumes/",
    "sre_dns_01": "https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/",
    "sre_rollout_01": "https://kubernetes.io/docs/concepts/workloads/controllers/deployment/",
    "sre_incident_01": "https://sre.google/sre-book/managing-incidents/",
    "sre_resources_01": "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/",
    "sre_logging_01": "https://grafana.com/docs/loki/latest/logql/",
    "sre_certs_01": "https://cert-manager.io/docs/troubleshooting/",
    "sre_capacity_01": "https://kubernetes.io/docs/concepts/cluster-administration/node-autoscaling/",
}


_LINKED_KNOWLEDGE = [
    {
        "id": "linked_k8s_debug_pods",
        "title": "Debugging Kubernetes Pods",
        "url": "https://kubernetes.io/docs/tasks/debug/debug-application/debug-pods/",
        "text": (
            "Use this when pods are Pending, CrashLoopBackOff, ImagePullBackOff, or not Ready. "
            "Start with kubectl describe pod for events, kubectl logs --previous for crashed containers, "
            "and validate image, probes, volumes, node selection, requests, and recent deployment changes."
        ),
        "labels": ["kubernetes", "debugging", "pods"],
    },
    {
        "id": "linked_k8s_debug_running_pod",
        "title": "Debug Running Pods with Ephemeral Containers",
        "url": "https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/",
        "text": (
            "Use ephemeral containers or kubectl exec when a pod is Running but behavior is wrong. "
            "Inspect process state, DNS, mounted files, network reachability, and application config without "
            "rebuilding the workload image."
        ),
        "labels": ["kubernetes", "debugging", "ephemeral-containers"],
    },
    {
        "id": "linked_k8s_probes",
        "title": "Liveness, Readiness, and Startup Probes",
        "url": "https://kubernetes.io/docs/concepts/workloads/pods/probes/",
        "text": (
            "Use this when pods restart repeatedly or never receive traffic. Startup probes protect slow starts, "
            "readiness probes gate service endpoints, and liveness probes restart unhealthy containers. "
            "Bad thresholds or paths can create false CrashLoopBackOff incidents."
        ),
        "labels": ["kubernetes", "probes", "readiness", "liveness"],
    },
    {
        "id": "linked_k8s_events",
        "title": "Kubernetes Events and Application Introspection",
        "url": "https://kubernetes.io/docs/tasks/debug/debug-application/",
        "text": (
            "Use recent Kubernetes events to explain scheduling failures, image pull failures, probe failures, "
            "mount problems, and node pressure. Sort events by creation timestamp and correlate with deployment "
            "rollouts and alert fire times."
        ),
        "labels": ["kubernetes", "events", "debugging"],
    },
    {
        "id": "linked_k8s_images",
        "title": "Kubernetes Container Images",
        "url": "https://kubernetes.io/docs/concepts/containers/images/",
        "text": (
            "Use this for ImagePullBackOff and ErrImagePull. Confirm image name and tag, registry access, "
            "imagePullSecrets, pull policy, node egress, DNS, registry rate limits, and whether the tag exists."
        ),
        "labels": ["kubernetes", "images", "imagepullbackoff"],
    },
    {
        "id": "linked_k8s_taints",
        "title": "Taints and Tolerations",
        "url": "https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/",
        "text": (
            "Use this when pods remain Pending with FailedScheduling events. Check node taints, pod tolerations, "
            "NoSchedule effects, dedicated node pools, control-plane taints, and whether selectors or affinity "
            "leave any schedulable nodes."
        ),
        "labels": ["kubernetes", "scheduling", "taints", "tolerations"],
    },
    {
        "id": "linked_k8s_node_pressure",
        "title": "Node Pressure Eviction",
        "url": "https://kubernetes.io/docs/concepts/scheduling-eviction/node-pressure-eviction/",
        "text": (
            "Use this for DiskPressure, MemoryPressure, PIDPressure, pod eviction, and node instability. "
            "Check kubelet eviction signals, ephemeral storage, image garbage collection, memory limits, and "
            "which pods are evicted first by QoS class and priority."
        ),
        "labels": ["kubernetes", "nodes", "eviction", "pressure"],
    },
    {
        "id": "linked_k8s_resources",
        "title": "Resource Requests and Limits",
        "url": "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/",
        "text": (
            "Use this for OOMKilled, CPU throttling, unschedulable pods, and HPA confusion. Requests drive "
            "scheduling and utilization percentages; limits cap usage. Missing requests weaken HPA and capacity "
            "forecasting."
        ),
        "labels": ["kubernetes", "resources", "oom", "capacity"],
    },
    {
        "id": "linked_k8s_hpa",
        "title": "Horizontal Pod Autoscaling",
        "url": "https://kubernetes.io/docs/concepts/workloads/autoscaling/horizontal-pod-autoscale/",
        "text": (
            "Use this when HPA is not scaling or scales unexpectedly. Verify metrics-server or custom metrics, "
            "resource requests, target utilization, min and max replicas, stabilization behavior, missing metrics, "
            "and readiness during startup."
        ),
        "labels": ["kubernetes", "autoscaling", "hpa"],
    },
    {
        "id": "linked_k8s_storage_classes",
        "title": "Kubernetes Storage Classes",
        "url": "https://kubernetes.io/docs/concepts/storage/storage-classes/",
        "text": (
            "Use this for Pending PVCs and dynamic provisioning failures. Check the StorageClass name, provisioner, "
            "default class, volumeBindingMode, allowed topologies, reclaim policy, expansion settings, and CSI driver health."
        ),
        "labels": ["kubernetes", "storage", "storageclass", "pvc"],
    },
    {
        "id": "linked_k8s_pv",
        "title": "Persistent Volumes and Claims",
        "url": "https://kubernetes.io/docs/concepts/storage/persistent-volumes/",
        "text": (
            "Use this for PVC Pending, Lost, mount timeout, access mode mismatch, reclaim policy issues, and PV zone "
            "affinity conflicts. Inspect PVC events, PV binding, StorageClass, capacity, access modes, and volume attachments."
        ),
        "labels": ["kubernetes", "storage", "pv", "pvc"],
    },
    {
        "id": "linked_k8s_dns",
        "title": "DNS for Services and Pods",
        "url": "https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/",
        "text": (
            "Use this for service discovery failures and slow DNS. Validate service names, namespace search paths, "
            "CoreDNS health, kube-dns service endpoints, ndots behavior, NetworkPolicy egress to DNS, and upstream resolvers."
        ),
        "labels": ["kubernetes", "dns", "coredns", "service-discovery"],
    },
    {
        "id": "linked_k8s_network_policy",
        "title": "Network Policies",
        "url": "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
        "text": (
            "Use this when traffic is denied or unexpectedly allowed. Once a policy selects a pod, unmatched ingress or "
            "egress traffic is denied for that direction. Confirm pod selectors, namespace selectors, ports, DNS egress, "
            "and CNI support."
        ),
        "labels": ["kubernetes", "network", "networkpolicy"],
    },
    {
        "id": "linked_k8s_rbac",
        "title": "RBAC Authorization",
        "url": "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "text": (
            "Use this for forbidden errors and service account permission issues. Check Role, ClusterRole, bindings, "
            "subjects, verbs, resources, namespaces, and validate with kubectl auth can-i using the same identity."
        ),
        "labels": ["kubernetes", "rbac", "security"],
    },
    {
        "id": "linked_k8s_pod_security",
        "title": "Pod Security Standards",
        "url": "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
        "text": (
            "Use this for admission failures, privileged containers, hostPath usage, host networking, unsafe capabilities, "
            "and baseline or restricted policy violations. Map each rejected field to a safer pod spec pattern."
        ),
        "labels": ["kubernetes", "security", "pod-security"],
    },
    {
        "id": "linked_helm_values",
        "title": "Helm Chart Values Best Practices",
        "url": "https://helm.sh/docs/chart_best_practices/values/",
        "text": (
            "Use this when Helm upgrades apply unexpected configuration. Compare helm get values, chart defaults, "
            "environment overlays, and rendered templates. Keep values explicit, typed, and reviewable through GitOps."
        ),
        "labels": ["helm", "gitops", "configuration"],
    },
    {
        "id": "linked_argo_auto_sync",
        "title": "Argo CD Automated Sync",
        "url": "https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/",
        "text": (
            "Use this for OutOfSync, automated sync, prune, self-heal, and drift handling. Confirm sync policy, ignore "
            "differences, hooks, waves, permissions, and whether live cluster mutations are being reverted."
        ),
        "labels": ["argocd", "gitops", "sync"],
    },
    {
        "id": "linked_prometheus_alerting_rules",
        "title": "Prometheus Alerting Rules",
        "url": "https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/",
        "text": (
            "Use this for noisy, flapping, or missing alerts. Tune expressions, for durations, keep_firing_for, labels, "
            "annotations, runbook links, grouping, and route alerts through Alertmanager for deduplication."
        ),
        "labels": ["prometheus", "alerting", "sre"],
    },
    {
        "id": "linked_loki_logql",
        "title": "Grafana Loki LogQL",
        "url": "https://grafana.com/docs/loki/latest/logql/",
        "text": (
            "Use this for log search and incident triage. Start with label selectors such as namespace and app, then "
            "filter with |=, !=, regex, json parsing, and rate/count queries to find bursts and error patterns."
        ),
        "labels": ["loki", "logs", "logql", "observability"],
    },
    {
        "id": "linked_istio_network_issues",
        "title": "Istio Common Network Problems",
        "url": "https://istio.io/latest/docs/ops/common-problems/network-issues/",
        "text": (
            "Use this for 503s, mTLS mismatch, DestinationRule problems, sidecar injection gaps, gateway routing issues, "
            "and traffic policy mistakes. Inspect Envoy config, proxy status, VirtualService, DestinationRule, and PeerAuthentication."
        ),
        "labels": ["istio", "service-mesh", "network"],
    },
    {
        "id": "linked_istio_security",
        "title": "Istio Security and mTLS",
        "url": "https://istio.io/latest/docs/concepts/security/",
        "text": (
            "Use this when services fail after mTLS changes or authorization policy updates. Confirm identity, PeerAuthentication, "
            "DestinationRule TLS mode, AuthorizationPolicy selectors, and namespace mesh mode."
        ),
        "labels": ["istio", "mtls", "security"],
    },
    {
        "id": "linked_cert_manager_troubleshooting",
        "title": "cert-manager Troubleshooting",
        "url": "https://cert-manager.io/docs/troubleshooting/",
        "text": (
            "Use this for certificates not Ready, ACME challenge failures, issuer errors, secret creation failures, and renewal "
            "problems. Inspect Certificate, CertificateRequest, Order, Challenge, Issuer, and cert-manager controller logs."
        ),
        "labels": ["cert-manager", "tls", "certificates"],
    },
    {
        "id": "linked_k8s_node_autoscaling",
        "title": "Node Autoscaling",
        "url": "https://kubernetes.io/docs/concepts/cluster-administration/node-autoscaling/",
        "text": (
            "Use this for Pending pods caused by cluster capacity. Node autoscalers consider pending pods, scheduling constraints, "
            "node pool limits, taints, zones, and resource requests when deciding whether new nodes can help."
        ),
        "labels": ["kubernetes", "autoscaling", "capacity", "nodes"],
    },
]

for _doc in _SRE_KNOWLEDGE:
    _doc.setdefault("url", _DOC_URLS.get(_doc.get("id", ""), "https://kubernetes.io/docs/home/"))
    _doc.setdefault("space", "sre-runbooks")
    _doc.setdefault("source_type", "built-in")

_SRE_KNOWLEDGE.extend(_LINKED_KNOWLEDGE)


# SeedingLogic


def seed_if_empty(profile: str | None = None) -> int:
    """Seed the RAG store if it's empty. Returns count of documents indexed."""
    try:
        import rag_store

        if not rag_store.is_available():
            log.info("RAG not available (sentence-transformers not installed). Skipping seed.")
            return 0

        # Check if already populated
        stats = rag_store.get_stats(profile=profile)
        if stats.get("total_chunks", 0) > 0:
            log.info("RAG store %s already has %d documents. Skipping seed.", stats.get("profile"), stats["total_chunks"])
            return 0

        log.info("RAG store %s is empty. Seeding with %d SRE knowledge documents...", stats.get("profile"), len(_SRE_KNOWLEDGE))
        count = rag_store.index_documents(_SRE_KNOWLEDGE, profile=profile)
        log.info("RAG seed complete for %s: %d documents indexed.", stats.get("profile"), count)
        return count
    except Exception as exc:
        log.warning("RAG seed failed (non-critical): %s", exc)
        return 0


def seed_all_if_empty() -> dict:
    """Seed every enabled RAG profile that is empty."""
    try:
        import rag_store

        results = {}
        for name, profile in rag_store.get_profiles().items():
            if not profile.get("enabled", True):
                continue
            results[name] = seed_if_empty(profile=name)
        return results
    except Exception as exc:
        log.warning("RAG seed-all failed (non-critical): %s", exc)
        return {}


def force_reseed(profile: str | None = None) -> int:
    """Wipe and re-seed the RAG store. Returns count of documents indexed."""
    try:
        import rag_store

        if not rag_store.is_available():
            return 0
        rag_store.delete_all(profile=profile)
        log.info("RAG store wiped. Re-seeding profile=%s...", profile or "default")
        # Re-initialize collection after delete
        count = rag_store.index_documents(_SRE_KNOWLEDGE, profile=profile)
        log.info("RAG re-seed complete: %d documents indexed.", count)
        return count
    except Exception as exc:
        log.warning("RAG re-seed failed: %s", exc)
        return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    if "--force" in sys.argv:
        n = force_reseed()
    else:
        n = seed_if_empty()
    print(f"Done. {n} documents indexed.")
