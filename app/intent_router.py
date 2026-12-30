"""Deterministic intent classifier for routing user questions.

Pure string matching, no LLM calls. Split out from agent.py to keep
the routing logic separate from the actual analysis pipelines.
"""

import re
from typing import Dict, List, Optional, Tuple


# Phase 1: concept/general-knowledge prefixes

_CONCEPT_PREFIXES: tuple = (
    "what is ",
    "what are ",
    "what do ",
    "what does ",
    "who is ",
    "who are ",
    "what is a ",
    "what is an ",
    "what are a ",
    "what are the ",
    "what does a ",
    "what does an ",
    "how does a ",
    "how does an ",
    "how do ",
    "how can i ",
    "how to ",
    "why does a ",
    "why do ",
    "why would a ",
    "explain ",
    "describe what ",
    "define ",
    "what's the difference",
    "what is the difference",
    "can you explain",
    "tell me about ",
    "tell me what ",
    "when should i ",
    "when should we ",
    "when would i ",
    "what is the purpose",
    "what is the role",
    "what is the best",
    "what are best ",
    "what are common ",
    "what are typical ",
    "best practice",
    "best approach",
    "what causes ",
    "what would cause ",
    "in kubernetes ",
    "in k8s ",
)

_OWNERSHIP_TOKENS: tuple = (
    "my pod",
    "my cluster",
    "my node",
    "my deployment",
    "my service",
    "my namespace",
    "my pvc",
    "my app",
    "my application",
    "my container",
    "our cluster",
    "our pod",
    "our deployment",
    "the cluster",
    "the node",
    "the pod",
)

_OPERATIONAL_STRONG: tuple = (
    "is crashing",
    "is failing",
    "is not running",
    "is not ready",
    "is not working",
    "is not available",
    "is stuck",
    "is pending",
    "is not loading",
    "not loading",
    "does not load",
    "page is blank",
    "won't start",
    "will not start",
    "can't start",
    "cannot start",
    "not working",
    "not running",
    "not ready",
    "not available",
    "cluster health",
    "cluster status",
    "node status",
    "node health",
    "pod status",
    "pod health",
    "check the cluster",
    "check the node",
    "what's wrong",
    "what is wrong",
    "why is it",
    "why is my",
    "check my",
    "check the",
    "analyze the",
    "diagnose",
    "troubleshoot",
    "are there any issues",
    "are there any problems",
    "are there any errors",
    "is there disk",
    "is there memory",
    "is there cpu",
    "show me",
    "show failing",
    "show all",
    "show the",
    "list all",
    "list the",
    "list failing",
    "deep analysis",
    "deep dive",
    "full analysis",
    "root cause",
    "comprehensive",
    "rca",
)

_OPERATIONAL_STATE_WORDS: tuple = (
    "issues",
    "problems",
    "errors",
    "failures",
    "failing",
    "crashing",
    "crashed",
    "pending",
    "stuck",
    "down",
    "not running",
    "not working",
    "not ready",
    "not available",
    "eviction",
    "evicted",
    "pressure",
    "degraded",
)

_DIM_KEYWORDS: Dict[str, tuple] = {
    "pod": (" pod ", " pods ", " pod", " pods", "pod:", "pod/", "container"),
    "node": ("node ", "nodes ", "node:"),
    "storage": ("disk", "storage", " pvc", " pv ", "mount", "eviction", "emptydir", "volume", "diskpressure"),
    "network": ("network", " service", "endpoint", " dns", "connectivity", "ingress", "istio", "mesh"),
    "deployment": ("deployment", "rollout", "revision", "rollback", "release", "image"),
    "tls": ("certificate", " cert ", " tls", " ssl", "https", "cert-manager"),
    "performance": ("slow", "latency", "timeout", " cpu", " memory", "resource", "oom", "oomkilled"),
    "cluster": (
        "cluster",
        "health",
        "status",
        "crashloopbackoff",
        "imagepullbackoff",
        "errimagepull",
        "evicted",
        "pending",
        "failed",
        "error",
        "crash",
    ),
}


# InputPreprocessing


def preprocess_input(user_input: str) -> Tuple[str, str]:
    """Process multi-line input: extract main question and preserve context.

    Returns:
        Tuple of (main_question, context_block)
        - main_question: First line or first question-like line
        - context_block: Full input for context if multi-line
    """
    lines = user_input.strip().splitlines()
    if not lines:
        return "", ""

    # Single line - return as-is
    if len(lines) == 1:
        return lines[0].strip(), ""

    # Multi-line: find the main question
    main_question = ""
    question_indicators = [
        "?",
        "what",
        "why",
        "how",
        "check",
        "analyze",
        "diagnose",
        "show",
        "list",
        "is",
        "are",
        "can",
        "could",
        "should",
    ]

    # First try to find a line with question indicators
    for line in lines:
        line_clean = line.strip()
        if line_clean and any(ind in line_clean.lower() for ind in question_indicators):
            main_question = line_clean
            break

    # Fallback: use first non-empty line as question
    if not main_question:
        for line in lines:
            if line.strip():
                main_question = line.strip()
                break

    # Preserve full input as context if it's substantial
    context_block = user_input.strip() if len(lines) > 1 else ""

    return main_question, context_block


# Helpers


def _has_ownership_override(q: str) -> bool:
    if re.search(r"\bmy\s+(pod|cluster|node|deployment|service|pvc|namespace|container|app|application)\b", q):
        return True
    return any(phrase in q for phrase in _OWNERSHIP_TOKENS)


def _is_pure_concept_question(q: str) -> bool:
    if _has_ownership_override(q):
        return False
    if extract_pod(q):
        return False
    if _has_strong_operational_signal(q):
        return False
    if any(w in q for w in _OPERATIONAL_STATE_WORDS):
        return False
    return any(q.startswith(prefix) for prefix in _CONCEPT_PREFIXES)


def _has_strong_operational_signal(q: str) -> bool:
    return any(sig in q for sig in _OPERATIONAL_STRONG)


def _normalize_common_typos(q: str) -> str:
    q = re.sub(r"\bretart(?:ed|ing|s)?\b", "restart", q)
    q = re.sub(r"\brestared\b", "restarted", q)
    q = re.sub(r"\brestrated\b", "restarted", q)
    return q


def _is_pod_restart_question(q: str) -> bool:
    has_pod_scope = re.search(r"\b(pod|pods|container|containers|workload|workloads)\b", q)
    has_restart_signal = re.search(
        r"\b(restart|restarts|restarted|restarting|restartcount|crashloop|crashloopbackoff)\b",
        q,
    )
    return bool(has_pod_scope and has_restart_signal)


def _collect_dimensions(q: str) -> List[str]:
    dims = []
    for dim, keywords in _DIM_KEYWORDS.items():
        if any(kw in q for kw in keywords):
            dims.append(dim)
    return dims


# FeatureDetectors


def _is_synthetic_question(q: str) -> bool:
    # "cluster health check" / "node health check" should route to cluster/node, not synthetic
    if any(
        x in q
        for x in (
            "cluster health",
            "node health",
            "pod health",
            "cluster status",
            "node status",
            "pod status",
            "cluster is slow",
            "node is slow",
            "pod is slow",
            "my cluster",
            "my node",
            "my pod",
        )
    ):
        return False
    # Use word-boundary check for 'slo' to avoid matching 'slow'
    import re

    has_slo = bool(re.search(r"\bslo\b", q))
    return (
        any(
            t in q
            for t in (
                "synthetic",
                "probe",
                "uptime",
                "error budget",
                "endpoint health",
                "is my service up",
                "is the service up",
                "monitor my",
                "response time",
                "latency slo",
                "health check endpoint",
                "synthetic health",
            )
        )
        or has_slo
    )


def _is_loki_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "loki",
            "log analytics",
            "historical logs",
            "past logs",
            "logs from the last",
            "search logs",
            "log search",
            "show me logs",
            "error logs",
            "logs for namespace",
            "logs over the last",
            "logql",
        )
    )


def _is_elastic_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "elasticsearch",
            "elastic search",
            "kibana",
            "elastic logs",
            "elk stack",
            "elk",
            "opensearch",
            "open search",
            "search in elastic",
            "query elastic",
        )
    )


def _is_splunk_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "splunk",
            "spl query",
            "splunk search",
            "splunk logs",
            "search in splunk",
            "query splunk",
        )
    )


def _is_trace_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "trace",
            "tracing",
            "jaeger",
            "tempo",
            "slow request",
            "latency spike",
            "distributed trace",
            "why is my service slow",
            "why is it slow",
            "span",
            "bottleneck service",
            "upstream latency",
            "opentelemetry",
            "otel",
        )
    )


def _is_image_scan_question(q: str) -> bool:
    scan_triggers = (
        "trivy",
        "sbom",
        "bill of material",
        "cve",
        "vulnerabilit",
        "exploit",
        "scan the image",
        "scan image",
        "scan this image",
        "image scan",
        "container scan",
    )
    if any(t in q for t in scan_triggers):
        return True
    has_image_ref = bool(re.search(r"[a-z0-9/_.-]+:[a-z0-9._-]{2,}", q))
    scan_words = (
        "scan",
        "check",
        "inspect",
        "audit",
        "secure",
        "risk",
        "packages",
        "dependencies",
        "components",
        "license",
    )
    return has_image_ref and any(w in q for w in scan_words)


def _is_finops_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "cost",
            "finops",
            "spend",
            "expensive",
            "waste",
            "efficiency",
            "how much",
            "price",
            "billing",
            "budget",
            "saving",
            "overprovisioned",
            "over-provisioned",
            "over provisioned",
            "right-size",
            "rightsize",
            "right size",
            "resource waste",
            "idle namespace",
            "cost per namespace",
            "orphan",
            "unused pvc",
            "idle pvc",
            "unused load balancer",
            "orphan lb",
            "idle resource",
            "idle service",
            "abandoned",
            "spot instance",
            "spot node",
            "preemptible",
            "on-demand",
            "on demand",
            "spot candidate",
            "spot saving",
            "spot eligible",
            "cloud billing",
            "aws cost",
            "gcp cost",
            "azure cost",
            "cost explorer",
            "billing api",
            "cloud spend",
        )
    )


def _is_anomaly_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "anomaly",
            "anomalies",
            "unusual",
            "spike",
            "abnormal",
            "ml detect",
            "anomaly detect",
            "metric anomal",
            "unexpected spike",
            "outlier",
            "isolation forest",
        )
    )


def _is_gitops_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "argocd",
            "argo cd",
            "flux",
            "gitops",
            "git ops",
            "deployment history",
            "last deploy",
            "who deployed",
            "sync status",
            "app sync",
            "application sync",
            "what was deployed",
            "recent deployment",
        )
    )


def _is_remediation_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "auto-remediat",
            "auto remediat",
            "auto-fix",
            "auto fix",
            "remediation log",
            "remediation history",
            "did the auto",
            "was anything restarted",
            "auto restart",
        )
    )


def _is_correlation_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "correlat",
            "signal correlat",
            "cross-signal",
            "cross signal",
            "rca engine",
            "rca analysis",
            "root cause analysis",
            "deterministic rca",
            "causal chain",
            "causal analysis",
            "entity graph",
            "signal timeline",
            "correlation engine",
            "correlated signal",
            "run correlation",
            "run rca",
            "what caused",
            "what is the root cause",
            "find root cause",
            "why is the cluster",
            "why are pods",
            "why is the service",
            "incident correlation",
            "failure correlation",
            "node resource",
            "node saturation",
            "node pressure",
            "network error",
            "dns failure",
            "endpoint not ready",
            "certificate expir",
            "cert expir",
            "tls expir",
            "resource quota",
            "quota exceeded",
            "quota violation",
            "slo breach",
            "slo violation",
            "availability problem",
            "job failure",
            "cronjob fail",
            "backoff limit",
            "ingress error",
            "ingress misconfigur",
            "affected tree",
            "problem group",
            "davis",
        )
    )


def _is_chaos_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "chaos",
            "fault inject",
            "fault test",
            "pod kill",
            "pod-kill",
            "resilience score",
            "resilience test",
            "blast radius predict",
            "chaos experiment",
            "chaos engineer",
            "stress test",
            "network partition",
            "cpu stress",
            "memory hog",
            "latency inject",
            "disk fill",
            "chaos run",
            "simulate failure",
            "inject failure",
        )
    )


def _is_policy_engine_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "policy engine",
            "policy-as-code",
            "policy as code",
            "opa gatekeeper",
            "gatekeeper constraint",
            "gatekeeper violation",
            "kyverno policy",
            "kyverno violation",
            "policy violation",
            "policy coverage",
            "policy report",
            "admission control",
            "constraint template",
            "cluster policy",
            "policy scan",
            "enforce policy",
            "policy compliance",
        )
    )


def _is_event_stream_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "event stream",
            "live event",
            "real-time event",
            "realtime event",
            "live tail",
            "watch event",
            "event feed",
            "event watcher",
            "recent event",
            "event snapshot",
            "event log",
            "k8s event",
            "kubernetes event",
            "stream event",
            "event filter",
        )
    )


def _is_rbac_attack_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "rbac attack",
            "attack path",
            "privilege escalat",
            "priv esc",
            "over-permissioned",
            "over permissioned",
            "overpermission",
            "dangerous rbac",
            "dangerous permission",
            "rbac risk",
            "lateral movement rbac",
            "service account risk",
            "escalation chain",
            "rbac audit",
            "secret access rbac",
            "pod exec permission",
            "impersonate permission",
            "wildcard permission",
            "cluster-admin binding",
        )
    )


def _is_predictive_scaling_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "predictive scal",
            "predictive autoscal",
            "scaling recommend",
            "hpa recommend",
            "vpa recommend",
            "keda recommend",
            "right-size",
            "right size",
            "resource efficien",
            "over-provision",
            "over provision",
            "under-provision",
            "cpu utilization",
            "memory utilization",
            "cpu efficiency",
            "scaling analysis",
            "scaling suggestion",
            "workload forecast",
        )
    )


def _is_cluster_diff_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "cluster diff",
            "config diff",
            "namespace diff",
            "compare namespace",
            "compare cluster",
            "side by side",
            "side-by-side",
            "config comparison",
            "resource diff",
            "deployment diff",
            "revision diff",
            "what changed between",
            "difference between",
            "diff namespace",
            "diff cluster",
        )
    )


def _is_runbook_executor_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "runbook exec",
            "execute runbook",
            "run runbook",
            "approval workflow",
            "approve remediat",
            "execute remediat",
            "restart deployment",
            "scale deployment",
            "drain node",
            "rollback deployment",
            "delete stuck",
            "force delete pod",
            "execute command",
            "run command",
            "dry run",
        )
    )


def _is_service_mesh_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "service mesh",
            "istio",
            "linkerd",
            "envoy",
            "mtls",
            "mutual tls",
            "sidecar inject",
            "sidecar coverage",
            "traffic split",
            "canary",
            "circuit breaker",
            "retry policy",
            "retry budget",
            "virtualservice",
            "destination rule",
            "destinationrule",
            "traffic management",
            "mesh health",
            "mesh score",
            "mesh analysis",
        )
    )


def _is_gitops_reconcile_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "gitops reconcil",
            "gitops drift",
            "gitops sync",
            "shadow deploy",
            "shadow resource",
            "not in git",
            "failed to apply",
            "failed apply",
            "out of sync",
            "outofsync",
            "argocd sync",
            "argocd reconcil",
            "argocd diff",
            "flux reconcil",
            "flux sync",
            "flux kustomiz",
            "helm reconcil",
            "helm release",
            "helm drift",
            "desired state",
            "live state",
            "cluster vs git",
            "cmdb validat",
            "git source of truth",
            "unmanaged resource",
            "unmanaged deploy",
        )
    )


def _is_multi_cluster_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "multi-cluster",
            "multi cluster",
            "all cluster",
            "cross-cluster",
            "cross cluster",
            "federat",
            "cluster risk",
            "cluster score",
            "rank cluster",
            "which cluster",
            "clusters running",
            "vulnerable image across",
            "image across cluster",
            "aggregate cluster",
            "cluster comparison",
            "fleet",
            "single pane",
            "cluster overview",
        )
    )


def _is_executive_dashboard_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "executive report",
            "executive dashboard",
            "exec report",
            "exec dashboard",
            "html report",
            "pdf report",
            "export report",
            "risk score trend",
            "remediation velocity",
            "top 10 risk",
            "top risks",
            "risk trend",
            "per-team breakdown",
            "namespace ownership",
            "overall risk",
            "cluster risk score",
            "generate report",
            "export dashboard",
        )
    )


def _is_capacity_forecast_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "capacity forecast",
            "capacity plan",
            "capacity project",
            "node pool exhaust",
            "node exhaustion",
            "pool exhaust",
            "resource quota",
            "quota limit",
            "approaching quota",
            "hpa tun",
            "keda tun",
            "autoscal",
            "scale suggest",
            "growth trend",
            "growth rate",
            "consumption trend",
            "30 day",
            "60 day",
            "90 day",
            "days out",
            "slo forecast",
            "slo burn",
            "error budget",
            "cluster capacity",
            "capacity consumption",
            "will be exhausted",
            "run out of",
            "running out",
            "how long until",
            "when will",
            "days left",
            "namespace quota",
            "resource limit",
            "quota usage",
            "hpa at max",
            "max replicas",
            "scale ceiling",
        )
    )


def _is_incident_runbook_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "crashloopbackoff",
            "crashloop",
            "crash loop",
            "oomkill",
            "oom kill",
            "out of memory",
            "evict",
            "eviction",
            "recurring failure",
            "recurring crash",
            "recurring incident",
            "runbook",
            "run book",
            "failure pattern",
            "incident correlat",
            "deployment correlat",
            "restart count",
            "high restart",
            "memory request adjust",
            "kubectl patch memory",
            "image pull failure",
            "imagepullbackoff",
            "image pull back",
            "pod keeps crashing",
            "pod keeps restarting",
            "how many times",
            "times in",
            "hours",
            "oomkilled",
            "exit code 137",
            "exit code 1",
            "sigterm",
            "sigkill",
        )
    )


def _is_supply_chain_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "supply chain",
            "sbom",
            "software bill",
            "bill of material",
            "syft",
            "grype",
            "cosign",
            "sigstore",
            "provenance",
            "attestation",
            "image sign",
            "signed image",
            "unsigned image",
            "untrusted registry",
            "trusted registry",
            "unverified registry",
            "base image eol",
            "end-of-life image",
            "deprecated image",
            "end of life",
            "eol image",
            "image provenance",
            "container sign",
            "image digest",
            "tag mutation",
            "cyclonedx",
            "spdx",
            "image license",
            "component inventory",
            "image supply",
            "registry trust",
        )
    )


def _is_netpol_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "network polic",
            "networkpolic",
            "netpol",
            "east-west",
            "east west traffic",
            "lateral movement",
            "pod isolation",
            "pod-to-pod",
            "pod to pod",
            "ingress rule",
            "egress rule",
            "deny-all",
            "deny all default",
            "default deny",
            "network segmentation",
            "microsegmentation",
            "network topology",
            "communication map",
            "traffic flow",
            "allowed traffic",
            "open traffic",
            "uncovered pod",
            "exposed pod",
            "cve exposure",
            "cve surface",
            "attack surface",
            "network exposure",
            "missing network",
        )
    )


def _is_rbac_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "rbac",
            "role binding",
            "rolebinding",
            "clusterrole",
            "cluster role",
            "service account",
            "serviceaccount",
            "overprivileged",
            "over-privileged",
            "wildcard verb",
            "blast radius",
            "compromised sa",
            "compromised service account",
            "dormant sa",
            "dormant service account",
            "unused service account",
            "unused sa",
            "identity risk",
            "rbac risk",
            "rbac analys",
            "who has access",
            "what can it reach",
            "lateral movement",
            "privilege escalat",
            "escalation verb",
            "impersonate",
            "cluster-admin binding",
            "secrets across namespace",
        )
    )


def _is_compliance_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "compliance",
            "compliant",
            "cis benchmark",
            "cis kubernetes",
            "nsa hardening",
            "nsa cisa",
            "nsa/cisa",
            "soc2",
            "soc 2",
            "pod security standard",
            "podsecurity",
            "pod security admission",
            "privileged container",
            "host network",
            "hostnetwork",
            "hostpid",
            "host pid",
            "root container",
            "run as root",
            "runasroot",
            "security posture",
            "hardening",
            "policy check",
            "policy violation",
            "compliance scan",
            "compliance report",
            "compliance posture",
            "security benchmark",
            "security standard",
            "audit compliance",
            "net_raw",
            "sys_admin",
            "privilege escalation",
            "readonlyrootfilesystem",
            "read-only root",
        )
    )


def _is_drift_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "drift",
            "config drift",
            "configuration drift",
            "cluster drift",
            "golden state",
            "baseline",
            "deviation",
            "deviated",
            "what changed",
            "who changed",
            "state diff",
            "state difference",
            "snapshot",
            "cluster snapshot",
            "rbac change",
            "rbac drift",
            "configmap change",
            "network policy change",
            "crd change",
            "matches iac",
            "match iac",
            "iac drift",
            "iac mismatch",
            "audit log",
            "drift report",
            "drift detection",
        )
    )


def _is_topology_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "topology",
            "service map",
            "dependency map",
            "service graph",
            "show the graph",
            "show me the graph",
            "cluster graph",
            "smartscape",
            "service topology",
            "network topology",
        )
    )


def _is_platform_blueprint_question(q: str) -> bool:
    design_terms = (
        "generate",
        "design",
        "draw",
        "create",
        "build",
        "model",
        "blueprint",
        "architecture",
        "diagram",
        "target architecture",
        "current architecture",
        "visual diff",
        "migration plan",
        "reverse engineer",
        "reverse-engineer",
        "estimate architecture",
        "compare architecture",
    )
    architecture_terms = (
        "platform blueprint",
        "blueprint studio",
        "architecture diagram",
        "platform architecture",
        "infrastructure topology",
        "infrastructure design",
        "kubernetes architecture",
        "k8s architecture",
        "kubernetes design",
        "cicd architecture",
        "ci/cd architecture",
        "cicd design",
        "ci/cd design",
        "observability architecture",
        "observability design",
        "security architecture",
        "security design",
        "docker architecture",
        "dockerfile architecture",
        "cost architecture",
        "architecture from yaml",
        "architecture from this yaml",
        "generate architecture from",
        "generate topology",
        "design topology",
    )
    if any(t in q for t in architecture_terms):
        return True
    return ("topology" in q or "architecture" in q) and any(t in q for t in design_terms)


def _is_visualization_studio_question(q: str) -> bool:
    terms = (
        "visualization studio",
        "visualisation studio",
        "build visualization",
        "build visualisation",
        "create visualization",
        "create visualisation",
        "create chart",
        "build chart",
        "custom chart",
        "custom visualization",
        "custom visualisation",
        "dashboard builder",
        "create dashboard",
        "save dashboard",
        "export dashboard",
        "correlation chart",
        "correlation analysis",
        "cpu vs memory",
        "cost vs utilization",
        "latency vs error",
        "deployments vs incidents",
        "forecast chart",
        "predictive visualization",
        "show top namespaces",
        "pod restart heatmap",
        "heatmap of pod restarts",
        "deployment frequency by namespace",
        "kafka traffic flow",
        "route topology",
        "create openShift route topology".lower(),
        "visualize",
        "visualise",
    )
    return any(t in q for t in terms) and any(
        c in q
        for c in ("chart", "visual", "dashboard", "topology", "heatmap", "graph", "forecast", "correlation", "show top")
    )


# NewFeature Detectors


def _is_secret_scan_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "secret scan",
            "scan secret",
            "exposed secret",
            "leaked secret",
            "credential leak",
            "hardcoded secret",
            "secret in configmap",
            "secret in env",
            "sensitive data",
            "scan for secret",
        )
    )


def _is_pod_lifecycle_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "pod lifecycle",
            "pod churn",
            "pod eviction rate",
            "pod creation rate",
            "pod turnover",
            "pod stability",
            "eviction timeline",
            "how many pods created",
            "pod age distribution",
        )
    )


def _is_quota_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "quota analys",
            "quota usage",
            "limitrange",
            "limit range",
            "resourcequota",
            "resource quota",
            "quota utiliz",
            "namespace quota",
            "quota report",
            "quota check",
        )
    )


def _is_cronjob_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "cronjob health",
            "cronjob status",
            "missed schedule",
            "cronjob fail",
            "cron job",
            "cron schedule",
            "scheduled job",
            "last schedule",
            "cronjob monitor",
        )
    )


def _is_ingress_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "ingress analys",
            "ingress misconfig",
            "ingress tls",
            "ingress backend",
            "duplicate host",
            "ingress class",
            "ingress health",
            "ingress check",
            "missing tls",
        )
    )


def _is_pv_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "persistent volume",
            "pv health",
            "pvc health",
            "orphaned pv",
            "pending pvc",
            "storage capacity",
            "pv monitor",
            "pvc monitor",
            "storage class",
            "volume claim",
            "storage report",
        )
    )


def _is_dns_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "dns diagnostic",
            "coredns",
            "core dns",
            "dns resolution",
            "dns health",
            "dns failure",
            "nslookup",
            "kube-dns",
            "dns error",
            "dns timeout",
            "dns servfail",
        )
    )


def _is_container_profiling_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "container profil",
            "right-siz",
            "right siz",
            "rightsiz",
            "container overhead",
            "resource recommend",
            "over-provisioned container",
            "under-provisioned container",
            "container resource",
            "cpu waste",
            "memory waste",
        )
    )


def _is_deployment_history_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "deployment history",
            "rollout history",
            "deployment regression",
            "rollout status",
            "replicaset history",
            "deployment revision",
            "recent rollout",
            "failed rollout",
            "rollout timeline",
        )
    )


def _is_pdb_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "pdb analys",
            "pod disruption budget",
            "poddisruptionbudget",
            "disruption readiness",
            "pdb coverage",
            "pdb block",
            "blocking pdb",
            "drain block",
            "node drain",
            "disruption allow",
            "maintenance window pdb",
        )
    )


def _is_upgrade_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "cluster upgrade",
            "k8s upgrade",
            "kubernetes upgrade",
            "version compat",
            "upgrade plan",
            "upgrade checklist",
            "deprecated api",
            "api removal",
            "pre-flight check",
            "upgrade readiness",
            "etcd backup upgrade",
        )
    )


def _is_webhook_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "webhook analys",
            "validating webhook",
            "mutating webhook",
            "admission webhook",
            "webhook timeout",
            "webhook block",
            "webhook misconfig",
            "fail-closed webhook",
            "webhook service",
        )
    )


def _is_config_validation_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "config validat",
            "configmap validat",
            "orphaned configmap",
            "empty configmap",
            "empty secret",
            "oversized configmap",
            "orphaned secret",
            "config check",
            "configmap audit",
        )
    )


def _is_resource_leak_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "resource leak",
            "orphaned replicaset",
            "stale job",
            "orphaned resource",
            "unused service account",
            "stale endpoint",
            "orphaned pvc",
            "leaked resource",
            "cleanup resource",
            "zombie resource",
        )
    )


def _is_scheduling_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "node affinity",
            "anti-affinity",
            "anti affinity",
            "topology spread",
            "taint toleration",
            "scheduling constraint",
            "scheduling risk",
            "pod spread",
            "affinity rule",
            "node selector analysis",
            "scheduling analysis",
        )
    )


def _is_api_deprecation_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "api deprecat",
            "deprecated api scan",
            "removed api",
            "api version scan",
            "beta api",
            "v1beta1",
            "api migration",
            "api compat",
        )
    )


def _is_backup_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "backup status",
            "velero status",
            "velero health",
            "backup schedule",
            "disaster recovery",
            "dr readiness",
            "etcd backup",
            "backup verif",
            "last backup",
            "backup storage",
            "restore readiness",
        )
    )


def _is_cost_attribution_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "cost attribut",
            "chargeback",
            "showback",
            "cost per team",
            "cost per namespace",
            "cost breakdown",
            "team cost",
            "namespace cost",
            "resource cost",
        )
    )


def _is_health_score_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "health score",
            "workload score",
            "workload grade",
            "deployment health",
            "score my workload",
            "workload health",
            "health report card",
        )
    )


def _is_incident_timeline_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "incident timeline",
            "event timeline",
            "what happened",
            "reconstruct incident",
            "incident history",
            "timeline of events",
            "incident reconstruct",
        )
    )


def _is_change_risk_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "change risk",
            "deployment risk",
            "risk score",
            "blast radius",
            "deploy risk",
            "risk assessment",
            "how risky",
            "safe to deploy",
        )
    )


def _is_traffic_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "traffic analys",
            "service exposure",
            "external service",
            "traffic pattern",
            "network policy coverage",
            "dead service",
            "unused service traffic",
        )
    )


def _is_sidecar_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "sidecar overhead",
            "sidecar cost",
            "sidecar resource",
            "istio-proxy resource",
            "envoy resource",
            "sidecar analys",
            "sidecar cpu",
            "sidecar memory",
            "how much sidecar",
        )
    )


def _is_job_queue_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "job queue",
            "batch queue",
            "job backlog",
            "job throughput",
            "stuck job",
            "job completion rate",
            "job parallelism",
            "job monitor",
            "backoff limit job",
        )
    )


def _is_label_governance_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "label governance",
            "label compliance",
            "missing label",
            "label audit",
            "label standard",
            "labeling policy",
            "required label",
            "label check",
        )
    )


def _is_image_tag_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "image tag policy",
            "latest tag",
            "image tag audit",
            "untagged image",
            "mutable tag",
            "image policy",
            "image registry policy",
            "untrusted image",
        )
    )


def _is_endpoint_health_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "endpoint health",
            "endpoint readiness",
            "stale endpoint",
            "service endpoint",
            "endpoint check",
            "no ready endpoint",
            "selector mismatch",
            "empty endpoint",
        )
    )


def _is_priority_class_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "priority class",
            "priorityclass",
            "preemption risk",
            "preemption analys",
            "pod priority",
            "scheduling priority",
        )
    )


def _is_tenant_isolation_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "tenant isolation",
            "namespace isolation",
            "isolation score",
            "multi-tenant",
            "multi tenant",
            "noisy neighbor",
            "namespace security",
            "tenant security",
        )
    )


def _is_oncall_question(q: str) -> bool:
    return any(
        t in q
        for t in (
            "on-call",
            "on call",
            "oncall",
            "who is on call",
            "who is oncall",
            "pager",
            "escalation",
            "on-call schedule",
            "oncall schedule",
            "route alert",
        )
    )


# Extractors

_K8S_NAME_RE = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_POD_REF_RE = re.compile(
    rf"\b(?P<namespace>{_K8S_NAME_RE})/(?P<pod>[a-z0-9][a-z0-9_.-]{{1,252}})\b",
    re.IGNORECASE,
)


def _looks_like_pod_name(token: str) -> bool:
    return bool(
        (
            ("-" in token and len(token) > 10 and any(c.isdigit() for c in token))
            or (len(token) > 8 and any(c.isdigit() for c in token) and not token.startswith(("kube-", "coredns-")))
        )
    )


def extract_pod(question: str) -> Optional[str]:
    """Extract pod name from question text."""
    ref = _POD_REF_RE.search(question)
    if ref:
        return ref.group("pod")

    for token in question.split():
        token = token.strip(' ,.:;!?()[]{}<>"')
        if _looks_like_pod_name(token.lower()):
            return token
    return None


def extract_image_ref(question: str) -> Optional[str]:
    """Extract a container image reference from the user's question."""
    m = re.search(r"([a-z0-9/_.-]+@sha256:[a-f0-9]{10,})", question, re.IGNORECASE)
    if m:
        return m.group(1)
    m = re.search(r"([a-z0-9/_.-]+:[a-z0-9._-]{2,})", question, re.IGNORECASE)
    if m:
        candidate = m.group(1)
        if not re.match(r"^(deployment|pod|service|node|pvc|pv|ns|namespace|secret):", candidate, re.I):
            return candidate
    m = re.search(
        r"(nginx|ubuntu|python|redis|postgres|mysql|mongo|alpine|busybox|node|golang|openjdk)(?::latest)?",
        question,
        re.IGNORECASE,
    )
    if m:
        return f"{m.group(1).lower()}:latest"
    return None


def extract_namespace(question: str) -> Optional[str]:
    ref = _POD_REF_RE.search(question)
    if ref:
        return ref.group("namespace")

    m = re.search(r"\b(?:namespace|ns|in)\s+([a-z0-9][a-z0-9-]{0,61})\b", question, re.IGNORECASE)
    return m.group(1) if m else None


def extract_service(question: str) -> Optional[str]:
    m = re.search(r"\bservice[:\s]+([a-z0-9][a-z0-9._-]{1,50})\b", question, re.IGNORECASE)
    if m:
        return m.group(1)
    for tok in reversed(question.split()):
        tok = tok.strip(".,;:\"'")
        if re.match(r"^[a-z][a-z0-9-]{2,40}$", tok, re.IGNORECASE):
            return tok.lower()
    return None


# MainClassifier


def detect_intent(user_input: str) -> Dict:
    """
    Deterministic two-phase intent classifier.
    Returns dict with: primary, secondary, signals, depth, confidence,
                       pod_name, multi_dimensional, dimensions, and
                       feature-specific fields.

    Handles multi-line inputs by extracting the main question.
    """
    # Preprocess multi-line input
    main_question, context_block = preprocess_input(user_input)
    if not main_question:
        return {"primary": "generic", "confidence": 0.0, "signals": [], "dimensions": []}

    q = _normalize_common_typos(main_question.lower().strip())

    # Store context for later use in prompt building
    intent: Dict = {
        "primary": "generic",
        "secondary": [],
        "signals": [],
        "depth": "normal",
        "confidence": 0.0,
        "pod_name": None,
        "multi_dimensional": False,
        "dimensions": [],
        "context_block": context_block,  # Store multi-line context
        "original_input": user_input,  # Store full original input
    }

    _GREETING_EXACT = {
        "hi",
        "hello",
        "hey",
        "yo",
        "sup",
        "hola",
        "howdy",
        "greetings",
        "thanks",
        "thank you",
        "bye",
        "goodbye",
        "good morning",
        "good evening",
        "good afternoon",
        "good night",
        "gm",
        "gn",
    }
    _GREETING_STARTS = (
        "how are you",
        "how r u",
        "how do you do",
        "whats up",
        "what's up",
        "who are you",
        "what are you",
        "what can you do",
        "help me",
        "are you there",
        "you there",
        "nice to meet",
        "pleased to meet",
    )
    if q in _GREETING_EXACT or any(q.startswith(g) for g in _GREETING_STARTS):
        intent["primary"] = "greeting"
        intent["confidence"] = 1.0
        return intent

    # A fully-qualified namespace/pod reference is more specific than feature
    # keywords embedded in namespace or pod names, e.g. logging/loki-canary or
    # istio-system/istiod.
    pod_name = extract_pod(user_input)
    namespace = extract_namespace(user_input)
    if pod_name and namespace:
        intent["pod_name"] = pod_name
        intent["namespace"] = namespace
        intent["signals"].append("pod_name_detected")
        intent["confidence"] = 1.0
        intent["primary"] = "pod"
        intent["dimensions"].append("pod")
        return intent

    if _is_visualization_studio_question(q):
        intent["primary"] = "visualization_studio"
        intent["confidence"] = 1.0
        intent["signals"].append("visualization_studio_detected")
        return intent

    if _is_pod_restart_question(q):
        intent["primary"] = "cluster_deep"
        intent["confidence"] = 1.0
        intent["signals"].append("pod_restart_detected")
        intent["dimensions"] = ["pod", "cluster"]
        intent["secondary"] = ["pod", "cluster"]
        intent["multi_dimensional"] = True
        intent["depth"] = "deep"
        return intent

    # A question about Kubernetes probe semantics is not a request to run a probe.
    if re.search(r"\b(?:readiness|liveness|startup)[ -]?probes?\b", q) and _is_pure_concept_question(q):
        intent["primary"] = "generic"
        intent["confidence"] = 1.0
        intent["signals"].append("concept_question")
        return intent

    if _is_synthetic_question(q):
        intent["primary"] = "synthetic"
        intent["confidence"] = 1.0
        intent["signals"].append("synthetic_detected")
        return intent

    if _is_elastic_question(q):
        intent["primary"] = "elastic"
        intent["confidence"] = 1.0
        intent["signals"].append("elastic_detected")
        intent["log_ns"] = extract_namespace(user_input)
        intent["log_pod"] = extract_pod(user_input)
        return intent

    if _is_splunk_question(q):
        intent["primary"] = "splunk"
        intent["confidence"] = 1.0
        intent["signals"].append("splunk_detected")
        intent["log_ns"] = extract_namespace(user_input)
        intent["log_pod"] = extract_pod(user_input)
        return intent

    if _is_loki_question(q):
        intent["primary"] = "loki"
        intent["confidence"] = 1.0
        intent["signals"].append("loki_detected")
        intent["loki_ns"] = extract_namespace(user_input)
        intent["loki_pod"] = extract_pod(user_input)
        return intent

    if _is_trace_question(q):
        intent["primary"] = "trace"
        intent["confidence"] = 1.0
        intent["signals"].append("trace_detected")
        intent["trace_service"] = extract_service(user_input)
        return intent

    if _is_image_scan_question(q):
        intent["primary"] = "image_scan"
        intent["confidence"] = 1.0
        intent["signals"].append("image_scan_detected")
        intent["image_ref"] = extract_image_ref(user_input)
        intent["want_sbom"] = any(
            w in q
            for w in (
                "sbom",
                "bill of material",
                "bom",
                "packages",
                "components",
                "dependencies",
                "license",
            )
        )
        return intent

    if _is_finops_question(q):
        intent["primary"] = "finops"
        intent["confidence"] = 1.0
        intent["signals"].append("finops_detected")
        return intent

    if _is_anomaly_question(q):
        intent["primary"] = "anomaly"
        intent["confidence"] = 1.0
        intent["signals"].append("anomaly_detected")
        return intent

    if _is_correlation_question(q):
        intent["primary"] = "correlation"
        intent["confidence"] = 1.0
        intent["signals"].append("correlation_detected")
        return intent

    if _is_chaos_question(q):
        intent["primary"] = "chaos_engineering"
        intent["confidence"] = 1.0
        intent["signals"].append("chaos_detected")
        return intent

    if _is_policy_engine_question(q):
        intent["primary"] = "policy_engine"
        intent["confidence"] = 1.0
        intent["signals"].append("policy_engine_detected")
        return intent

    if _is_event_stream_question(q):
        intent["primary"] = "event_stream"
        intent["confidence"] = 1.0
        intent["signals"].append("event_stream_detected")
        return intent

    if _is_rbac_attack_question(q):
        intent["primary"] = "rbac_attack_path"
        intent["confidence"] = 1.0
        intent["signals"].append("rbac_attack_detected")
        return intent

    if _is_predictive_scaling_question(q):
        intent["primary"] = "predictive_scaling"
        intent["confidence"] = 1.0
        intent["signals"].append("predictive_scaling_detected")
        return intent

    if _is_cluster_diff_question(q):
        intent["primary"] = "cluster_diff"
        intent["confidence"] = 1.0
        intent["signals"].append("cluster_diff_detected")
        return intent

    if _is_runbook_executor_question(q):
        intent["primary"] = "runbook_executor"
        intent["confidence"] = 1.0
        intent["signals"].append("runbook_executor_detected")
        return intent

    if _is_service_mesh_question(q):
        intent["primary"] = "service_mesh"
        intent["confidence"] = 1.0
        intent["signals"].append("service_mesh_detected")
        return intent

    if _is_gitops_reconcile_question(q):
        intent["primary"] = "gitops_reconcile"
        intent["confidence"] = 1.0
        intent["signals"].append("gitops_reconcile_detected")
        return intent

    if _is_multi_cluster_question(q):
        intent["primary"] = "multi_cluster"
        intent["confidence"] = 1.0
        intent["signals"].append("multi_cluster_detected")
        return intent

    if _is_executive_dashboard_question(q):
        intent["primary"] = "executive_dashboard"
        intent["confidence"] = 1.0
        intent["signals"].append("executive_dashboard_detected")
        return intent

    if _is_capacity_forecast_question(q):
        intent["primary"] = "capacity_forecast"
        intent["confidence"] = 1.0
        intent["signals"].append("capacity_forecast_detected")
        return intent

    if _is_incident_runbook_question(q):
        intent["primary"] = "incident_runbook"
        intent["confidence"] = 1.0
        intent["signals"].append("incident_runbook_detected")
        return intent

    if _is_supply_chain_question(q):
        intent["primary"] = "supply_chain"
        intent["confidence"] = 1.0
        intent["signals"].append("supply_chain_detected")
        return intent

    if _is_platform_blueprint_question(q):
        intent["primary"] = "platform_blueprint"
        intent["confidence"] = 1.0
        intent["signals"].append("platform_blueprint_detected")
        return intent

    if _is_visualization_studio_question(q):
        intent["primary"] = "visualization_studio"
        intent["confidence"] = 1.0
        intent["signals"].append("visualization_studio_detected")
        return intent

    if _is_netpol_question(q):
        intent["primary"] = "netpol"
        intent["confidence"] = 1.0
        intent["signals"].append("netpol_detected")
        return intent

    if _is_rbac_question(q):
        intent["primary"] = "rbac"
        intent["confidence"] = 1.0
        intent["signals"].append("rbac_detected")
        return intent

    if _is_compliance_question(q):
        intent["primary"] = "compliance"
        intent["confidence"] = 1.0
        intent["signals"].append("compliance_detected")
        return intent

    if _is_drift_question(q):
        intent["primary"] = "drift"
        intent["confidence"] = 1.0
        intent["signals"].append("drift_detected")
        return intent

    if _is_gitops_question(q):
        intent["primary"] = "gitops"
        intent["confidence"] = 1.0
        intent["signals"].append("gitops_detected")
        return intent

    if _is_remediation_question(q):
        intent["primary"] = "remediation"
        intent["confidence"] = 1.0
        intent["signals"].append("remediation_detected")
        return intent

    if _is_topology_question(q):
        intent["primary"] = "topology"
        intent["confidence"] = 1.0
        intent["signals"].append("topology_detected")
        return intent

    if _is_secret_scan_question(q):
        intent["primary"] = "secret_scanner"
        intent["confidence"] = 1.0
        intent["signals"].append("secret_scan_detected")
        return intent

    if _is_pod_lifecycle_question(q):
        intent["primary"] = "pod_lifecycle"
        intent["confidence"] = 1.0
        intent["signals"].append("pod_lifecycle_detected")
        return intent

    if _is_quota_question(q):
        intent["primary"] = "namespace_quota"
        intent["confidence"] = 1.0
        intent["signals"].append("namespace_quota_detected")
        return intent

    if _is_cronjob_question(q):
        intent["primary"] = "cronjob_monitor"
        intent["confidence"] = 1.0
        intent["signals"].append("cronjob_detected")
        return intent

    if _is_ingress_question(q):
        intent["primary"] = "ingress_analyzer"
        intent["confidence"] = 1.0
        intent["signals"].append("ingress_analyzer_detected")
        return intent

    if _is_pv_question(q):
        intent["primary"] = "pv_monitor"
        intent["confidence"] = 1.0
        intent["signals"].append("pv_monitor_detected")
        return intent

    if _is_dns_question(q):
        intent["primary"] = "dns_diagnostics"
        intent["confidence"] = 1.0
        intent["signals"].append("dns_diagnostics_detected")
        return intent

    if _is_container_profiling_question(q):
        intent["primary"] = "container_profiler"
        intent["confidence"] = 1.0
        intent["signals"].append("container_profiler_detected")
        return intent

    if _is_deployment_history_question(q):
        intent["primary"] = "deployment_history"
        intent["confidence"] = 1.0
        intent["signals"].append("deployment_history_detected")
        return intent

    if _is_pdb_question(q):
        intent["primary"] = "pdb_analyzer"
        intent["confidence"] = 1.0
        intent["signals"].append("pdb_analyzer_detected")
        return intent

    if _is_upgrade_question(q):
        intent["primary"] = "cluster_upgrade"
        intent["confidence"] = 1.0
        intent["signals"].append("cluster_upgrade_detected")
        return intent

    if _is_webhook_question(q):
        intent["primary"] = "webhook_analyzer"
        intent["confidence"] = 1.0
        intent["signals"].append("webhook_analyzer_detected")
        return intent

    if _is_config_validation_question(q):
        intent["primary"] = "config_validator"
        intent["confidence"] = 1.0
        intent["signals"].append("config_validator_detected")
        return intent

    if _is_resource_leak_question(q):
        intent["primary"] = "resource_leak"
        intent["confidence"] = 1.0
        intent["signals"].append("resource_leak_detected")
        return intent

    if _is_scheduling_question(q):
        intent["primary"] = "node_affinity"
        intent["confidence"] = 1.0
        intent["signals"].append("node_affinity_detected")
        return intent

    if _is_api_deprecation_question(q):
        intent["primary"] = "api_deprecation"
        intent["confidence"] = 1.0
        intent["signals"].append("api_deprecation_detected")
        return intent

    if _is_backup_question(q):
        intent["primary"] = "backup_verifier"
        intent["confidence"] = 1.0
        intent["signals"].append("backup_verifier_detected")
        return intent

    if _is_cost_attribution_question(q):
        intent["primary"] = "cost_attribution"
        intent["confidence"] = 1.0
        intent["signals"].append("cost_attribution_detected")
        return intent

    if _is_health_score_question(q):
        intent["primary"] = "workload_health_score"
        intent["confidence"] = 1.0
        intent["signals"].append("health_score_detected")
        return intent

    if _is_incident_timeline_question(q):
        intent["primary"] = "incident_timeline"
        intent["confidence"] = 1.0
        intent["signals"].append("incident_timeline_detected")
        return intent

    if _is_change_risk_question(q):
        intent["primary"] = "change_risk"
        intent["confidence"] = 1.0
        intent["signals"].append("change_risk_detected")
        return intent

    if _is_traffic_question(q):
        intent["primary"] = "traffic_analyzer"
        intent["confidence"] = 1.0
        intent["signals"].append("traffic_analyzer_detected")
        return intent

    if _is_sidecar_question(q):
        intent["primary"] = "sidecar_analyzer"
        intent["confidence"] = 1.0
        intent["signals"].append("sidecar_analyzer_detected")
        return intent

    if _is_job_queue_question(q):
        intent["primary"] = "job_queue"
        intent["confidence"] = 1.0
        intent["signals"].append("job_queue_detected")
        return intent

    if _is_label_governance_question(q):
        intent["primary"] = "label_governance"
        intent["confidence"] = 1.0
        intent["signals"].append("label_governance_detected")
        return intent

    if _is_image_tag_question(q):
        intent["primary"] = "image_tag_policy"
        intent["confidence"] = 1.0
        intent["signals"].append("image_tag_policy_detected")
        return intent

    if _is_endpoint_health_question(q):
        intent["primary"] = "endpoint_health"
        intent["confidence"] = 1.0
        intent["signals"].append("endpoint_health_detected")
        return intent

    if _is_priority_class_question(q):
        intent["primary"] = "priority_class"
        intent["confidence"] = 1.0
        intent["signals"].append("priority_class_detected")
        return intent

    if _is_tenant_isolation_question(q):
        intent["primary"] = "tenant_isolation"
        intent["confidence"] = 1.0
        intent["signals"].append("tenant_isolation_detected")
        return intent

    if _is_oncall_question(q):
        intent["primary"] = "oncall_router"
        intent["confidence"] = 1.0
        intent["signals"].append("oncall_detected")
        return intent

    # Phase 1: generic gate
    if _is_pure_concept_question(q):
        intent["primary"] = "generic"
        intent["confidence"] = 1.0
        intent["signals"].append("concept_question")
        return intent

    # Phase 1b: explicit K8s resource reference — "analyze deployment:nginx",
    # "check service my-app", "pod coredns-xyz", "deployment/my-app"
    _RESOURCE_TYPES = (
        "pod",
        "deploy",
        "deployment",
        "svc",
        "service",
        "daemonset",
        "ds",
        "statefulset",
        "sts",
        "job",
        "cronjob",
        "replicaset",
        "rs",
        "ingress",
        "ing",
    )
    _resource_ref = re.search(r"\b(?:" + "|".join(_RESOURCE_TYPES) + r")[:/\s]+([a-z0-9][a-z0-9._-]{1,252})\b", q)
    if _resource_ref:
        resource_name = _resource_ref.group(1)
        intent["pod_name"] = resource_name
        intent["namespace"] = extract_namespace(user_input)
        intent["signals"].append("resource_ref_detected")
        intent["confidence"] = 1.0
        intent["primary"] = "pod"
        intent["dimensions"].append("pod")
        return intent

    # Phase 1c: bare-word / short generic queries (e.g. "sony?", "nokia", "python?")
    bare_q = re.sub(r"[?\s!.]+", " ", q).strip()
    bare_words = bare_q.split()
    _K8S_RESOURCE_WORDS = {
        "pod",
        "pods",
        "node",
        "nodes",
        "deploy",
        "deployment",
        "deployments",
        "service",
        "services",
        "svc",
        "pvc",
        "ingress",
        "namespace",
        "ns",
        "daemonset",
        "statefulset",
        "job",
        "cronjob",
        "replicaset",
        "configmap",
        "secret",
        "hpa",
    }
    if (
        1 <= len(bare_words) <= 3
        and not _has_ownership_override(q)
        and not _has_strong_operational_signal(q)
        and not any(w in q for w in _OPERATIONAL_STATE_WORDS)
        and not extract_pod(user_input)
        and not any(bw in _K8S_RESOURCE_WORDS for bw in bare_words)
    ):
        intent["primary"] = "generic"
        intent["confidence"] = 0.9
        intent["signals"].append("bare_word_generic")
        return intent

    # Extract pod name
    pod_name = extract_pod(user_input)
    if pod_name:
        intent["pod_name"] = pod_name
        intent["namespace"] = extract_namespace(user_input)
        intent["signals"].append("pod_name_detected")
        intent["confidence"] = 1.0
        intent["primary"] = "pod"
        intent["dimensions"].append("pod")
        return intent

    # Explicit node-scoped queries — must route BEFORE dimension accumulation
    # because "status"/"health" also match the cluster dimension causing false cluster_deep routing
    _NODE_EXPLICIT = (
        "node status",
        "node health",
        "check the node",
        "check nodes",
        "node analysis",
        "node issues",
        "node pressure",
        "node capacity",
        "what is wrong with the node",
        "node diagnostic",
    )
    if any(phrase in q for phrase in _NODE_EXPLICIT):
        intent["primary"] = "node"
        intent["confidence"] = 1.0
        intent["signals"].append("node_explicit")
        return intent

    # Phase 2a: strong operational signal
    if _has_ownership_override(q) or _has_strong_operational_signal(q):
        intent["signals"].append("operational_strong")
        intent["confidence"] = 1.0

    # Phase 2b: dimension accumulation
    dims = _collect_dimensions(q)
    intent["dimensions"] = dims
    intent["secondary"] = dims

    if any(
        x in q
        for x in ("deep", "full", "complete", "rca", "root cause", "comprehensive", "detailed", "in depth", "thorough")
    ):
        intent["depth"] = "deep"

    if intent["primary"] == "pod":
        return intent

    if not dims and "operational_strong" not in intent["signals"]:
        intent["primary"] = "generic"
        intent["confidence"] = 0.6
        return intent

    if "operational_strong" not in intent["signals"]:
        base_conf = 0.5 + len(dims) * 0.15
        # Boost confidence if query contains Kubernetes state words (error signals)
        if any(sw in q for sw in _OPERATIONAL_STATE_WORDS):
            base_conf = max(base_conf, 0.85)
        intent["confidence"] = min(base_conf, 1.0)

    # Route to node if node is the only or primary dimension
    if "node" in dims and (len(dims) == 1 or (len(dims) == 2 and "cluster" in dims)):
        intent["primary"] = "node"
    elif len(dims) >= 2 or intent["depth"] == "deep":
        intent["primary"] = "cluster_deep"
        intent["multi_dimensional"] = len(dims) >= 2
    else:
        intent["primary"] = "cluster"

    return intent


def normalize_intent(intent: Dict) -> Dict:
    """Post-processing guard."""
    if intent.get("pod_name") and intent["primary"] not in {"node", "generic"}:
        intent["primary"] = "pod"
    if intent["depth"] == "deep" and intent["primary"] in {"cluster", "generic"}:
        intent["primary"] = "cluster_deep"
    intent["confidence"] = min(intent.get("confidence", 0.0), 1.0)
    return intent


def route_intent(intent: Dict) -> str:
    return intent.get("primary", "generic")
