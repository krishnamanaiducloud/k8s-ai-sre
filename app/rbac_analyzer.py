"""
RBAC & Identity Blast-Radius Agent for K8s AI SRE platform.

Capabilities:
  - Enumerate all ClusterRoles, Roles, ClusterRoleBindings, RoleBindings,
    ServiceAccounts across every namespace.
  - Identify overprivileged identities:
      * wildcard verbs ("*"), wildcard resources ("*"), wildcard apiGroups ("*")
      * access to secrets across namespaces
      * cluster-admin bindings
      * escalation verbs (bind, escalate, impersonate)
  - Blast-radius simulation: given a compromised service account, compute
    the full set of reachable resources, namespaces, verbs, and downstream
    pods that mount the SA token.
  - Dormant SA detection: SAs not referenced by any pod, job, or binding.
  - Risk scoring per identity (critical / high / medium / low).

Environment variables:
  RBAC_ENABLED          true/false  (default: true)
  RBAC_IGNORED_NS       comma-sep   (default: kube-system,kube-public,kube-node-lease)
"""

import json
import logging
import os
import subprocess
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("RBAC_ENABLED", "true").lower() != "false"
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("RBAC_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None
_last_analysis_ts: str = ""

# Verbs that indicate privilege-escalation risk
_ESCALATION_VERBS = {"bind", "escalate", "impersonate"}
# Resources considered sensitive
_SENSITIVE_RESOURCES = {
    "secrets",
    "configmaps",
    "pods/exec",
    "serviceaccounts/token",
    "clusterroles",
    "clusterrolebindings",
    "roles",
    "rolebindings",
    "daemonsets",
    "deployments",
    "statefulsets",
    "cronjobs",
    "jobs",
}


# kubectlhelpers

import kubectl_tool as _kubectl_tool


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    result = _kubectl_tool.run_json(args, timeout=timeout)
    if result is None:
        log.warning("rbac kubectl %s returned no data", " ".join(args[:3]))
    return result


# DataGatherers


def _get_cluster_roles() -> List[Dict]:
    data = _kubectl_json(["get", "clusterroles", "-o", "json"])
    return data.get("items", []) if data else []


def _get_roles() -> List[Dict]:
    data = _kubectl_json(["get", "roles", "-A", "-o", "json"])
    return data.get("items", []) if data else []


def _get_cluster_role_bindings() -> List[Dict]:
    data = _kubectl_json(["get", "clusterrolebindings", "-o", "json"])
    return data.get("items", []) if data else []


def _get_role_bindings() -> List[Dict]:
    data = _kubectl_json(["get", "rolebindings", "-A", "-o", "json"])
    return data.get("items", []) if data else []


def _get_service_accounts() -> List[Dict]:
    data = _kubectl_json(["get", "serviceaccounts", "-A", "-o", "json"])
    if not data:
        return []
    return [sa for sa in data.get("items", []) if sa.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


def _get_pods() -> List[Dict]:
    data = _kubectl_json(["get", "pods", "-A", "-o", "json"])
    if not data:
        return []
    return [p for p in data.get("items", []) if p.get("metadata", {}).get("namespace", "") not in _IGNORED_NS]


# CRDDiscovery

_crd_cache: Optional[Dict] = None  # group/resource -> CRD info

# Well-known operator group patterns -> (category, operator_name)
_OPERATOR_PATTERNS = [
    ("kafka.strimzi.io", "messaging", "Strimzi / AMQ Streams"),
    ("amq.io", "messaging", "AMQ Broker"),
    ("rabbitmq.com", "messaging", "RabbitMQ Operator"),
    ("monitoring.coreos.com", "observability", "Prometheus Operator"),
    ("logging.banzaicloud.io", "observability", "Logging Operator"),
    ("grafana.integreatly.org", "observability", "Grafana Operator"),
    ("jaegertracing.io", "observability", "Jaeger Operator"),
    ("opentelemetry.io", "observability", "OpenTelemetry Operator"),
    ("cert-manager.io", "security", "cert-manager"),
    ("vault.hashicorp.com", "security", "Vault Operator"),
    ("external-secrets.io", "security", "External Secrets"),
    ("networking.istio.io", "service-mesh", "Istio"),
    ("security.istio.io", "service-mesh", "Istio"),
    ("consul.hashicorp.com", "service-mesh", "Consul"),
    ("configuration.konghq.com", "service-mesh", "Kong"),
    ("traefik.io", "service-mesh", "Traefik"),
    ("traefik.containo.us", "service-mesh", "Traefik"),
    ("getambassador.io", "service-mesh", "Ambassador / Emissary"),
    ("argoproj.io", "gitops", "Argo CD / Workflows"),
    ("fluxcd.io", "gitops", "Flux CD"),
    ("tekton.dev", "ci-cd", "Tekton"),
    ("postgresql.cnpg.io", "database", "CloudNativePG"),
    ("acid.zalan.do", "database", "Zalando Postgres"),
    ("mysql.oracle.com", "database", "MySQL Operator"),
    ("mongodb.com", "database", "MongoDB Operator"),
    ("redis.redis.opstreelabs.in", "database", "Redis Operator"),
    ("redis.io", "database", "Redis Operator"),
    ("elastic.co", "search", "Elastic Cloud on K8s"),
    ("solr.apache.org", "search", "Solr Operator"),
    ("keda.sh", "autoscaling", "KEDA"),
    ("autoscaling.k8s.io", "autoscaling", "VPA / Autoscaler"),
    ("knative.dev", "serverless", "Knative"),
    ("serving.knative.dev", "serverless", "Knative Serving"),
    ("eventing.knative.dev", "serverless", "Knative Eventing"),
    ("velero.io", "backup", "Velero"),
    ("stash.appscode.com", "backup", "Stash"),
    ("kyverno.io", "policy", "Kyverno"),
    ("constraints.gatekeeper.sh", "policy", "OPA Gatekeeper"),
    ("templates.gatekeeper.sh", "policy", "OPA Gatekeeper"),
    ("metallb.io", "networking", "MetalLB"),
    ("projectcalico.org", "networking", "Calico"),
    ("cilium.io", "networking", "Cilium"),
    ("nfd.k8s-sigs.io", "platform", "Node Feature Discovery"),
    ("gpu.resource.nvidia.com", "platform", "NVIDIA GPU Operator"),
    ("cluster.x-k8s.io", "platform", "Cluster API"),
    ("infrastructure.cluster.x-k8s.io", "platform", "Cluster API"),
    ("operator.openshift.io", "platform", "OpenShift"),
    ("apps.openshift.io", "platform", "OpenShift"),
]


def _classify_crd_group(group: str) -> Tuple[str, str]:
    """Classify a CRD API group into (category, operator_name)."""
    gl = group.lower()
    for pattern, category, operator_name in _OPERATOR_PATTERNS:
        if pattern in gl:
            return category, operator_name
    # Generic heuristics
    if "k8s.io" in gl or "kubernetes.io" in gl:
        return "core-extension", "Kubernetes"
    if "coreos.com" in gl:
        return "coreos", "CoreOS"
    return "custom", "Unknown"


def _discover_crds() -> Dict[str, Dict]:
    """Auto-discover all CRDs in the cluster and build a lookup map."""
    global _crd_cache
    data = _kubectl_json(["get", "crds", "-o", "json"])
    crd_map: Dict[str, Dict] = {}
    if data:
        for crd in data.get("items", []):
            meta = crd.get("metadata", {})
            spec = crd.get("spec", {})
            group = spec.get("group", "")
            names = spec.get("names", {})
            plural = names.get("plural", "")
            kind = names.get("kind", "")
            scope = spec.get("scope", "Namespaced")
            short_names = names.get("shortNames", [])
            versions = [v.get("name", "") for v in spec.get("versions", [])]
            category, operator_name = _classify_crd_group(group)

            crd_info = {
                "name": meta.get("name", ""),
                "group": group,
                "plural": plural,
                "kind": kind,
                "scope": scope,
                "short_names": short_names,
                "versions": versions,
                "is_crd": True,
                "category": category,
                "operator": operator_name,
            }

            # Index by multiple keys for lookup
            crd_map[f"{group}/{plural}"] = crd_info
            crd_map[plural] = crd_info
            if kind:
                crd_map[kind.lower()] = crd_info
            for sn in short_names:
                crd_map[sn] = crd_info

    _crd_cache = crd_map
    log.info("rbac: discovered %d CRDs", len(data.get("items", [])) if data else 0)
    return crd_map


def _get_crd_info(resource: str, api_group: str = "") -> Optional[Dict]:
    """Look up CRD info for a resource name or apiGroup/resource."""
    if _crd_cache is None:
        return None
    if api_group:
        key = f"{api_group}/{resource}"
        if key in _crd_cache:
            return _crd_cache[key]
    return _crd_cache.get(resource) or _crd_cache.get(resource.lower())


def get_crd_summary() -> Dict:
    """Return summary of discovered CRDs with operator categorization."""
    if _crd_cache is None:
        # Lazy-discover on first call so the RBAC tab shows CRDs even before
        # a full RBAC analysis has been triggered.
        try:
            _discover_crds()
        except Exception as e:
            log.warning("rbac: CRD lazy discovery failed: %s", e)
    if _crd_cache is None or not _crd_cache:
        return {"discovered": False, "count": 0, "crds": [], "operators": [], "categories": {}}
    # Deduplicate by name
    seen = set()
    crds = []
    for info in _crd_cache.values():
        name = info.get("name", "")
        if name and name not in seen:
            seen.add(name)
            crds.append(info)
    crds.sort(key=lambda c: c.get("group", "") + "/" + c.get("plural", ""))

    # Group by operator
    operator_map: Dict[str, Dict] = {}
    for c in crds:
        op = c.get("operator", "Unknown")
        cat = c.get("category", "custom")
        if op not in operator_map:
            operator_map[op] = {"operator": op, "category": cat, "crd_count": 0, "crds": []}
        operator_map[op]["crd_count"] += 1
        operator_map[op]["crds"].append(c.get("kind", ""))
    operators = sorted(operator_map.values(), key=lambda o: (-o["crd_count"], o["operator"]))

    # Group by category
    cat_counts: Dict[str, int] = defaultdict(int)
    for c in crds:
        cat_counts[c.get("category", "custom")] += 1

    return {
        "discovered": True,
        "count": len(crds),
        "crds": crds,
        "operators": operators,
        "categories": dict(cat_counts),
    }


# AggregatedClusterRole Resolution


def _resolve_aggregated_roles(cluster_roles: List[Dict]) -> Dict[str, List[Dict]]:
    """Resolve aggregated ClusterRoles that combine rules from label selectors."""
    cr_by_name = {}
    cr_by_labels: Dict[str, List[str]] = defaultdict(list)

    for cr in cluster_roles:
        meta = cr.get("metadata", {})
        name = meta.get("name", "")
        labels = meta.get("labels", {})
        cr_by_name[name] = cr

        # Track which labels this role has for aggregation
        for lk, lv in labels.items():
            cr_by_labels[f"{lk}={lv}"].append(name)

    aggregated_rules: Dict[str, List[Dict]] = {}
    for cr in cluster_roles:
        meta = cr.get("metadata", {})
        name = meta.get("name", "")
        agg = cr.get("aggregationRule", {})
        if not agg:
            continue

        selectors = agg.get("clusterRoleSelectors", [])
        combined_rules = []
        for sel in selectors:
            match_labels = sel.get("matchLabels", {})
            for lk, lv in match_labels.items():
                key = f"{lk}={lv}"
                for child_name in cr_by_labels.get(key, []):
                    if child_name != name:
                        child = cr_by_name.get(child_name, {})
                        combined_rules.extend(child.get("rules", []))

        if combined_rules:
            aggregated_rules[name] = combined_rules

    return aggregated_rules


# RuleParsing


def _parse_rules(rules: List[Dict]) -> List[Dict]:
    """Normalise rules list into flat dicts with expanded fields."""
    parsed = []
    for rule in rules or []:
        api_groups = rule.get("apiGroups", [])
        resources = rule.get("resources", [])
        verbs = rule.get("verbs", [])
        resource_names = rule.get("resourceNames", [])

        # Check if any resource is a CRD
        crd_resources = []
        for res in resources:
            for ag in api_groups or [""]:
                info = _get_crd_info(res, ag)
                if info:
                    crd_resources.append(
                        {
                            "resource": res,
                            "group": ag,
                            "kind": info.get("kind", ""),
                            "scope": info.get("scope", ""),
                        }
                    )

        parsed.append(
            {
                "apiGroups": api_groups,
                "resources": resources,
                "verbs": verbs,
                "resourceNames": resource_names,
                "has_wildcard_verb": "*" in verbs,
                "has_wildcard_resource": "*" in resources,
                "has_wildcard_apigroup": "*" in api_groups,
                "has_escalation_verb": bool(set(v.lower() for v in verbs) & _ESCALATION_VERBS),
                "touches_secrets": any(r in ("secrets", "*") for r in resources),
                "touches_sensitive": bool(set(r.lower() for r in resources) & _SENSITIVE_RESOURCES) or "*" in resources,
                "crd_resources": crd_resources,
                "touches_crds": len(crd_resources) > 0,
            }
        )
    return parsed


def _score_rules(rules: List[Dict], is_cluster_scope: bool) -> Tuple[str, List[str]]:
    """Score a set of parsed rules and return (risk_level, reasons)."""
    reasons = []
    score = 0

    for r in rules:
        if r["has_wildcard_verb"] and r["has_wildcard_resource"]:
            reasons.append("wildcard verbs + resources (full admin)")
            score += 40
        elif r["has_wildcard_verb"]:
            reasons.append("wildcard verbs (*)")
            score += 20
        elif r["has_wildcard_resource"]:
            reasons.append("wildcard resources (*)")
            score += 20

        if r["has_wildcard_apigroup"]:
            reasons.append("wildcard apiGroups (*)")
            score += 10

        if r["has_escalation_verb"]:
            matched = set(v.lower() for v in r["verbs"]) & _ESCALATION_VERBS
            reasons.append(f"escalation verbs: {', '.join(sorted(matched))}")
            score += 25

        if r["touches_secrets"]:
            scope = "cluster-wide" if is_cluster_scope else "namespace-scoped"
            reasons.append(f"secrets access ({scope})")
            score += 15 if is_cluster_scope else 8

        if r["touches_sensitive"] and not r["touches_secrets"]:
            reasons.append("access to sensitive resources")
            score += 8

    if is_cluster_scope:
        score += 5  # cluster-scope inherently riskier

    # Deduplicate reasons
    reasons = list(dict.fromkeys(reasons))

    if score >= 35:
        return "critical", reasons
    if score >= 20:
        return "high", reasons
    if score >= 10:
        return "medium", reasons
    return "low", reasons


# IdentityResolution


def _resolve_bindings(
    crbs: List[Dict], rbs: List[Dict], cluster_roles: Dict[str, Dict], roles: Dict[str, Dict]
) -> Dict[str, Dict]:
    """Build an identity map: subject_key -> { roles, rules, namespaces, risk, ... }"""
    identities: Dict[str, Dict] = {}

    def _subject_key(subj: Dict, binding_ns: str = "") -> str:
        kind = subj.get("kind", "Unknown")
        name = subj.get("name", "")
        ns = subj.get("namespace", binding_ns) or "cluster"
        return f"{kind}:{ns}/{name}"

    def _add_binding(subjects, role_ref, binding_ns: str, is_cluster: bool):
        role_kind = role_ref.get("kind", "")
        role_name = role_ref.get("name", "")

        if role_kind == "ClusterRole":
            role_data = cluster_roles.get(role_name)
        else:
            key = f"{binding_ns}/{role_name}"
            role_data = roles.get(key)

        if not role_data:
            return

        raw_rules = role_data.get("rules", [])
        parsed = _parse_rules(raw_rules)

        for subj in subjects or []:
            sk = _subject_key(subj, binding_ns)
            if sk not in identities:
                identities[sk] = {
                    "kind": subj.get("kind", "Unknown"),
                    "name": subj.get("name", ""),
                    "namespace": subj.get("namespace", binding_ns) or "cluster",
                    "roles": [],
                    "rules": [],
                    "cluster_scope": False,
                    "namespaces": set(),
                    "risk": "low",
                    "reasons": [],
                }
            ident = identities[sk]
            ident["roles"].append(
                {
                    "role": role_name,
                    "role_kind": role_kind,
                    "binding_namespace": binding_ns or "cluster",
                    "is_cluster_binding": is_cluster,
                }
            )
            ident["rules"].extend(parsed)
            if is_cluster:
                ident["cluster_scope"] = True
            if binding_ns:
                ident["namespaces"].add(binding_ns)

    # Process ClusterRoleBindings
    for crb in crbs:
        role_ref = crb.get("roleRef", {})
        subjects = crb.get("subjects", [])
        _add_binding(subjects, role_ref, "", True)

    # Process RoleBindings
    for rb in rbs:
        ns = rb.get("metadata", {}).get("namespace", "")
        role_ref = rb.get("roleRef", {})
        subjects = rb.get("subjects", [])
        _add_binding(subjects, role_ref, ns, False)

    # Score each identity
    for sk, ident in identities.items():
        risk, reasons = _score_rules(ident["rules"], ident["cluster_scope"])
        ident["risk"] = risk
        ident["reasons"] = reasons
        ident["namespaces"] = sorted(ident["namespaces"])

    return identities


# OverprivilegedDetection


def _find_overprivileged(identities: Dict[str, Dict]) -> List[Dict]:
    """Return identities rated high or critical."""
    results = []
    for sk, ident in identities.items():
        if ident["risk"] in ("critical", "high"):
            results.append(
                {
                    "identity": sk,
                    "kind": ident["kind"],
                    "name": ident["name"],
                    "namespace": ident["namespace"],
                    "risk": ident["risk"],
                    "reasons": ident["reasons"],
                    "roles": ident["roles"],
                    "cluster_scope": ident["cluster_scope"],
                    "namespace_count": len(ident["namespaces"]),
                }
            )
    results.sort(key=lambda x: (0 if x["risk"] == "critical" else 1, x["identity"]))
    return results


# Blast-RadiusSimulation


def _simulate_blast_radius(sa_key: str, identities: Dict[str, Dict], pods: List[Dict]) -> Dict:
    """Given a service account key, compute what it can reach if compromised."""
    ident = identities.get(sa_key)
    if not ident:
        return {"error": f"Identity '{sa_key}' not found", "found": False}

    # Aggregate reachable resources + verbs
    resource_access: Dict[str, Set[str]] = defaultdict(set)
    all_namespaces: Set[str] = set(ident.get("namespaces", []))
    can_read_secrets = False
    can_exec_pods = False
    can_create_pods = False
    can_escalate = False
    sensitive_access = []

    for rule in ident.get("rules", []):
        verbs = set(rule.get("verbs", []))
        resources = set(rule.get("resources", []))
        if "*" in resources:
            resources = {"*  (all resources)"}
        for res in resources:
            resource_access[res].update(verbs)
        if rule.get("touches_secrets"):
            can_read_secrets = True
            sensitive_access.append("secrets")
        if "pods/exec" in resources or "*" in rule.get("resources", []):
            if "create" in verbs or "*" in verbs:
                can_exec_pods = True
                sensitive_access.append("pods/exec")
        if "pods" in resources or "*" in rule.get("resources", []):
            if "create" in verbs or "*" in verbs:
                can_create_pods = True
                sensitive_access.append("pod creation")
        if rule.get("has_escalation_verb"):
            can_escalate = True
            sensitive_access.append("escalation verbs")

    # Find pods mounting this SA
    sa_parts = sa_key.split(":", 1)  # ServiceAccount:ns/name
    if len(sa_parts) == 2:
        _, sa_ref = sa_parts
        sa_ns, sa_name = sa_ref.split("/", 1) if "/" in sa_ref else ("", sa_ref)
    else:
        sa_ns, sa_name = "", ""

    affected_pods = []
    for pod in pods:
        pod_ns = pod.get("metadata", {}).get("namespace", "")
        pod_name = pod.get("metadata", {}).get("name", "")
        spec = pod.get("spec", {})
        pod_sa = spec.get("serviceAccountName", "default")
        if pod_ns == sa_ns and pod_sa == sa_name:
            affected_pods.append(f"{pod_ns}/{pod_name}")

    # Lateral movement analysis
    lateral_moves = []
    if can_read_secrets and ident.get("cluster_scope"):
        lateral_moves.append("Read secrets in ALL namespaces → steal other SA tokens")
    elif can_read_secrets:
        lateral_moves.append(
            f"Read secrets in namespaces: {', '.join(all_namespaces) or 'bound ns'} → steal other SA tokens"
        )
    if can_exec_pods:
        lateral_moves.append("Exec into pods → run arbitrary commands inside containers")
    if can_create_pods:
        lateral_moves.append("Create pods → mount any SA token, escape to node")
    if can_escalate:
        lateral_moves.append("Escalation verbs → create new admin bindings or impersonate")

    # Convert sets to sorted lists for JSON serialization
    resource_map = {k: sorted(v) for k, v in resource_access.items()}

    return {
        "found": True,
        "identity": sa_key,
        "kind": ident["kind"],
        "name": ident["name"],
        "namespace": ident["namespace"],
        "risk": ident["risk"],
        "reasons": ident["reasons"],
        "cluster_scope": ident["cluster_scope"],
        "reachable_namespaces": sorted(all_namespaces) if not ident["cluster_scope"] else ["ALL (cluster-scoped)"],
        "resource_access": resource_map,
        "can_read_secrets": can_read_secrets,
        "can_exec_pods": can_exec_pods,
        "can_create_pods": can_create_pods,
        "can_escalate": can_escalate,
        "sensitive_access": list(dict.fromkeys(sensitive_access)),
        "lateral_moves": lateral_moves,
        "affected_pods": affected_pods[:50],
        "affected_pod_count": len(affected_pods),
        "roles": ident["roles"],
    }


# DormantService Account Detection


def _find_dormant_sas(service_accounts: List[Dict], identities: Dict[str, Dict], pods: List[Dict]) -> List[Dict]:
    """Find SAs not referenced by any pod or any role binding."""
    # Build sets of actively-used SAs
    pod_sa_keys: Set[str] = set()
    for pod in pods:
        ns = pod.get("metadata", {}).get("namespace", "")
        sa_name = pod.get("spec", {}).get("serviceAccountName", "default")
        pod_sa_keys.add(f"{ns}/{sa_name}")

    bound_sa_keys: Set[str] = set()
    for sk, ident in identities.items():
        if ident["kind"] == "ServiceAccount":
            bound_sa_keys.add(f"{ident['namespace']}/{ident['name']}")

    dormant = []
    for sa in service_accounts:
        ns = sa.get("metadata", {}).get("namespace", "")
        name = sa.get("metadata", {}).get("name", "")
        key = f"{ns}/{name}"

        # Skip 'default' SA — always exists
        if name == "default":
            continue

        in_pod = key in pod_sa_keys
        in_binding = key in bound_sa_keys

        if not in_pod and not in_binding:
            status = "unused"
            recommendation = "Safe to remove — not used in any pod or binding"
        elif not in_pod and in_binding:
            status = "bound_but_unused"
            recommendation = "Has role bindings but no pod references it — review bindings"
        else:
            continue  # Active — skip

        created = sa.get("metadata", {}).get("creationTimestamp", "")
        secrets_count = len(sa.get("secrets", []))

        dormant.append(
            {
                "namespace": ns,
                "name": name,
                "status": status,
                "recommendation": recommendation,
                "created": created,
                "secrets_count": secrets_count,
                "has_bindings": in_binding,
                "has_pods": in_pod,
            }
        )

    dormant.sort(key=lambda x: (0 if x["status"] == "unused" else 1, x["namespace"], x["name"]))
    return dormant


# MainAnalysis


def run_analysis() -> Dict:
    """Full RBAC analysis: identities, overprivileged, dormant SAs, stats, CRDs."""
    global _last_analysis, _last_analysis_ts

    now = datetime.now(timezone.utc).isoformat()

    # Auto-discover all CRDs first so rule parsing can identify CRD resources
    crd_map = _discover_crds()

    # Gather data
    cluster_roles_list = _get_cluster_roles()
    roles_list = _get_roles()
    crbs = _get_cluster_role_bindings()
    rbs = _get_role_bindings()
    sas = _get_service_accounts()
    pods = _get_pods()

    # Detect total kubectl failure — all core gatherers returned empty
    if not cluster_roles_list and not roles_list and not crbs and not rbs and not sas:
        log.error("rbac: ALL data gatherers returned empty — kubectl may lack RBAC read permissions")
        _kubectl_error = (
            "No RBAC data was returned. Check the Kubernetes context and API connectivity first. "
            "If the API reports a permission error, verify that the current identity can read "
            "roles, cluster roles, role bindings, cluster role bindings and service accounts."
        )
        empty_analysis = {
            "ts": now,
            "error": _kubectl_error,
            "total_identities": 0,
            "total_cluster_roles": 0,
            "total_roles": 0,
            "total_crbs": 0,
            "total_rbs": 0,
            "total_service_accounts": 0,
            "total_crds": 0,
            "aggregated_roles": 0,
            "crd_access_identities": 0,
            "risk_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "kind_counts": {"ServiceAccount": 0, "User": 0, "Group": 0},
            "overprivileged": [],
            "overprivileged_count": 0,
            "dormant_sas": [],
            "dormant_sa_count": 0,
            "identities": [],
            "roles": [],
            "bindings": [],
            "crds": [],
        }
        with _lock:
            _last_analysis = empty_analysis
            _last_analysis_ts = now
        return empty_analysis

    # Resolve aggregated ClusterRoles (e.g. admin, edit, view)
    aggregated = _resolve_aggregated_roles(cluster_roles_list)

    # Build lookup maps
    cr_map: Dict[str, Dict] = {}
    for cr in cluster_roles_list:
        name = cr.get("metadata", {}).get("name", "")
        cr_entry = dict(cr)
        # Merge aggregated rules into the ClusterRole
        if name in aggregated:
            existing = cr_entry.get("rules", []) or []
            cr_entry["rules"] = existing + aggregated[name]
        cr_map[name] = cr_entry

    r_map: Dict[str, Dict] = {}
    for r in roles_list:
        ns = r.get("metadata", {}).get("namespace", "")
        name = r.get("metadata", {}).get("name", "")
        r_map[f"{ns}/{name}"] = r

    # Resolve identity -> roles -> rules -> risk
    identities = _resolve_bindings(crbs, rbs, cr_map, r_map)

    # Overprivileged
    overprivileged = _find_overprivileged(identities)

    # Dormant SAs
    dormant_sas = _find_dormant_sas(sas, identities, pods)

    # Stats
    risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    kind_counts = {"ServiceAccount": 0, "User": 0, "Group": 0}
    for ident in identities.values():
        risk_counts[ident["risk"]] = risk_counts.get(ident["risk"], 0) + 1
        kind_counts[ident["kind"]] = kind_counts.get(ident["kind"], 0) + 1

    # Build serializable identity list (limited)
    identity_list = []
    for sk, ident in sorted(
        identities.items(), key=lambda x: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x[1]["risk"], 4), x[0])
    ):
        identity_list.append(
            {
                "identity": sk,
                "kind": ident["kind"],
                "name": ident["name"],
                "namespace": ident["namespace"],
                "risk": ident["risk"],
                "reasons": ident["reasons"],
                "cluster_scope": ident["cluster_scope"],
                "role_count": len(ident["roles"]),
                "namespace_count": len(ident["namespaces"]),
                "roles": ident["roles"],
            }
        )

    # Collect CRD-related identities
    crd_access_count = sum(
        1 for ident in identities.values() if any(r.get("touches_crds") for r in ident.get("rules", []))
    )

    # Build role/binding details for display
    role_details = []
    for cr in cluster_roles_list:
        name = cr.get("metadata", {}).get("name", "")
        rules = cr.get("rules", []) or []
        is_aggregated = name in aggregated
        role_details.append(
            {
                "name": name,
                "kind": "ClusterRole",
                "namespace": "",
                "rule_count": len(rules),
                "is_aggregated": is_aggregated,
            }
        )
    for r in roles_list:
        name = r.get("metadata", {}).get("name", "")
        ns = r.get("metadata", {}).get("namespace", "")
        rules = r.get("rules", []) or []
        role_details.append(
            {
                "name": name,
                "kind": "Role",
                "namespace": ns,
                "rule_count": len(rules),
                "is_aggregated": False,
            }
        )

    binding_details = []
    for crb in crbs:
        name = crb.get("metadata", {}).get("name", "")
        ref = crb.get("roleRef", {})
        subj_count = len(crb.get("subjects", []))
        binding_details.append(
            {
                "name": name,
                "kind": "ClusterRoleBinding",
                "namespace": "",
                "role_ref": f"{ref.get('kind', '')}/{ref.get('name', '')}",
                "subject_count": subj_count,
            }
        )
    for rb in rbs:
        name = rb.get("metadata", {}).get("name", "")
        ns = rb.get("metadata", {}).get("namespace", "")
        ref = rb.get("roleRef", {})
        subj_count = len(rb.get("subjects", []))
        binding_details.append(
            {
                "name": name,
                "kind": "RoleBinding",
                "namespace": ns,
                "role_ref": f"{ref.get('kind', '')}/{ref.get('name', '')}",
                "subject_count": subj_count,
            }
        )

    crd_summary = get_crd_summary()

    analysis = {
        "ts": now,
        "total_identities": len(identities),
        "total_cluster_roles": len(cluster_roles_list),
        "total_roles": len(roles_list),
        "total_crbs": len(crbs),
        "total_rbs": len(rbs),
        "total_service_accounts": len(sas),
        "total_crds": crd_summary.get("count", 0),
        "aggregated_roles": len(aggregated),
        "crd_access_identities": crd_access_count,
        "risk_counts": risk_counts,
        "kind_counts": kind_counts,
        "overprivileged": overprivileged,
        "overprivileged_count": len(overprivileged),
        "dormant_sas": dormant_sas,
        "dormant_sa_count": len(dormant_sas),
        "identities": identity_list[:200],  # Cap for payload
        "roles": role_details[:200],
        "bindings": binding_details[:200],
        "crds": crd_summary.get("crds", [])[:100],
    }

    with _lock:
        _last_analysis = analysis
        _last_analysis_ts = now

    log.info(
        "rbac: analysis complete — %d identities, %d overprivileged, %d dormant SAs",
        len(identities),
        len(overprivileged),
        len(dormant_sas),
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    """Concise summary without full identity/violation lists."""
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "total_identities": a["total_identities"],
        "total_cluster_roles": a["total_cluster_roles"],
        "total_roles": a["total_roles"],
        "total_crbs": a["total_crbs"],
        "total_rbs": a["total_rbs"],
        "total_service_accounts": a["total_service_accounts"],
        "total_crds": a.get("total_crds", 0),
        "aggregated_roles": a.get("aggregated_roles", 0),
        "crd_access_identities": a.get("crd_access_identities", 0),
        "risk_counts": a["risk_counts"],
        "kind_counts": a["kind_counts"],
        "overprivileged_count": a["overprivileged_count"],
        "dormant_sa_count": a["dormant_sa_count"],
    }


def blast_radius(sa_identity: str) -> Dict:
    """Simulate blast radius for a given identity key."""
    if not _last_analysis:
        return {"error": "Run RBAC analysis first", "found": False}

    # Ensure CRD cache is populated
    if _crd_cache is None:
        _discover_crds()

    cluster_roles_list = _get_cluster_roles()
    roles_list = _get_roles()
    crbs = _get_cluster_role_bindings()
    rbs = _get_role_bindings()
    pods = _get_pods()

    aggregated = _resolve_aggregated_roles(cluster_roles_list)
    cr_map = {}
    for cr in cluster_roles_list:
        name = cr.get("metadata", {}).get("name", "")
        cr_entry = dict(cr)
        if name in aggregated:
            existing = cr_entry.get("rules", []) or []
            cr_entry["rules"] = existing + aggregated[name]
        cr_map[name] = cr_entry

    r_map = {
        f"{r.get('metadata', {}).get('namespace', '')}/{r.get('metadata', {}).get('name', '')}": r for r in roles_list
    }

    identities = _resolve_bindings(crbs, rbs, cr_map, r_map)
    return _simulate_blast_radius(sa_identity, identities, pods)


def get_overprivileged() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("overprivileged", [])


def get_dormant_sas() -> List[Dict]:
    if not _last_analysis:
        return []
    return _last_analysis.get("dormant_sas", [])


# LLMSummary


def build_llm_summary() -> str:
    """Build LLM-injectable RBAC posture narrative."""
    a = _last_analysis
    if not a:
        return "RBAC: No analysis data available. Run an RBAC analysis first."

    lines = [
        f"RBAC & IDENTITY ANALYSIS — {a['ts'][:16]}",
        "",
        "CLUSTER RBAC OBJECTS:",
        f"  ClusterRoles: {a['total_cluster_roles']}  |  Roles: {a['total_roles']}",
        f"  ClusterRoleBindings: {a['total_crbs']}  |  RoleBindings: {a['total_rbs']}",
        f"  ServiceAccounts: {a['total_service_accounts']}  (excl system namespaces)",
        "",
        f"IDENTITY RISK DISTRIBUTION ({a['total_identities']} total):",
        f"  Critical: {a['risk_counts'].get('critical', 0)}",
        f"  High: {a['risk_counts'].get('high', 0)}",
        f"  Medium: {a['risk_counts'].get('medium', 0)}",
        f"  Low: {a['risk_counts'].get('low', 0)}",
        "",
        "IDENTITY TYPES:",
        f"  ServiceAccounts: {a['kind_counts'].get('ServiceAccount', 0)}",
        f"  Users: {a['kind_counts'].get('User', 0)}",
        f"  Groups: {a['kind_counts'].get('Group', 0)}",
        "",
        f"DORMANT SERVICE ACCOUNTS: {a['dormant_sa_count']}",
    ]

    overpriv = a.get("overprivileged", [])
    if overpriv:
        lines.append(f"\nOVERPRIVILEGED IDENTITIES ({len(overpriv)}):")
        for o in overpriv[:15]:
            lines.append(f"  [{o['risk'].upper()}] {o['identity']}  cluster_scope={o['cluster_scope']}")
            for reason in o.get("reasons", [])[:3]:
                lines.append(f"    → {reason}")

    dormant = a.get("dormant_sas", [])
    if dormant:
        lines.append(f"\nDORMANT SERVICE ACCOUNTS ({len(dormant)}):")
        for d in dormant[:10]:
            lines.append(
                f"  {d['namespace']}/{d['name']}  status={d['status']}"
                f"  created={d['created'][:10] if d['created'] else '?'}"
            )
            lines.append(f"    → {d['recommendation']}")

    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
