"""Deterministic architecture generation engine."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from .ai_advisor import advise
from .catalog import CLOUD_PROVIDERS, COMPONENT_DEFINITIONS, INFRA_COMPONENTS, PLATFORMS
from .models import add_edge, add_group, add_node, edge, empty_graph, group, node, stable_id, slug


def _component_present(components: Iterable[str], key: str) -> bool:
    return key in set(components)


def _add_platform_base(graph: Dict[str, Any], platform: str, provider: str) -> Dict[str, str]:
    platform_label = PLATFORMS.get(platform, PLATFORMS["generic"])["label"]
    provider_label = CLOUD_PROVIDERS.get(provider, CLOUD_PROVIDERS["aws"])["label"]
    cloud_id = stable_id(provider_label, "landing-zone", prefix="grp")
    cluster_id = stable_id(platform_label, "cluster", prefix="n")
    ns_id = stable_id("application-namespace", prefix="n")
    add_group(graph, group(cloud_id, f"{provider_label} / Platform Boundary", "cloud", []))
    add_node(
        graph,
        node(
            cluster_id,
            platform_label,
            "kubernetes-cluster",
            "platform",
            cloud_id,
            provider,
            platform,
            {"features": PLATFORMS.get(platform, {}).get("features", [])},
        ),
    )
    add_node(graph, node(ns_id, "Application Namespace", "namespace", "kubernetes", cloud_id, provider, platform))
    add_edge(graph, edge(cluster_id, ns_id, "hosts", "contains"))
    return {"cloud": cloud_id, "cluster": cluster_id, "namespace": ns_id}


def _add_access(graph: Dict[str, Any], ctx: Dict[str, str], platform: str, provider: str) -> str:
    if platform == "openshift":
        ingress_type = "route"
        label = "OpenShift Route"
    elif provider == "aws":
        ingress_type = "alb"
        label = "ALB / Ingress"
    elif provider == "azure":
        ingress_type = "application-gateway"
        label = "Application Gateway / Ingress"
    elif provider == "gcp":
        ingress_type = "cloud-load-balancer"
        label = "Cloud Load Balancer / Ingress"
    else:
        ingress_type = "ingress"
        label = "Ingress Controller"
    access_id = stable_id(label, prefix="n")
    add_node(graph, node(access_id, label, ingress_type, "network", ctx["cloud"], provider, platform))
    add_edge(graph, edge(access_id, ctx["namespace"], "routes traffic", "ingress"))
    return access_id


def _add_kubernetes_component(
    graph: Dict[str, Any], ctx: Dict[str, str], key: str, provider: str, platform: str
) -> str:
    definition = COMPONENT_DEFINITIONS[key]
    comp_id = stable_id(definition["label"], prefix="n")
    add_node(
        graph,
        node(
            comp_id,
            definition["label"],
            definition["type"],
            definition["category"],
            ctx["cloud"],
            provider,
            platform,
            {"component_key": key},
        ),
    )
    add_edge(graph, edge(ctx["namespace"], comp_id, "contains", "contains"))
    if key == "airflow":
        prev = ""
        for child in ("Airflow Webserver", "Airflow Scheduler", "Airflow Workers"):
            child_id = stable_id(child, prefix="n")
            add_node(
                graph,
                node(
                    child_id,
                    child,
                    "deployment",
                    "app",
                    ctx["cloud"],
                    provider,
                    platform,
                    {"parent": comp_id, "replicas": 2 if "Workers" in child else 1},
                ),
            )
            add_edge(graph, edge(comp_id, child_id, "component", "contains"))
            if prev:
                add_edge(graph, edge(prev, child_id, "orchestrates", "control-flow"))
            prev = child_id
        comp_id = stable_id("Airflow Webserver", prefix="n")
    return comp_id


def _add_observability(
    graph: Dict[str, Any], ctx: Dict[str, str], components: List[str], provider: str, platform: str
) -> None:
    obs_keys = [
        k
        for k in ("opentelemetry", "dynatrace", "prometheus", "grafana", "jaeger", "tempo", "loki", "elk")
        if k in components
    ]
    if not obs_keys:
        obs_keys = ["opentelemetry", "prometheus", "grafana", "loki"]
    collector = ""
    for key in obs_keys:
        nid = _add_kubernetes_component(graph, ctx, key, provider, platform)
        if key == "opentelemetry":
            collector = nid
    app_nodes = [n["id"] for n in graph["nodes"] if n.get("category") == "app"]
    for app in app_nodes:
        if collector:
            add_edge(graph, edge(app, collector, "traces/metrics/logs", "telemetry"))


def _add_security(
    graph: Dict[str, Any], ctx: Dict[str, str], components: List[str], provider: str, platform: str
) -> None:
    security_keys = [k for k in ("iam", "rbac", "network-policy", "vault", "cert-manager", "trivy") if k in components]
    if not security_keys:
        security_keys = ["iam", "rbac", "network-policy", "cert-manager"]
    for key in security_keys:
        nid = _add_kubernetes_component(graph, ctx, key, provider, platform)
        add_edge(graph, edge(nid, ctx["namespace"], "governs", "security-control"))
    if platform == "openshift":
        scc_id = stable_id("Restricted SCC", prefix="n")
        add_node(
            graph,
            node(
                scc_id,
                "Restricted SCC",
                "security-context",
                "security",
                ctx["cloud"],
                provider,
                platform,
                {"openshift": True},
            ),
        )
        add_edge(graph, edge(scc_id, ctx["namespace"], "enforces", "security-control"))


def _add_cicd(graph: Dict[str, Any], ctx: Dict[str, str], components: List[str], provider: str, platform: str) -> None:
    order = []
    for key in ("github", "gitlab", "jenkins", "tekton", "sonarqube", "trivy", "harbor", "nexus", "argocd", "flux"):
        if key in components:
            order.append(key)
    if not order:
        order = ["github", "tekton", "trivy", "harbor", "argocd"]
    prev = ""
    for key in order:
        nid = _add_kubernetes_component(graph, ctx, key, provider, platform)
        if prev:
            add_edge(graph, edge(prev, nid, "promotes artifact", "delivery-flow"))
        prev = nid
    if prev:
        add_edge(graph, edge(prev, ctx["namespace"], "syncs desired state", "gitops"))


def _add_infrastructure(
    graph: Dict[str, Any], ctx: Dict[str, str], provider: str, platform: str, components: List[str]
) -> None:
    names = INFRA_COMPONENTS.get(provider, INFRA_COMPONENTS["aws"])
    prev = ""
    for name in names:
        include = True
        if name in ("RDS", "Cloud SQL", "Azure Database", "Self-managed Database") and not any(
            c in components for c in ("postgres", "cnpg")
        ):
            include = False
        if name in ("ElastiCache", "Memorystore", "Azure Cache for Redis", "Redis") and "redis" not in components:
            include = False
        if name in ("MSK", "Event Hubs", "Pub/Sub", "Message Bus") and "kafka" not in components:
            include = False
        if not include:
            continue
        nid = stable_id(provider, name, prefix="n")
        category = (
            "data"
            if any(t in name.lower() for t in ("rds", "sql", "database", "redis", "cache", "msk", "event", "pub"))
            else "infrastructure"
        )
        add_node(graph, node(nid, name, slug(name), category, ctx["cloud"], provider, platform))
        if prev:
            add_edge(graph, edge(prev, nid, "network path", "network"))
        prev = nid
    cluster_node = ctx["cluster"]
    for infra_node in [n for n in graph["nodes"] if n.get("category") == "infrastructure" and n["id"] != cluster_node]:
        if any(term in infra_node["label"].lower() for term in ("eks", "aks", "gke", "kubernetes")):
            add_edge(graph, edge(infra_node["id"], cluster_node, "runs", "contains"))


def _add_docker(graph: Dict[str, Any], ctx: Dict[str, str], provider: str, platform: str) -> None:
    stages = [
        ("Dependency Manifests", "manifest-layer", "docker"),
        ("Dependency Cache Stage", "build-stage", "docker"),
        ("Build/Test Stage", "build-stage", "docker"),
        ("Security Scan + SBOM", "scan-stage", "security"),
        ("Minimal Runtime Image", "runtime-stage", "docker"),
    ]
    prev = ""
    for label, typ, category in stages:
        nid = stable_id(label, prefix="n")
        add_node(graph, node(nid, label, typ, category, ctx["cloud"], provider, platform))
        if prev:
            add_edge(graph, edge(prev, nid, "optimizes layer", "image-flow"))
        prev = nid


def generate_architecture(
    prompt: str,
    cloud_provider: str = "",
    platform: str = "",
    diagram_type: str = "",
    components: List[str] | None = None,
    use_ai: bool = True,
) -> Dict[str, Any]:
    advisor = advise(
        prompt, {"cloud_provider": cloud_provider, "platform": platform, "diagram_type": diagram_type}, use_ai=use_ai
    )
    provider = cloud_provider or advisor["provider"]
    platform = platform or advisor["platform"]
    diagram_type = diagram_type or advisor["diagram_type"]
    provider = provider if provider in CLOUD_PROVIDERS else "aws"
    platform = platform if platform in PLATFORMS else "generic"
    if platform in ("eks", "aks", "gke") and not cloud_provider:
        provider = {"eks": "aws", "aks": "azure", "gke": "gcp"}[platform]
    selected_components = list(dict.fromkeys((components or []) + list(advisor.get("components") or [])))

    graph = empty_graph(
        prompt=prompt,
        cloud_provider=provider,
        platform=platform,
        diagram_type=diagram_type,
        advisor=advisor,
        title="Platform Blueprint Studio Architecture",
    )
    ctx = _add_platform_base(graph, platform, provider)
    access = _add_access(graph, ctx, platform, provider)

    if diagram_type in ("full", "infrastructure"):
        _add_infrastructure(graph, ctx, provider, platform, selected_components)

    app_keys = [
        k
        for k in selected_components
        if COMPONENT_DEFINITIONS.get(k, {}).get("category") in ("app", "data", "messaging")
    ]
    if not app_keys:
        app_keys = ["microservices", "postgres", "redis"]
    for key in app_keys:
        if key in COMPONENT_DEFINITIONS:
            nid = _add_kubernetes_component(graph, ctx, key, provider, platform)
            if COMPONENT_DEFINITIONS[key].get("category") == "app":
                add_edge(graph, edge(access, nid, "north-south traffic", "request-flow"))

    app_ids = [n["id"] for n in graph["nodes"] if n.get("category") == "app"]
    data_ids = [n["id"] for n in graph["nodes"] if n.get("category") in ("data", "messaging")]
    for app in app_ids:
        for data in data_ids:
            add_edge(graph, edge(app, data, "uses", "dependency"))

    if diagram_type in ("full", "observability"):
        _add_observability(graph, ctx, selected_components, provider, platform)
    if diagram_type in ("full", "security"):
        _add_security(graph, ctx, selected_components, provider, platform)
    if diagram_type in ("full", "cicd"):
        _add_cicd(graph, ctx, selected_components, provider, platform)
    if diagram_type in ("full", "docker"):
        _add_docker(graph, ctx, provider, platform)

    if _component_present(selected_components, "istio"):
        mesh_id = _add_kubernetes_component(graph, ctx, "istio", provider, platform)
        for app in app_ids:
            add_edge(graph, edge(mesh_id, app, "mTLS + traffic policy", "mesh"))

    if platform == "openshift":
        route_id = stable_id("OpenShift Route", prefix="n")
        scc_id = stable_id("Restricted SCC", prefix="n")
        operator_id = stable_id("Operator Lifecycle Manager", prefix="n")
        monitoring_id = stable_id("Cluster Monitoring", prefix="n")
        if scc_id not in [n["id"] for n in graph["nodes"]]:
            add_node(
                graph,
                node(
                    scc_id,
                    "Restricted SCC",
                    "security-context",
                    "security",
                    ctx["cloud"],
                    provider,
                    platform,
                    {"openshift": True},
                ),
            )
            add_edge(graph, edge(scc_id, ctx["namespace"], "enforces", "security-control"))
        add_node(
            graph,
            node(
                operator_id,
                "Operator Lifecycle Manager",
                "operator-framework",
                "platform",
                ctx["cloud"],
                provider,
                platform,
            ),
        )
        add_node(
            graph,
            node(
                monitoring_id,
                "Cluster Monitoring",
                "monitoring-stack",
                "observability",
                ctx["cloud"],
                provider,
                platform,
            ),
        )
        add_edge(graph, edge(operator_id, ctx["namespace"], "installs operators", "platform-control"))
        add_edge(graph, edge(monitoring_id, ctx["namespace"], "scrapes metrics", "telemetry"))
        if route_id not in [n["id"] for n in graph["nodes"]]:
            add_node(graph, node(route_id, "OpenShift Route", "route", "network", ctx["cloud"], provider, platform))

    graph["metadata"]["component_keys"] = selected_components
    graph["metadata"]["assumptions"] = _assumptions(
        provider, platform, selected_components, advisor.get("requirements") or []
    )
    return graph


def _assumptions(provider: str, platform: str, components: List[str], requirements: List[str]) -> List[str]:
    assumptions = [
        "Architecture JSON is deterministic and renderer-neutral.",
        "Kubernetes manifests should remain portable unless platform-specific behavior is required.",
        "Production workloads should define HPA, PDB, probes, requests/limits, and monitoring.",
    ]
    if platform == "openshift":
        assumptions.append(
            "OpenShift target assumes restricted SCC, Routes, Operators, and UBI-compatible runtime guidance."
        )
    if provider in CLOUD_PROVIDERS:
        assumptions.append(
            f"{CLOUD_PROVIDERS[provider]['label']} managed service names are advisory; final sizing should be confirmed with cloud pricing APIs."
        )
    if "kafka" in components:
        assumptions.append("Kafka is modeled as a highly available broker set with persistent storage.")
    if requirements:
        assumptions.append("Detected requirements: " + ", ".join(requirements))
    return assumptions
