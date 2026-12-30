"""Catalogs and deterministic knowledge maps for Platform Blueprint Studio."""

from __future__ import annotations

from typing import Any, Dict


CANONICAL_SCHEMA = {
    "nodes": [],
    "edges": [],
    "groups": [],
    "metadata": {},
}


PLATFORMS: Dict[str, Dict[str, Any]] = {
    "generic": {"label": "Generic Kubernetes", "features": ["standard-ingress", "pod-security-standards"]},
    "kind": {"label": "Kind", "features": ["local-dev", "nodeport", "containerd"]},
    "openshift": {
        "label": "OpenShift",
        "features": ["routes", "operators", "restricted-scc", "cluster-monitoring", "ubi"],
    },
    "eks": {"label": "EKS", "features": ["aws-lb-controller", "iam-roles-for-service-accounts", "managed-node-groups"]},
    "aks": {"label": "AKS", "features": ["azure-cni", "managed-identities", "application-gateway"]},
    "gke": {"label": "GKE", "features": ["workload-identity", "cloud-load-balancing", "gke-autopilot"]},
    "rke": {"label": "RKE", "features": ["rancher", "canal", "self-managed-control-plane"]},
    "rke2": {"label": "RKE2", "features": ["rancher", "cis-hardened", "containerd"]},
    "k3s": {"label": "K3s", "features": ["traefik", "local-path-storage", "edge-friendly"]},
    "rancher": {"label": "Rancher", "features": ["fleet", "multi-cluster", "policy-management"]},
    "bare-metal": {"label": "Bare Metal", "features": ["metallb", "local-storage", "custom-ingress"]},
}


CLOUD_PROVIDERS: Dict[str, Dict[str, str]] = {
    "aws": {"label": "AWS", "k8s": "EKS", "lb": "ALB/NLB", "db": "RDS", "object": "S3", "cache": "ElastiCache"},
    "azure": {
        "label": "Azure",
        "k8s": "AKS",
        "lb": "Azure Load Balancer",
        "db": "Azure Database",
        "object": "Blob Storage",
        "cache": "Azure Cache for Redis",
    },
    "gcp": {
        "label": "GCP",
        "k8s": "GKE",
        "lb": "Cloud Load Balancing",
        "db": "Cloud SQL",
        "object": "Cloud Storage",
        "cache": "Memorystore",
    },
    "hybrid": {
        "label": "Hybrid Cloud",
        "k8s": "Multi-cluster Kubernetes",
        "lb": "Global load balancer",
        "db": "Managed/self-hosted DB",
        "object": "Object storage",
        "cache": "Redis",
    },
    "onprem": {
        "label": "On-prem",
        "k8s": "Bare-metal Kubernetes",
        "lb": "MetalLB/F5",
        "db": "Self-managed DB",
        "object": "MinIO",
        "cache": "Redis",
    },
}


DIAGRAM_TYPES: Dict[str, Dict[str, str]] = {
    "full": {
        "label": "Full Platform Architecture",
        "description": "Application, Kubernetes, infra, delivery, security, and observability.",
    },
    "kubernetes": {
        "label": "Kubernetes Architecture",
        "description": "Workloads, services, storage, mesh, policies, and operators.",
    },
    "infrastructure": {
        "label": "Infrastructure Topology",
        "description": "Cloud/on-prem networks, load balancers, compute, databases, and managed services.",
    },
    "cicd": {
        "label": "CI/CD Topology",
        "description": "SCM, CI, security scans, registry, GitOps, and deployment flow.",
    },
    "observability": {
        "label": "Observability Architecture",
        "description": "Telemetry, metrics, logs, traces, dashboards, and alerting.",
    },
    "security": {
        "label": "Security Architecture",
        "description": "IAM, RBAC, certificates, secrets, keys, and trust boundaries.",
    },
    "docker": {
        "label": "Docker Architecture",
        "description": "Build stages, runtime stages, dependency flow, and image security layers.",
    },
}


COMPONENT_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "airflow": {
        "label": "Airflow",
        "type": "platform",
        "category": "app",
        "aliases": ["airflow", "dag"],
        "children": ["airflow-webserver", "airflow-scheduler", "airflow-worker"],
    },
    "spring-boot": {
        "label": "Spring Boot APIs",
        "type": "deployment",
        "category": "app",
        "aliases": ["spring boot", "springboot", "java microservice"],
    },
    "microservices": {
        "label": "Microservices",
        "type": "deployment",
        "category": "app",
        "aliases": ["microservice", "microservices"],
    },
    "cnpg": {"label": "CloudNativePG", "type": "operator", "category": "data", "aliases": ["cnpg", "cloudnativepg"]},
    "postgres": {
        "label": "PostgreSQL",
        "type": "statefulset",
        "category": "data",
        "aliases": ["postgres", "postgresql", "rds", "cloud sql", "azure database"],
    },
    "redis": {
        "label": "Redis",
        "type": "statefulset",
        "category": "data",
        "aliases": ["redis", "elasticache", "memorystore"],
    },
    "kafka": {
        "label": "Kafka",
        "type": "statefulset",
        "category": "messaging",
        "aliases": ["kafka", "msk", "event hub", "pub/sub", "pubsub"],
    },
    "istio": {
        "label": "Istio Service Mesh",
        "type": "service-mesh",
        "category": "network",
        "aliases": ["istio", "service mesh", "envoy"],
    },
    "argocd": {"label": "Argo CD", "type": "gitops", "category": "cicd", "aliases": ["argocd", "argo cd"]},
    "flux": {"label": "FluxCD", "type": "gitops", "category": "cicd", "aliases": ["flux", "fluxcd"]},
    "tekton": {"label": "Tekton", "type": "pipeline", "category": "cicd", "aliases": ["tekton"]},
    "jenkins": {"label": "Jenkins", "type": "pipeline", "category": "cicd", "aliases": ["jenkins"]},
    "github": {"label": "GitHub", "type": "scm", "category": "cicd", "aliases": ["github", "github actions"]},
    "gitlab": {"label": "GitLab", "type": "scm", "category": "cicd", "aliases": ["gitlab", "gitlab ci"]},
    "harbor": {"label": "Harbor Registry", "type": "registry", "category": "cicd", "aliases": ["harbor"]},
    "nexus": {"label": "Nexus Repository", "type": "artifact-repo", "category": "cicd", "aliases": ["nexus"]},
    "sonarqube": {"label": "SonarQube", "type": "quality-gate", "category": "cicd", "aliases": ["sonarqube", "sonar"]},
    "trivy": {"label": "Trivy", "type": "security-scan", "category": "security", "aliases": ["trivy"]},
    "opentelemetry": {
        "label": "OpenTelemetry",
        "type": "collector",
        "category": "observability",
        "aliases": ["opentelemetry", "otel", "open telemetry"],
    },
    "dynatrace": {"label": "Dynatrace", "type": "observability", "category": "observability", "aliases": ["dynatrace"]},
    "prometheus": {"label": "Prometheus", "type": "monitoring", "category": "observability", "aliases": ["prometheus"]},
    "grafana": {"label": "Grafana", "type": "dashboard", "category": "observability", "aliases": ["grafana"]},
    "jaeger": {"label": "Jaeger", "type": "tracing", "category": "observability", "aliases": ["jaeger"]},
    "tempo": {"label": "Tempo", "type": "tracing", "category": "observability", "aliases": ["tempo"]},
    "loki": {"label": "Loki", "type": "logging", "category": "observability", "aliases": ["loki"]},
    "elk": {
        "label": "ELK",
        "type": "logging",
        "category": "observability",
        "aliases": ["elk", "elasticsearch", "kibana"],
    },
    "vault": {"label": "Vault", "type": "secrets", "category": "security", "aliases": ["vault", "hashicorp vault"]},
    "cert-manager": {
        "label": "cert-manager",
        "type": "certificates",
        "category": "security",
        "aliases": ["cert-manager", "cert manager", "certificates"],
    },
    "iam": {"label": "IAM", "type": "identity", "category": "security", "aliases": ["iam", "identity"]},
    "rbac": {"label": "Kubernetes RBAC", "type": "rbac", "category": "security", "aliases": ["rbac"]},
    "network-policy": {
        "label": "NetworkPolicies",
        "type": "network-policy",
        "category": "security",
        "aliases": ["networkpolicy", "network policy", "network policies"],
    },
    "docker": {
        "label": "Container Image",
        "type": "docker-image",
        "category": "docker",
        "aliases": ["docker", "dockerfile", "container image"],
    },
}


INFRA_COMPONENTS = {
    "aws": [
        "VPC",
        "Public Subnets",
        "Private Subnets",
        "NAT Gateway",
        "ALB",
        "EKS",
        "Managed Node Groups",
        "RDS",
        "S3",
        "ElastiCache",
        "MSK",
    ],
    "azure": [
        "Virtual Network",
        "Subnets",
        "NAT Gateway",
        "Application Gateway",
        "AKS",
        "Node Pools",
        "Azure Database",
        "Blob Storage",
        "Azure Cache for Redis",
        "Event Hubs",
    ],
    "gcp": [
        "VPC",
        "Subnets",
        "Cloud NAT",
        "Cloud Load Balancing",
        "GKE",
        "Node Pools",
        "Cloud SQL",
        "Cloud Storage",
        "Memorystore",
        "Pub/Sub",
    ],
    "hybrid": ["WAN", "Ingress Edge", "Kubernetes Clusters", "Shared Services", "Object Storage", "Message Bus"],
    "onprem": [
        "Data Center Network",
        "MetalLB/F5",
        "Bare-metal Kubernetes",
        "Worker Nodes",
        "SAN/NAS Storage",
        "MinIO",
        "Self-managed Database",
    ],
}


EXPORT_FORMATS = ["json", "svg", "png", "mermaid", "plantuml", "drawio", "reactflow", "pdf"]


def catalog() -> Dict[str, Any]:
    return {
        "schema": CANONICAL_SCHEMA,
        "platforms": PLATFORMS,
        "cloud_providers": CLOUD_PROVIDERS,
        "diagram_types": DIAGRAM_TYPES,
        "components": COMPONENT_DEFINITIONS,
        "export_formats": EXPORT_FORMATS,
    }
