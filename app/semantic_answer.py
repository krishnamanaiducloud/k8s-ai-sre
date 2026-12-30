"""Deterministic semantic answer guardrails for generic chat.

This module protects short factual questions from parent-concept drift. The
local catalog is intentionally small and precise: it handles foundational SRE,
Docker, Kubernetes, GitOps, and observability terms where a wrong first sentence
is more damaging than a generic LLM answer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Dict, Iterable, Optional


@dataclass(frozen=True)
class Definition:
    canonical: str
    aliases: tuple[str, ...]
    first_sentence: str
    body: str
    example: str = ""
    compare: str = ""


def _ts() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", (value or "").lower())).strip()


DEFINITIONS: tuple[Definition, ...] = (
    Definition(
        "Dockerfile",
        ("dockerfile", "docker file"),
        "A Dockerfile is a text file that contains step-by-step instructions used to build a Docker image.",
        "It is used to make container builds repeatable: the same base image, packages, files, environment variables, ports, and startup command can be rebuilt by CI/CD or another developer without manual setup.",
        '```dockerfile\nFROM python:3.12-slim\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY . .\nEXPOSE 8000\nCMD ["python", "app.py"]\n```',
        "**Docker vs Dockerfile vs image vs container:** Docker is the platform/tooling. A Dockerfile is the build recipe. A Docker image is the packaged, immutable result of that recipe. A container is a running instance of an image.",
    ),
    Definition(
        "Docker image",
        ("docker image", "image", "container image"),
        "A Docker image is an immutable package that contains application code, runtime dependencies, filesystem layers, metadata, and a default command for starting a container.",
        "Images are built from Dockerfiles or other build systems, stored in registries, and pulled by runtimes such as Docker, containerd, Kubernetes, or OpenShift.",
        "Example: `docker build -t my-api:1.0 .` creates an image from the Dockerfile in the current directory.",
        "A Dockerfile is the recipe; an image is the built artifact; a container is the running process created from that image.",
    ),
    Definition(
        "Docker container",
        ("docker container", "container"),
        "A Docker container is a running, isolated process created from a container image.",
        "It uses OS-level isolation for filesystem, networking, process, and resource boundaries while sharing the host kernel.",
        "Example: `docker run -p 8080:8080 my-api:1.0` starts a container from the `my-api:1.0` image.",
        "A container is runtime state; an image is the immutable package it starts from.",
    ),
    Definition(
        "Docker Compose",
        ("docker compose", "compose", "docker-compose"),
        "Docker Compose is a tool and YAML file format for defining and running multiple Docker containers together.",
        "It is commonly used for local development environments that need an app plus dependencies such as PostgreSQL, Redis, Kafka, or NGINX.",
        "Example: `docker compose up` starts the services declared in `docker-compose.yml`.",
        "Compose coordinates local containers; Kubernetes coordinates containers across a cluster.",
    ),
    Definition(
        "Docker Swarm",
        ("docker swarm", "swarm", "swarm mode", "docker swarm mode"),
        "Docker Swarm is Docker's built-in container orchestration mode for managing a cluster of Docker Engine nodes.",
        "It lets operators create a swarm of manager and worker nodes, deploy services, scale replicas, roll out updates, and keep desired container state running across multiple machines. Swarm is simpler and Docker-native, while Kubernetes is the broader industry standard for complex cloud-native orchestration.",
        "Example: `docker swarm init` initializes a manager node; `docker service create --replicas 3 nginx` runs a replicated service.",
        "Docker Compose defines multi-container apps, usually for one host or local workflows. Docker Swarm schedules services across multiple Docker hosts.",
    ),
    Definition(
        "Photosynthesis",
        ("photosynthesis",),
        "Photosynthesis is the biological process plants, algae, and some bacteria use to convert light energy into chemical energy.",
        "They take in carbon dioxide and water, use sunlight captured by pigments such as chlorophyll, and produce sugars that store energy for growth, repair, and reproduction. Oxygen is released as a byproduct, which makes photosynthesis essential to most food chains and to Earth's oxygen cycle.",
        "Simplified equation: `carbon dioxide + water + light energy -> glucose + oxygen`.",
        "In plain English, photosynthesis is how green life captures sunlight and turns it into usable food energy.",
    ),
    Definition(
        "Insurance",
        ("insurance", "insurance policy"),
        "Insurance is a contract that transfers specified financial risks from a person or organization to an "
        "insurer in exchange for a premium.",
        "The policy defines what events or losses are covered, the coverage limits, deductibles, exclusions, "
        "claim requirements, and the period of protection. Common forms include health, auto, home, life, "
        "disability, liability, and business insurance. When a covered loss occurs, the policyholder files a "
        "claim and the insurer evaluates it under the policy terms.",
        "Example: auto insurance may pay for covered vehicle damage or liability after an accident, subject to "
        "the policy's deductible and limits.",
        "Insurance reduces the financial impact of defined risks; it does not prevent the underlying event or "
        "cover losses excluded by the policy.",
    ),
    Definition(
        "Kubernetes Pod",
        ("kubernetes pod", "pod"),
        "A Kubernetes Pod is the smallest deployable unit in Kubernetes and represents one or more containers that share networking and storage.",
        "Pods are usually managed by higher-level controllers such as Deployments, StatefulSets, DaemonSets, Jobs, or CronJobs.",
        "Example: `kubectl get pods -n default` lists Pods in a namespace.",
        "A Pod wraps containers; a Deployment manages replicated Pods.",
    ),
    Definition(
        "Kubernetes Deployment",
        ("kubernetes deployment", "deployment"),
        "A Kubernetes Deployment is a controller that manages stateless application Pods through ReplicaSets and rolling updates.",
        "It keeps the desired number of replicas running and supports rollout, rollback, scaling, and declarative updates.",
        "Example: `kubectl rollout status deployment/my-api -n default` checks rollout health.",
        "A Deployment is not Kubernetes itself; it is one workload controller inside Kubernetes.",
    ),
    Definition(
        "ReplicaSet",
        ("replicaset", "replica set"),
        "A ReplicaSet is a Kubernetes controller that keeps a specified number of matching Pods running.",
        "Deployments usually create and manage ReplicaSets automatically during rollouts.",
        "",
        "A Deployment manages ReplicaSets; a ReplicaSet manages Pods.",
    ),
    Definition(
        "Kubernetes Service",
        ("kubernetes service", "service"),
        "A Kubernetes Service is a stable virtual network endpoint for reaching a set of Pods.",
        "It uses selectors or endpoints to route traffic even as individual Pods are recreated with different IPs.",
        "Example: `kubectl get svc -n default` lists Services.",
        "A Service is not generic networking; it is Kubernetes service discovery and load balancing.",
    ),
    Definition(
        "Ingress",
        ("ingress", "kubernetes ingress"),
        "A Kubernetes Ingress is an API object that defines HTTP and HTTPS routing from outside the cluster to Services inside the cluster.",
        "Ingress usually requires an ingress controller such as NGINX, HAProxy, Traefik, or a cloud load balancer controller.",
        "",
        "Ingress is HTTP routing; a Service is the stable backend endpoint.",
    ),
    Definition(
        "ConfigMap",
        ("configmap", "config map"),
        "A ConfigMap is a Kubernetes object for storing non-secret configuration data as key-value pairs.",
        "Pods can consume ConfigMaps as environment variables, command arguments, or mounted files.",
        "",
        "A ConfigMap is for non-sensitive config; a Secret is for sensitive values.",
    ),
    Definition(
        "Secret",
        ("secret", "kubernetes secret"),
        "A Kubernetes Secret is an object for storing sensitive values such as tokens, passwords, certificates, and registry credentials.",
        "Secrets can be mounted into Pods or exposed as environment variables, and should still be protected with RBAC and encryption at rest.",
        "",
        "A Secret is not automatically a complete security boundary; access control still matters.",
    ),
    Definition(
        "Namespace",
        ("namespace", "kubernetes namespace"),
        "A Kubernetes Namespace is a logical partition inside a cluster for grouping and isolating resources.",
        "Namespaces help organize workloads, RBAC, quotas, policies, and multi-team environments.",
        "",
        "A Namespace is a logical scope; it is not a separate cluster.",
    ),
    Definition(
        "Node",
        ("node", "kubernetes node"),
        "A Kubernetes Node is a worker machine, physical or virtual, that runs Pods for the cluster.",
        "Nodes run components such as kubelet, a container runtime, and networking agents.",
        "",
        "A Node runs Pods; a Pod runs containers.",
    ),
    Definition(
        "PVC",
        ("pvc", "persistentvolumeclaim", "persistent volume claim"),
        "A PersistentVolumeClaim (PVC) is a Kubernetes request for persistent storage by a workload.",
        "A PVC binds to a PersistentVolume directly or through dynamic provisioning via a StorageClass.",
        "",
        "A PVC is the claim/request; a PV is the actual provisioned storage resource.",
    ),
    Definition(
        "PV",
        ("pv", "persistentvolume", "persistent volume"),
        "A PersistentVolume (PV) is a Kubernetes storage resource that represents actual persistent storage available to the cluster.",
        "PVs can be manually created or dynamically provisioned by a storage driver.",
        "",
        "A PV is the storage resource; a PVC is the workload's request for that storage.",
    ),
    Definition(
        "HPA",
        ("hpa", "horizontalpodautoscaler", "horizontal pod autoscaler"),
        "A HorizontalPodAutoscaler (HPA) is a Kubernetes controller that automatically changes the number of Pod replicas based on metrics.",
        "It commonly scales Deployments or StatefulSets using CPU, memory, or custom metrics.",
        "",
        "HPA changes replica count; it does not resize individual containers.",
    ),
    Definition(
        "PDB",
        ("pdb", "poddisruptionbudget", "pod disruption budget"),
        "A PodDisruptionBudget (PDB) is a Kubernetes policy that limits voluntary disruptions to matching Pods.",
        "It helps preserve availability during node drains, upgrades, and planned maintenance.",
        "",
        "A PDB does not prevent involuntary failures such as crashes or node loss.",
    ),
    Definition(
        "RBAC",
        ("rbac", "role based access control", "role-based access control"),
        "RBAC is Kubernetes role-based access control for deciding which users, groups, and service accounts can perform actions on resources.",
        "It is implemented with Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings.",
        "",
        "RBAC controls API permissions; NetworkPolicy controls traffic.",
    ),
    Definition(
        "ServiceAccount",
        ("serviceaccount", "service account", "kubernetes serviceaccount"),
        "A Kubernetes ServiceAccount is an identity used by Pods and controllers to authenticate to the Kubernetes API.",
        "RBAC bindings determine what that identity can read or change.",
        "",
        "A ServiceAccount is an identity; RBAC grants permissions to it.",
    ),
    Definition(
        "NetworkPolicy",
        ("networkpolicy", "network policy"),
        "A Kubernetes NetworkPolicy is a rule object that controls allowed network traffic to or from selected Pods.",
        "It requires a compatible CNI plugin to enforce the policy.",
        "",
        "NetworkPolicy governs Pod traffic; RBAC governs Kubernetes API permissions.",
    ),
    Definition(
        "Helm",
        ("helm", "helm chart"),
        "Helm is the package manager for Kubernetes applications.",
        "It uses charts to template, install, upgrade, rollback, and uninstall groups of Kubernetes resources.",
        "Example: `helm upgrade --install my-app ./chart -n prod`.",
        "Helm packages Kubernetes YAML; it does not replace Kubernetes.",
    ),
    Definition(
        "Argo CD",
        ("argocd", "argo cd", "argo"),
        "Argo CD is a GitOps continuous delivery controller for Kubernetes.",
        "It watches Git repositories and reconciles declared application manifests into one or more clusters.",
        "",
        "Argo CD syncs desired state; Helm can be one of the manifest sources it deploys.",
    ),
    Definition(
        "OpenTelemetry",
        ("opentelemetry", "otel", "open telemetry"),
        "OpenTelemetry is an open standard and toolkit for collecting telemetry data such as traces, metrics, and logs.",
        "It provides APIs, SDKs, semantic conventions, and collectors so observability data can be sent to backends such as Jaeger, Tempo, Prometheus, or commercial platforms.",
        "",
        "OpenTelemetry collects and exports telemetry; Jaeger and Tempo store/query traces.",
    ),
    Definition(
        "Jaeger",
        ("jaeger", "jaeger tracing"),
        "Jaeger is an open-source distributed tracing backend for storing, querying, and visualizing traces.",
        "It helps engineers understand request paths, latency, errors, and service dependencies across distributed systems.",
        "",
        "Jaeger is a tracing backend; OpenTelemetry is the instrumentation and collection standard.",
    ),
    Definition(
        "Prometheus",
        ("prometheus", "prometheus monitoring"),
        "Prometheus is an open-source monitoring and alerting system built around time-series metrics.",
        "It scrapes metrics endpoints, stores samples with labels, evaluates PromQL queries, and fires alerts through Alertmanager.",
        "",
        "Prometheus is primarily metrics-focused; Grafana is commonly used to visualize its data.",
    ),
    Definition(
        "Grafana",
        ("grafana", "grafana cloud"),
        "Grafana is an observability visualization and dashboard platform.",
        "It connects to data sources such as Prometheus, Loki, Tempo, Elasticsearch, and cloud services to build dashboards, alerts, and exploratory views.",
        "",
        "Grafana visualizes and correlates data; Prometheus stores/query metrics.",
    ),
)


_DEFINITION_BY_ALIAS: Dict[str, Definition] = {
    _norm(alias): definition for definition in DEFINITIONS for alias in (definition.canonical, *definition.aliases)
}


PARENT_DRIFT: Dict[str, tuple[str, ...]] = {
    "dockerfile": ("docker is", "docker provides", "docker popularized"),
    "kubernetes deployment": ("kubernetes is",),
    "deployment": ("kubernetes is",),
    "pod": ("containers are", "a container is"),
    "openshift route": ("networking is",),
    "trace": ("observability is",),
    "pvc": ("storage is",),
    "service": ("networking is",),
}


def extract_definition_subject(question: str) -> str:
    q = (question or "").strip()
    patterns = (
        r"^\s*(?:what\s+(?:is|are)|define|describe|explain|tell\s+me\s+about)\s+(.+?)\s*\??\s*$",
        r"^\s*(.+?)\s+(?:meaning|definition)\s*\??\s*$",
    )
    for pattern in patterns:
        match = re.match(pattern, q, flags=re.IGNORECASE)
        if match:
            subject = match.group(1).strip(" .?!")
            subject = re.sub(r"^(?:a|an|the)\s+", "", subject, flags=re.IGNORECASE)
            return subject
    return ""


def lookup_definition(question_or_subject: str) -> Optional[Definition]:
    subject = extract_definition_subject(question_or_subject) or question_or_subject
    return _DEFINITION_BY_ALIAS.get(_norm(subject))


def render_definition_answer(question_or_subject: str) -> str:
    definition = lookup_definition(question_or_subject)
    if not definition:
        return ""
    parts = [
        definition.first_sentence,
        "",
        definition.body,
    ]
    if definition.example:
        parts.extend(["", "**Example:**", definition.example])
    if definition.compare:
        parts.extend(["", definition.compare])
    parts.extend(
        [
            "",
            "**Evidence source:** deterministic local definition catalog",
            f"**Timestamp:** {_ts()}",
            "**Confidence:** high",
            "**Data mode:** GENERATED (deterministic reference answer, not live cluster data)",
        ]
    )
    return "\n".join(parts)


def is_definition_question(question: str) -> bool:
    return bool(extract_definition_subject(question))


def first_sentence(text: str) -> str:
    clean = re.sub(r"\s+", " ", (text or "").strip())
    match = re.search(r"(.+?[.!?])(?:\s|$)", clean)
    return match.group(1).strip() if match else clean


def validate_definition_answer(question: str, answer: str) -> tuple[bool, str]:
    definition = lookup_definition(question)
    if not definition:
        return True, ""
    head = first_sentence(answer).lower()
    canonical_norm = _norm(definition.canonical)
    canonical_words = canonical_norm.split()
    short = canonical_words[-1] if canonical_words else canonical_norm
    acceptable_names: Iterable[str] = {
        definition.canonical.lower(),
        canonical_norm,
        short,
        *[alias.lower() for alias in definition.aliases],
    }
    if not any(
        head.startswith(f"{name} is ")
        or head.startswith(f"a {name} is ")
        or head.startswith(f"an {name} is ")
        or head.startswith(f"{name} are ")
        for name in acceptable_names
    ):
        return False, "first sentence does not directly define the requested term"
    answer_l = (answer or "").lower()
    for drift in PARENT_DRIFT.get(canonical_norm, ()) + PARENT_DRIFT.get(short, ()):
        if answer_l.startswith(drift):
            return False, f"parent concept drift detected: {drift}"
    return True, ""
