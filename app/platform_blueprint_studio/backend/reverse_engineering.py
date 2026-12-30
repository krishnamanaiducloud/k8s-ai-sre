"""Reverse engineering engine for existing architecture inputs."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore

from .models import add_edge, add_group, add_node, edge, empty_graph, group, node, stable_id, slug


K8S_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "Service",
    "Ingress",
    "Route",
    "PersistentVolumeClaim",
    "StorageClass",
    "NetworkPolicy",
    "ConfigMap",
    "Secret",
    "ServiceAccount",
    "HorizontalPodAutoscaler",
    "PodDisruptionBudget",
}


def _load_yaml_documents(text: str) -> List[Dict[str, Any]]:
    if not yaml:
        return []
    docs = []
    samples = [text, re.sub(r"\{\{.*?\}\}", "templated", text or "", flags=re.S)]
    for sample in samples:
        docs = []
        try:
            for doc in yaml.safe_load_all(sample):
                if isinstance(doc, dict):
                    docs.append(doc)
        except Exception:
            continue
        if docs:
            return docs
    return docs


def _selector_key(labels: Dict[str, Any] | None) -> str:
    labels = labels or {}
    pairs = [f"{k}={v}" for k, v in sorted(labels.items())]
    return ",".join(pairs)


def reverse_kubernetes(text: str, source_type: str = "kubernetes-yaml") -> Dict[str, Any]:
    graph = empty_graph(
        source_type=source_type, diagram_type="kubernetes", title="Reverse Engineered Kubernetes Architecture"
    )
    platform_group = stable_id("reverse-engineered-cluster", prefix="grp")
    add_group(graph, group(platform_group, "Reverse Engineered Cluster", "kubernetes", []))
    docs = _load_yaml_documents(text)
    service_selectors: Dict[str, str] = {}
    workload_labels: Dict[str, str] = {}
    pvc_nodes: List[str] = []

    for doc in docs:
        kind = str(doc.get("kind") or "")
        if not kind:
            continue
        meta = doc.get("metadata") or {}
        name = str(meta.get("name") or kind)
        namespace = str(meta.get("namespace") or "default")
        node_id = stable_id(namespace, kind, name, prefix="n")
        category = "kubernetes"
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"):
            category = "app"
        elif kind in ("Service", "Ingress", "Route"):
            category = "network"
        elif kind in ("PersistentVolumeClaim", "StorageClass"):
            category = "storage"
        elif kind in ("NetworkPolicy", "Secret", "ServiceAccount"):
            category = "security"
        add_node(
            graph,
            node(
                node_id,
                f"{namespace}/{name}",
                slug(kind),
                category,
                platform_group,
                platform="kubernetes",
                metadata={"kind": kind, "namespace": namespace, "raw_name": name},
            ),
        )

        spec = doc.get("spec") or {}
        if kind == "Service":
            service_selectors[node_id] = _selector_key(spec.get("selector") or {})
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"):
            labels = ((spec.get("template") or {}).get("metadata") or {}).get("labels") or {}
            workload_labels[node_id] = _selector_key(labels)
            replicas = spec.get("replicas")
            graph["nodes"][-1]["metadata"]["replicas"] = (
                replicas if replicas is not None else (1 if kind == "Deployment" else None)
            )
            volumes = ((spec.get("template") or {}).get("spec") or {}).get("volumes") or []
            for volume in volumes:
                claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
                if claim:
                    pvc_id = stable_id(namespace, "PersistentVolumeClaim", claim, prefix="n")
                    add_edge(graph, edge(node_id, pvc_id, "mounts", "storage"))
        if kind == "PersistentVolumeClaim":
            pvc_nodes.append(node_id)
        if kind in ("Ingress", "Route"):
            targets = []
            if kind == "Ingress":
                for rule in spec.get("rules") or []:
                    http = rule.get("http") or {}
                    for path in http.get("paths") or []:
                        svc = ((path.get("backend") or {}).get("service") or {}).get("name")
                        if svc:
                            targets.append(svc)
            else:
                target = (spec.get("to") or {}).get("name")
                if target:
                    targets.append(target)
            for target in targets:
                target_id = stable_id(namespace, "Service", target, prefix="n")
                add_edge(graph, edge(node_id, target_id, "routes", "ingress"))

    for svc_id, selector in service_selectors.items():
        if not selector:
            continue
        for workload_id, labels in workload_labels.items():
            if selector and selector in labels:
                add_edge(graph, edge(svc_id, workload_id, "selects pods", "service-selector"))

    graph["metadata"]["resource_count"] = len(docs)
    graph["metadata"]["detected_kinds"] = sorted({str(d.get("kind")) for d in docs if d.get("kind")})
    return graph


def reverse_terraform(text: str) -> Dict[str, Any]:
    graph = empty_graph(
        source_type="terraform", diagram_type="infrastructure", title="Reverse Engineered Terraform Architecture"
    )
    root = stable_id("terraform-root", prefix="grp")
    add_group(graph, group(root, "Terraform Infrastructure", "terraform", []))
    resources = re.findall(r'resource\s+"([^"]+)"\s+"([^"]+)"', text or "")
    prev = ""
    for provider_type, name in resources:
        nid = stable_id(provider_type, name, prefix="n")
        category = (
            "data"
            if any(x in provider_type for x in ("db", "rds", "redis", "s3", "storage", "kafka"))
            else "infrastructure"
        )
        add_node(
            graph,
            node(
                nid,
                f"{provider_type}.{name}",
                provider_type,
                category,
                root,
                metadata={"terraform_type": provider_type},
            ),
        )
        if prev:
            add_edge(graph, edge(prev, nid, "declared with", "terraform-reference"))
        prev = nid
    return graph


def reverse_compose(text: str) -> Dict[str, Any]:
    graph = empty_graph(
        source_type="docker-compose", diagram_type="docker", title="Reverse Engineered Docker Compose Architecture"
    )
    root = stable_id("compose-project", prefix="grp")
    add_group(graph, group(root, "Docker Compose Project", "docker-compose", []))
    docs = _load_yaml_documents(text)
    compose = docs[0] if docs else {}
    services = (compose.get("services") or {}) if isinstance(compose, dict) else {}
    for name, spec in services.items():
        nid = stable_id("compose", name, prefix="n")
        add_node(
            graph,
            node(
                nid,
                str(name),
                "compose-service",
                "docker",
                root,
                metadata={"image": (spec or {}).get("image"), "build": (spec or {}).get("build")},
            ),
        )
        for dep in (spec or {}).get("depends_on") or []:
            add_edge(graph, edge(nid, stable_id("compose", dep, prefix="n"), "depends_on", "dependency"))
    return graph


def reverse_dockerfile(text: str) -> Dict[str, Any]:
    graph = empty_graph(
        source_type="dockerfile", diagram_type="docker", title="Reverse Engineered Dockerfile Architecture"
    )
    root = stable_id("dockerfile", prefix="grp")
    add_group(graph, group(root, "Dockerfile Build Graph", "docker", []))
    stages = re.findall(r"(?im)^\s*FROM\s+([^\s]+)(?:\s+AS\s+([a-zA-Z0-9_.-]+))?", text or "")
    prev = ""
    for i, (image, alias) in enumerate(stages):
        label = alias or ("runtime" if i == len(stages) - 1 else f"stage-{i + 1}")
        nid = stable_id("dockerfile", label, prefix="n")
        add_node(
            graph, node(nid, label, "docker-stage", "docker", root, metadata={"base_image": image, "stage_index": i})
        )
        if prev:
            add_edge(graph, edge(prev, nid, "copies artifacts", "image-flow"))
        prev = nid
    for match in re.findall(r"(?im)^\s*COPY\s+--from=([^\s]+)\s+([^\s]+)\s+([^\s]+)", text or ""):
        from_stage, source, target = match
        source_id = stable_id("dockerfile", from_stage, prefix="n")
        target_id = prev
        if target_id:
            add_edge(graph, edge(source_id, target_id, f"{source} -> {target}", "artifact-copy"))
    return graph


def reverse_engineer(text: str, source_type: str = "auto") -> Dict[str, Any]:
    sample = text or ""
    stype = (source_type or "auto").lower()
    if stype == "auto":
        if re.search(r"(?im)^\s*FROM\s+\S+", sample):
            stype = "dockerfile"
        elif "resource " in sample and "{" in sample:
            stype = "terraform"
        elif "services:" in sample:
            stype = "docker-compose"
        else:
            stype = "kubernetes-yaml"
    if stype in ("kubernetes", "kubernetes-yaml", "helm", "openshift-template"):
        return reverse_kubernetes(sample, stype)
    if stype == "terraform":
        return reverse_terraform(sample)
    if stype in ("docker-compose", "compose"):
        return reverse_compose(sample)
    if stype == "dockerfile":
        return reverse_dockerfile(sample)
    return reverse_kubernetes(sample, stype)
