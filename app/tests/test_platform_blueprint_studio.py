from __future__ import annotations

import os
import sys


_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)


import platform_blueprint_studio as studio
from intent_router import detect_intent


def test_generate_openshift_airflow_blueprint_outputs_all_formats():
    result = studio.generate_blueprint(
        {
            "prompt": "Generate architecture for Airflow running on OpenShift using CNPG, Redis, Kafka, Dynatrace and OpenTelemetry.",
            "use_ai": False,
        }
    )

    graph = result["architecture_json"]
    labels = {n["label"] for n in graph["nodes"]}
    types = {n["type"] for n in graph["nodes"]}

    assert result["ok"] is True
    assert set(graph) == {"nodes", "edges", "groups", "metadata"}
    assert "Airflow Webserver" in labels
    assert "CloudNativePG" in labels
    assert "Redis" in labels
    assert "Kafka" in labels
    assert "OpenShift Route" in labels
    assert "security-context" in types
    assert result["svg"].startswith("<svg")
    assert result["png"].startswith("data:image/png;base64,")
    assert result["pdf"].startswith("data:application/pdf;base64,")
    assert "flowchart LR" in result["mermaid"]
    assert "@startuml" in result["plantuml"]
    assert "<mxfile" in result["drawio"]
    assert result["react_flow"]["nodes"]
    assert 0 <= result["validation"]["score"] <= 100
    assert result["cost"]["monthly_total"] > 0


def test_reverse_engineer_kubernetes_yaml_builds_edges_and_validation():
    yaml_text = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: demo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
      - name: api
        image: example/api:1.0.0
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: demo
spec:
  selector:
    app: api
  ports:
  - port: 80
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: demo
spec:
  rules:
  - http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: api
            port:
              number: 80
"""
    result = studio.reverse_engineer({"source_text": yaml_text, "source_type": "kubernetes-yaml"})
    graph = result["architecture_json"]
    edge_types = {e["type"] for e in graph["edges"]}

    assert graph["metadata"]["resource_count"] == 3
    assert "Deployment" in graph["metadata"]["detected_kinds"]
    assert "service-selector" in edge_types
    assert "ingress" in edge_types
    assert any(f["title"] == "Missing HPA/KEDA" for f in result["validation"]["findings"])


def test_render_validate_cost_and_diff_are_deterministic():
    current = studio.generate_blueprint(
        {
            "prompt": "Generate generic Kubernetes architecture for microservices with Redis.",
            "use_ai": False,
        }
    )["architecture_json"]
    target = studio.generate_blueprint(
        {
            "prompt": "Generate EKS architecture for microservices with Redis, Kafka, Vault, ArgoCD and Istio.",
            "use_ai": False,
        }
    )["architecture_json"]

    rendered = studio.render_architecture({"architecture_json": current, "cloud_provider": "aws"})
    validation = studio.validate_architecture({"architecture_json": current})
    cost = studio.estimate_cost({"architecture_json": current, "cloud_provider": "aws"})
    diff = studio.compare_architectures({"current_architecture": current, "target_architecture": target})

    assert rendered["svg"].startswith("<svg")
    assert validation["validation"]["findings"]
    assert cost["cost"]["monthly_total"] > 0
    assert diff["diff"]["summary"]["added_nodes"] > 0
    assert diff["migration_plan"]
    assert diff["risk_report"]["level"] in {"low", "medium", "high"}


def test_intent_router_sends_design_prompts_to_blueprint_studio():
    assert detect_intent("Generate EKS architecture for Spring Boot microservices")["primary"] == "platform_blueprint"
    assert detect_intent("security architecture for OpenShift with Vault and RBAC")["primary"] == "platform_blueprint"
    assert detect_intent("show live service topology")["primary"] == "topology"
