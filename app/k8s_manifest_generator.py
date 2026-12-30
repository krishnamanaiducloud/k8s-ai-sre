"""Generate companion Kubernetes and compose manifests."""

from __future__ import annotations

import re
from typing import Any, Dict


def _name(value: Any) -> str:
    text = str(value or "app").lower()
    text = re.sub(r"[^a-z0-9-]+", "-", text).strip("-")
    return text or "app"


def _image(spec: Dict[str, Any]) -> str:
    return f"{_name(spec.get('app_name'))}:${{IMAGE_VERSION:-latest}}"


def _env_yaml(spec: Dict[str, Any], indent: str = "        ") -> str:
    env = spec.get("env_vars") or {}
    if not env:
        return ""
    lines = [indent + "env:"]
    for key, val in env.items():
        lines.extend([indent + f"  - name: {key}", indent + f'    value: "{str(val).replace('"', '\\"')}"'])
    return "\n".join(lines) + "\n"


def _platform_notes(spec: Dict[str, Any]) -> str:
    platform = str(spec.get("target_platform") or "generic").lower()
    if platform in ("eks", "aks", "gke"):
        return f"# {platform.upper()} note: this manifest intentionally stays standard Kubernetes; configure registry auth, ingress class, and workload identity outside the image."
    if platform in ("rke", "rke2", "rancher"):
        return "# Rancher/RKE note: this manifest is portable; apply cluster-specific ingress class and PSA settings through namespace policy."
    if platform == "k3s":
        return "# K3s note: Service and Ingress are standard; adjust ingressClassName if using Traefik."
    if platform == "bare-metal":
        return "# Bare-metal note: expose the Service through your load balancer, MetalLB, or ingress controller."
    if platform == "openshift":
        return (
            "# OpenShift note: restricted SCC random UID compatibility is supported; use route.yaml for edge exposure."
        )
    return "# Generic Kubernetes manifest."


def generate_manifests(spec: Dict[str, Any], security_context_yaml: str) -> Dict[str, str]:
    app = _name(spec.get("app_name"))
    port = int(spec.get("port") or 8080)
    image = _image(spec)
    health_path = str(spec.get("health_path") or "/healthz")
    if not health_path.startswith("/"):
        health_path = "/" + health_path
    read_only = "true" if spec.get("read_only_rootfs", True) else "false"
    random_uid = bool(spec.get("target_platform") == "openshift" and spec.get("random_uid_compatible", True))
    uid_lines = (
        ""
        if random_uid
        else f"""
          runAsUser: {int(spec.get("uid") or 10001)}
          runAsGroup: {int(spec.get("gid") or 10001)}
          fsGroup: {int(spec.get("gid") or 10001)}"""
    )
    env = _env_yaml(spec)
    tmp_mounts = """
          volumeMounts:
            - name: tmp
              mountPath: /tmp
          volumes:
            - name: tmp
              emptyDir: {}"""
    deployment = f"""{_platform_notes(spec)}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app}
  labels:
    app.kubernetes.io/name: {app}
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: {app}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: {app}
    spec:
      securityContext:{uid_lines}
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: {app}
          image: {image}
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: {port}
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: {read_only}
            capabilities:
              drop: ["ALL"]
{env.rstrip()}
          readinessProbe:
            httpGet:
              path: {health_path}
              port: http
            initialDelaySeconds: 5
            periodSeconds: 10
          livenessProbe:
            httpGet:
              path: {health_path}
              port: http
            initialDelaySeconds: 15
            periodSeconds: 20{tmp_mounts}
"""
    service = f"""apiVersion: v1
kind: Service
metadata:
  name: {app}
  labels:
    app.kubernetes.io/name: {app}
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: {app}
  ports:
    - name: http
      port: {port}
      targetPort: http
"""
    ingress = f"""apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {app}
  annotations:
    nginx.ingress.kubernetes.io/proxy-read-timeout: "60"
spec:
  rules:
    - host: {app}.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: {app}
                port:
                  name: http
"""
    route = f"""apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: {app}
  labels:
    app.kubernetes.io/name: {app}
spec:
  to:
    kind: Service
    name: {app}
  port:
    targetPort: http
  tls:
    termination: edge
    insecureEdgeTerminationPolicy: Redirect
"""
    compose = f"""services:
  {app}:
    image: {image}
    build:
      context: .
      dockerfile: Dockerfile
    ports:
      - "{port}:{port}"
    environment:
      PORT: "{port}"
    read_only: {str(spec.get("read_only_rootfs", True)).lower()}
    tmpfs:
      - /tmp
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
"""
    return {
        "deployment_yaml": deployment,
        "service_yaml": service,
        "ingress_yaml": ingress,
        "route_yaml": route if spec.get("target_platform") == "openshift" or spec.get("include_route") else "",
        "docker_compose": compose,
        "security_context_yaml": security_context_yaml,
    }
