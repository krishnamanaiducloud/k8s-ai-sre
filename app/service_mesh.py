"""
Service Mesh Intelligence — Deep Istio/Linkerd analysis.

Capabilities:
- mTLS coverage audit (which connections are unencrypted)
- Traffic splitting / canary analysis
- Circuit breaker status
- Retry budget analysis
- Sidecar injection coverage
- Service mesh health scoring
"""

import json
import logging
import os
import subprocess
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("SERVICE_MESH_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_analysis: Optional[Dict] = None

# Use the WSL-aware kubectl wrapper for Windows compatibility
try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None


def _kubectl(cmd: str, timeout: int = 15, max_output: Optional[int] = None) -> str:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=timeout, max_output=max_output)
            # Normalize empty/error responses so callers can use simple
            # `if not _kubectl(...).startswith("ERROR")` checks.
            #
            # kubectl_tool returns:
            #   - "COMMAND:\nEXIT_CODE: …" block on non-zero exit (failure)
            #   - "(no output)" literal when exit-code is 0 but stdout was empty
            #     (e.g. `kubectl get pods -n <missing-ns> -o name` succeeds but
            #     returns nothing). Treat that as empty so detect_mesh() doesn't
            #     count missing meshes as installed.
            #   - "" on truly empty (race / timeout edge case)
            if not raw or raw.startswith("COMMAND:") or raw.strip() == "(no output)":
                return f"ERROR: {raw or 'empty response'}"
            return raw
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else f"ERROR: {r.stderr.strip()}"
    except Exception as e:
        return f"ERROR: {e}"


def _kubectl_json(cmd: str, timeout: int = 15) -> Optional[Dict]:
    # max_output=0 → disable truncation so large JSON responses (e.g. gateways,
    # virtualservices with big specs) are not cut mid-document and rejected by
    # json.loads().
    raw = _kubectl(cmd, timeout, max_output=0)
    if raw.startswith("ERROR:"):
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def _service_key_for_host(host: str, namespace: str, namespaces: set[str]) -> Tuple[Optional[str], bool]:
    """Resolve an Istio destination host into a Kubernetes Service key.

    Returns (namespace/name, is_cluster_internal). External DNS names are
    deliberately ignored so we do not flag `api.example.com` as a missing
    service named `api` in namespace `example`.
    """
    host = (host or "").strip().rstrip(".")
    if not host or "*" in host or "/" in host:
        return None, False

    parts = host.split(".")
    if len(parts) == 1:
        return f"{namespace}/{parts[0]}", True

    # service.namespace.svc[.cluster.local]
    if len(parts) >= 3 and parts[2] == "svc":
        return f"{parts[1]}/{parts[0]}", True

    # service.svc is uncommon but still namespace-local in practice.
    if len(parts) >= 2 and parts[1] == "svc":
        return f"{namespace}/{parts[0]}", True

    # service.namespace. Only treat it as internal if namespace is known.
    if len(parts) == 2 and parts[1] in namespaces:
        return f"{parts[1]}/{parts[0]}", True

    return None, False


def _endpoint_ready_map_from_items(endpoints: List[Dict[str, Any]]) -> Dict[str, bool]:
    ready: Dict[str, bool] = {}
    for ep in endpoints:
        meta = ep.get("metadata", {}) or {}
        key = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        ready[key] = any((subset.get("addresses") or []) for subset in (ep.get("subsets") or []))
    return ready


def _labels_match(selector: Dict[str, str], labels: Dict[str, str]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _matching_pod_count(
    pods_by_ns: Dict[str, List[Dict[str, str]]],
    namespace: str,
    selector: Dict[str, str],
    subset_labels: Optional[Dict[str, str]] = None,
) -> int:
    required = dict(selector or {})
    required.update(subset_labels or {})
    return sum(1 for labels in pods_by_ns.get(namespace, []) if _labels_match(required, labels))


def _gateway_ref_key(ref: str, namespace: str) -> Optional[str]:
    ref = (ref or "").strip()
    if not ref or ref == "mesh":
        return None
    if "/" in ref:
        ns, name = ref.split("/", 1)
        return f"{ns}/{name}" if ns and name else None
    return f"{namespace}/{ref}"


# MeshDetection


def detect_mesh() -> Dict:
    """Detect all service meshes installed in the cluster."""
    meshes = []

    # Check Istio
    istio_pods = _kubectl("kubectl get pods -n istio-system -o name 2>/dev/null")
    if istio_pods and not istio_pods.startswith("ERROR") and istio_pods.strip():
        ver = _kubectl(
            "kubectl get deployment istiod -n istio-system -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null"
        )
        meshes.append(
            {"mesh": "istio", "namespace": "istio-system", "version": ver.split(":")[-1] if ":" in ver else "unknown"}
        )

    # Check Linkerd
    linkerd_pods = _kubectl("kubectl get pods -n linkerd -o name 2>/dev/null")
    if linkerd_pods and not linkerd_pods.startswith("ERROR") and linkerd_pods.strip():
        meshes.append({"mesh": "linkerd", "namespace": "linkerd", "version": "detected"})

    # Check Consul
    consul_pods = _kubectl("kubectl get pods -n consul -o name 2>/dev/null")
    if not consul_pods or consul_pods.startswith("ERROR"):
        consul_pods = _kubectl("kubectl get pods -l app=consul -A -o name 2>/dev/null")
    if consul_pods and not consul_pods.startswith("ERROR") and consul_pods.strip():
        meshes.append({"mesh": "consul", "namespace": "consul", "version": "detected"})

    # Check Kong
    kong_pods = _kubectl("kubectl get pods -n kong -o name 2>/dev/null")
    if not kong_pods or kong_pods.startswith("ERROR"):
        kong_pods = _kubectl("kubectl get pods -l app.kubernetes.io/name=kong -A -o name 2>/dev/null")
    if kong_pods and not kong_pods.startswith("ERROR") and kong_pods.strip():
        meshes.append({"mesh": "kong", "namespace": "kong", "version": "detected"})

    # Check Traefik
    traefik_pods = _kubectl("kubectl get pods -n traefik -o name 2>/dev/null")
    if not traefik_pods or traefik_pods.startswith("ERROR"):
        traefik_pods = _kubectl("kubectl get pods -l app.kubernetes.io/name=traefik -A -o name 2>/dev/null")
    if traefik_pods and not traefik_pods.startswith("ERROR") and traefik_pods.strip():
        meshes.append({"mesh": "traefik", "namespace": "traefik", "version": "detected"})

    # Check Nginx Ingress
    nginx_pods = _kubectl("kubectl get pods -l app.kubernetes.io/name=ingress-nginx -A -o name 2>/dev/null")
    if nginx_pods and not nginx_pods.startswith("ERROR") and nginx_pods.strip():
        meshes.append({"mesh": "nginx-ingress", "namespace": "ingress-nginx", "version": "detected"})

    # Check Istio Ambient mode (ztunnel + waypoint proxies)
    ztunnel_pods = _kubectl("kubectl get pods -n istio-system -l app=ztunnel -o name 2>/dev/null")
    ambient_detected = bool(ztunnel_pods and not ztunnel_pods.startswith("ERROR") and ztunnel_pods.strip())
    waypoint_pods = _kubectl(
        "kubectl get pods -A -l gateway.istio.io/managed=istio.io-mesh-controller -o name 2>/dev/null"
    )
    waypoint_detected = bool(waypoint_pods and not waypoint_pods.startswith("ERROR") and waypoint_pods.strip())
    if ambient_detected:
        # Tag existing istio entry or add new one
        found = False
        for m in meshes:
            if m["mesh"] == "istio":
                m["ambient_mode"] = True
                m["ztunnel"] = True
                m["waypoint_proxies"] = waypoint_detected
                found = True
                break
        if not found:
            ver = _kubectl(
                "kubectl get daemonset ztunnel -n istio-system -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null"
            )
            meshes.append(
                {
                    "mesh": "istio-ambient",
                    "namespace": "istio-system",
                    "version": ver.split(":")[-1] if ":" in ver else "unknown",
                    "ambient_mode": True,
                    "ztunnel": True,
                    "waypoint_proxies": waypoint_detected,
                }
            )

    # Build `primary` as a NEW dict (not a reference to meshes[0]) so that
    # assigning all_meshes below doesn't create a self-referential cycle.
    # Without this copy, `primary is meshes[0]` and `primary["all_meshes"] = meshes`
    # produces `meshes[0]["all_meshes"][0] is meshes[0]` — a cycle that makes
    # FastAPI's JSON serializer raise `ValueError: Circular reference detected`,
    # which surfaces in the UI as a blank Service Mesh tab (the analyze POST
    # returns 500 → frontend treats it as 'no data').
    primary = dict(meshes[0]) if meshes else {"mesh": "none", "version": "", "namespace": ""}
    primary["all_meshes"] = meshes
    primary["mesh_count"] = len(meshes)
    primary["ambient_mode"] = ambient_detected
    primary["waypoint_proxies"] = waypoint_detected
    return primary


def detect_mesh_crds() -> Dict:
    """Detect mesh-related CRDs and Gateway API resources."""
    result = {
        "gateway_api": [],
        "istio_crds": [],
        "consul_crds": [],
        "kong_crds": [],
        "traefik_crds": [],
        "other_mesh_crds": [],
    }

    crds = _kubectl_json("kubectl get crds -o json 2>/dev/null")
    if not crds:
        return result

    for crd in crds.get("items", []):
        name = crd.get("metadata", {}).get("name", "")
        group = crd.get("spec", {}).get("group", "")
        kind = crd.get("spec", {}).get("names", {}).get("kind", "")
        gl = group.lower()

        entry = {"name": name, "group": group, "kind": kind}
        if "gateway.networking.k8s.io" in gl:
            result["gateway_api"].append(entry)
        elif "networking.istio.io" in gl or "security.istio.io" in gl or "telemetry.istio.io" in gl:
            result["istio_crds"].append(entry)
        elif "consul.hashicorp.com" in gl:
            result["consul_crds"].append(entry)
        elif "konghq.com" in gl or "configuration.konghq.com" in gl:
            result["kong_crds"].append(entry)
        elif "traefik" in gl:
            result["traefik_crds"].append(entry)
        elif any(x in gl for x in ["linkerd", "getambassador", "projectcontour"]):
            result["other_mesh_crds"].append(entry)

    return result


def detect_gateway_resources() -> Dict:
    """Detect Gateway API resources (Gateway, HTTPRoute, etc.)."""
    result = {"gateways": [], "httproutes": [], "grpcroutes": [], "tcproutes": []}

    for resource, key in [
        ("gateways.gateway.networking.k8s.io", "gateways"),
        ("httproutes.gateway.networking.k8s.io", "httproutes"),
        ("grpcroutes.gateway.networking.k8s.io", "grpcroutes"),
        ("tcproutes.gateway.networking.k8s.io", "tcproutes"),
    ]:
        data = _kubectl_json(f"kubectl get {resource} -A -o json 2>/dev/null")
        if data:
            for item in data.get("items", []):
                meta = item.get("metadata", {})
                spec = item.get("spec", {})
                result[key].append(
                    {
                        "name": meta.get("name", ""),
                        "namespace": meta.get("namespace", ""),
                        "spec_summary": {k: v for k, v in list(spec.items())[:5]},
                    }
                )

    return result


def detect_istio_resources() -> Dict:
    """Detect Istio-specific resources: VS, GW, DR, SE, AuthZ."""
    result = {
        "virtual_services": [],
        "gateways": [],
        "destination_rules": [],
        "service_entries": [],
        "authorization_policies": [],
        "envoy_filters": [],
    }

    resources = [
        ("virtualservices.networking.istio.io", "virtual_services"),
        ("gateways.networking.istio.io", "gateways"),
        ("destinationrules.networking.istio.io", "destination_rules"),
        ("serviceentries.networking.istio.io", "service_entries"),
        ("authorizationpolicies.security.istio.io", "authorization_policies"),
        ("envoyfilters.networking.istio.io", "envoy_filters"),
    ]
    for resource, key in resources:
        data = _kubectl_json(f"kubectl get {resource} -A -o json 2>/dev/null")
        if data:
            for item in data.get("items", []):
                meta = item.get("metadata", {})
                spec = item.get("spec", {})
                result[key].append(
                    {
                        "name": meta.get("name", ""),
                        "namespace": meta.get("namespace", ""),
                        "hosts": spec.get("hosts", spec.get("host", [])),
                        "spec_keys": list(spec.keys())[:8],
                    }
                )
    return result


def detect_consul_resources() -> Dict:
    """Detect Consul mesh resources."""
    result = {
        "service_defaults": [],
        "service_routers": [],
        "service_splitters": [],
        "service_intentions": [],
        "proxy_defaults": [],
    }
    resources = [
        ("servicedefaults.consul.hashicorp.com", "service_defaults"),
        ("servicerouters.consul.hashicorp.com", "service_routers"),
        ("servicesplitters.consul.hashicorp.com", "service_splitters"),
        ("serviceintentions.consul.hashicorp.com", "service_intentions"),
        ("proxydefaults.consul.hashicorp.com", "proxy_defaults"),
    ]
    for resource, key in resources:
        data = _kubectl_json(f"kubectl get {resource} -A -o json 2>/dev/null")
        if data:
            for item in data.get("items", []):
                meta = item.get("metadata", {})
                result[key].append({"name": meta.get("name", ""), "namespace": meta.get("namespace", "")})
    return result


def detect_traefik_resources() -> Dict:
    """Detect Traefik resources: IngressRoute, Middleware, etc."""
    result = {"ingress_routes": [], "middlewares": [], "tls_options": [], "services": []}
    resources = [
        ("ingressroutes.traefik.io", "ingress_routes"),
        ("ingressroutes.traefik.containo.us", "ingress_routes"),
        ("middlewares.traefik.io", "middlewares"),
        ("middlewares.traefik.containo.us", "middlewares"),
        ("tlsoptions.traefik.io", "tls_options"),
        ("traefikservices.traefik.io", "services"),
    ]
    for resource, key in resources:
        data = _kubectl_json(f"kubectl get {resource} -A -o json 2>/dev/null")
        if data:
            for item in data.get("items", []):
                meta = item.get("metadata", {})
                result[key].append({"name": meta.get("name", ""), "namespace": meta.get("namespace", "")})
    return result


def detect_kong_resources() -> Dict:
    """Detect Kong resources: KongIngress, KongPlugin, etc."""
    result = {"kong_plugins": [], "kong_consumers": [], "kong_ingresses": []}
    resources = [
        ("kongplugins.configuration.konghq.com", "kong_plugins"),
        ("kongconsumers.configuration.konghq.com", "kong_consumers"),
        ("kongingresses.configuration.konghq.com", "kong_ingresses"),
    ]
    for resource, key in resources:
        data = _kubectl_json(f"kubectl get {resource} -A -o json 2>/dev/null")
        if data:
            for item in data.get("items", []):
                meta = item.get("metadata", {})
                result[key].append({"name": meta.get("name", ""), "namespace": meta.get("namespace", "")})
    return result


def detect_unused_mesh_resources() -> List[Dict]:
    """Detect unused, orphaned, or unsafe mesh routing resources."""
    unused = []
    seen: set[Tuple[str, str, str, str]] = set()

    def add_issue(
        kind: str, namespace: str, name: str, reason: str, severity: str = "high", check_id: str = ""
    ) -> None:
        key = (kind, namespace, name, reason)
        if key in seen:
            return
        seen.add(key)
        unused.append(
            {
                "kind": kind,
                "name": name,
                "namespace": namespace,
                "reason": reason,
                "severity": severity,
                "check_id": check_id or reason.lower().replace(" ", "-")[:80],
            }
        )

    # Get all services
    svcs = _kubectl_json("kubectl get services -A -o json 2>/dev/null")
    svc_set = set()
    namespaces: set[str] = set()
    svc_selectors: Dict[str, Dict[str, str]] = {}
    if svcs:
        for s in svcs.get("items", []):
            ns = s.get("metadata", {}).get("namespace", "")
            name = s.get("metadata", {}).get("name", "")
            key = f"{ns}/{name}"
            svc_set.add(key)
            namespaces.add(ns)
            svc_selectors[key] = (s.get("spec", {}) or {}).get("selector", {}) or {}

    endpoints = _kubectl_json("kubectl get endpoints -A -o json 2>/dev/null") or {"items": []}
    endpoint_ready = _endpoint_ready_map_from_items(endpoints.get("items", []))

    pods = _kubectl_json("kubectl get pods -A -o json 2>/dev/null") or {"items": []}
    pod_labels_by_ns: Dict[str, List[Dict[str, str]]] = {}
    for pod in pods.get("items", []):
        meta = pod.get("metadata", {}) or {}
        pod_labels_by_ns.setdefault(meta.get("namespace", ""), []).append(meta.get("labels", {}) or {})

    gateways = _kubectl_json("kubectl get gateways.networking.istio.io -A -o json 2>/dev/null") or {"items": []}
    gateway_set = {
        f"{(item.get('metadata', {}) or {}).get('namespace', '')}/{(item.get('metadata', {}) or {}).get('name', '')}"
        for item in gateways.get("items", [])
    }

    dr = _kubectl_json("kubectl get destinationrules.networking.istio.io -A -o json 2>/dev/null")
    dr_subset_names_by_service: Dict[str, set[str]] = {}
    dr_subset_labels_by_service: Dict[str, Dict[str, Dict[str, str]]] = {}
    if dr:
        for item in dr.get("items", []):
            ns = item.get("metadata", {}).get("namespace", "")
            name = item.get("metadata", {}).get("name", "")
            host = item.get("spec", {}).get("host", "")
            service_key, internal = _service_key_for_host(host, ns, namespaces)
            if internal and service_key and service_key not in svc_set:
                add_issue(
                    "DestinationRule",
                    ns,
                    name,
                    f"References non-existent service '{host}'",
                    "high",
                    "destinationrule-missing-service",
                )
                continue
            if not service_key:
                continue
            subsets = item.get("spec", {}).get("subsets", []) or []
            dr_subset_names_by_service.setdefault(service_key, set()).update(
                sub.get("name", "") for sub in subsets if sub.get("name")
            )
            labels_by_subset = dr_subset_labels_by_service.setdefault(service_key, {})
            svc_selector = svc_selectors.get(service_key, {})
            svc_ns = service_key.split("/", 1)[0]
            for sub in subsets:
                subset_name = sub.get("name", "")
                labels = sub.get("labels", {}) or {}
                if subset_name:
                    labels_by_subset[subset_name] = labels
                if (
                    subset_name
                    and labels
                    and svc_selector
                    and _matching_pod_count(pod_labels_by_ns, svc_ns, svc_selector, labels) == 0
                ):
                    add_issue(
                        "DestinationRule",
                        ns,
                        name,
                        f"Subset '{subset_name}' for host '{host}' matches zero pods",
                        "high",
                        "destinationrule-subset-zero-pods",
                    )
            if service_key in svc_set and not endpoint_ready.get(service_key, False):
                add_issue(
                    "DestinationRule",
                    ns,
                    name,
                    f"Host '{host}' points to a Service with no ready endpoints",
                    "high",
                    "destinationrule-zero-endpoints",
                )

    # Check VirtualServices referencing non-existent services
    vs = _kubectl_json("kubectl get virtualservices.networking.istio.io -A -o json 2>/dev/null")
    if vs:
        for item in vs.get("items", []):
            ns = item.get("metadata", {}).get("namespace", "")
            name = item.get("metadata", {}).get("name", "")
            for gateway in item.get("spec", {}).get("gateways", []) or []:
                gateway_key = _gateway_ref_key(gateway, ns)
                if gateway_key and gateway_key not in gateway_set:
                    add_issue(
                        "VirtualService",
                        ns,
                        name,
                        f"References non-existent Gateway '{gateway}'",
                        "high",
                        "virtualservice-missing-gateway",
                    )
            for route in item.get("spec", {}).get("http", []):
                for dest in route.get("route", []):
                    host = dest.get("destination", {}).get("host", "")
                    subset = dest.get("destination", {}).get("subset", "")
                    service_key, internal = _service_key_for_host(host, ns, namespaces)
                    if internal and service_key and service_key not in svc_set:
                        add_issue(
                            "VirtualService",
                            ns,
                            name,
                            f"References non-existent service '{host}'",
                            "high",
                            "virtualservice-missing-service",
                        )
                        continue
                    if not service_key:
                        continue
                    if not endpoint_ready.get(service_key, False):
                        add_issue(
                            "VirtualService",
                            ns,
                            name,
                            f"Routes to Service '{host}' with no ready endpoints",
                            "high",
                            "virtualservice-zero-endpoints",
                        )
                    if subset:
                        subsets = dr_subset_names_by_service.get(service_key, set())
                        if not subsets:
                            add_issue(
                                "VirtualService",
                                ns,
                                name,
                                f"Routes to subset '{subset}' for host '{host}' but no matching DestinationRule was found",
                                "high",
                                "virtualservice-missing-destinationrule",
                            )
                        elif subset not in subsets:
                            add_issue(
                                "VirtualService",
                                ns,
                                name,
                                f"Routes to subset '{subset}' for host '{host}' but DestinationRule does not define that subset",
                                "high",
                                "virtualservice-missing-subset",
                            )

    # Check ingresses with no backend
    ingresses = _kubectl_json("kubectl get ingresses -A -o json 2>/dev/null")
    if ingresses:
        for item in ingresses.get("items", []):
            ns = item.get("metadata", {}).get("namespace", "")
            name = item.get("metadata", {}).get("name", "")
            for rule in item.get("spec", {}).get("rules", []):
                for path in rule.get("http", {}).get("paths", []):
                    backend_svc = path.get("backend", {}).get("service", {}).get("name", "")
                    if backend_svc:
                        key = f"{ns}/{backend_svc}"
                        if key not in svc_set:
                            add_issue(
                                "Ingress",
                                ns,
                                name,
                                f"Backend references non-existent service '{backend_svc}'",
                                "high",
                                "ingress-missing-service",
                            )

    return unused


# SidecarInjection


def analyze_sidecar_injection() -> Dict:
    """Check sidecar injection coverage across namespaces."""
    result = {
        "total_namespaces": 0,
        "injected_namespaces": [],
        "non_injected_namespaces": [],
        "pods_with_sidecar": 0,
        "pods_without_sidecar": 0,
        "coverage_pct": 0,
    }

    namespaces = _kubectl_json("kubectl get namespaces -o json")
    if not namespaces:
        return result

    skip_ns = {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "istio-system",
        "linkerd",
        "cert-manager",
        "gatekeeper-system",
        "kyverno",
    }

    for ns in namespaces.get("items", []):
        ns_name = ns["metadata"]["name"]
        if ns_name in skip_ns:
            continue

        result["total_namespaces"] += 1
        labels = ns["metadata"].get("labels", {})

        # Check Istio injection label
        istio_injected = labels.get("istio-injection") == "enabled" or labels.get("istio.io/rev", "") != ""
        # Check Istio Ambient mode label
        ambient_enrolled = labels.get("istio.io/dataplane-mode") == "ambient"
        # Check Linkerd injection
        linkerd_injected = labels.get("linkerd.io/inject") == "enabled"

        if istio_injected or linkerd_injected or ambient_enrolled:
            result["injected_namespaces"].append(ns_name)
            if ambient_enrolled:
                result.setdefault("ambient_namespaces", []).append(ns_name)
        else:
            result["non_injected_namespaces"].append(ns_name)

    # Count pods with/without sidecars (ambient-enrolled pods count as covered)
    ambient_ns_set = set(result.get("ambient_namespaces", []))
    result["pods_ambient"] = 0
    pods = _kubectl_json("kubectl get pods -A -o json 2>/dev/null")
    if pods:
        for pod in pods.get("items", []):
            ns = pod["metadata"].get("namespace", "")
            if ns in skip_ns:
                continue
            containers = [c["name"] for c in pod.get("spec", {}).get("containers", [])]
            has_sidecar = any(
                c
                in (
                    "istio-proxy",
                    "linkerd-proxy",
                    "consul-dataplane",
                    "consul-connect-envoy-sidecar",
                    "envoy-sidecar",
                    "kong-proxy",
                    "traefik-proxy",
                )
                for c in containers
            )
            if has_sidecar:
                result["pods_with_sidecar"] += 1
            elif ns in ambient_ns_set:
                result["pods_with_sidecar"] += 1
                result["pods_ambient"] += 1
            else:
                result["pods_without_sidecar"] += 1

    total_pods = result["pods_with_sidecar"] + result["pods_without_sidecar"]
    result["coverage_pct"] = round(result["pods_with_sidecar"] / total_pods * 100, 1) if total_pods else 0

    return result


# mTLSAnalysis


def analyze_mtls() -> Dict:
    """Analyze mTLS coverage for Istio."""
    result = {
        "global_mtls_mode": "unknown",
        "namespace_policies": [],
        "peer_authentications": [],
        "unencrypted_services": [],
    }

    # Check PeerAuthentication policies
    pa = _kubectl_json("kubectl get peerauthentication -A -o json 2>/dev/null")
    if pa:
        for item in pa.get("items", []):
            name = item["metadata"]["name"]
            ns = item["metadata"].get("namespace", "")
            mode = item.get("spec", {}).get("mtls", {}).get("mode", "PERMISSIVE")

            if name == "default" and ns == "istio-system":
                result["global_mtls_mode"] = mode

            result["peer_authentications"].append(
                {
                    "name": name,
                    "namespace": ns,
                    "mode": mode,
                    "port_level": bool(item.get("spec", {}).get("portLevelMtls")),
                }
            )

    # Check DestinationRules for mTLS
    dr = _kubectl_json("kubectl get destinationrules -A -o json 2>/dev/null")
    if dr:
        for item in dr.get("items", []):
            tls = item.get("spec", {}).get("trafficPolicy", {}).get("tls", {})
            if tls.get("mode") in ("DISABLE", "SIMPLE"):
                result["unencrypted_services"].append(
                    {
                        "name": item["metadata"]["name"],
                        "namespace": item["metadata"].get("namespace", ""),
                        "host": item.get("spec", {}).get("host", ""),
                        "tls_mode": tls.get("mode"),
                    }
                )

    return result


# TrafficManagement


def analyze_traffic_management() -> Dict:
    """Analyze VirtualServices, traffic splitting, and canary configs."""
    result = {
        "virtual_services": [],
        "destination_rules": [],
        "canary_deployments": [],
        "traffic_splits": [],
        "circuit_breakers": [],
        "retry_policies": [],
    }

    # Virtual Services
    vs = _kubectl_json("kubectl get virtualservices -A -o json 2>/dev/null")
    if vs:
        for item in vs.get("items", []):
            name = item["metadata"]["name"]
            ns = item["metadata"].get("namespace", "")
            hosts = item.get("spec", {}).get("hosts", [])
            http_routes = item.get("spec", {}).get("http", [])

            vs_info = {
                "name": name,
                "namespace": ns,
                "hosts": hosts,
                "routes": len(http_routes),
                "has_traffic_split": False,
                "has_retries": False,
                "has_timeout": False,
                "has_fault_injection": False,
            }

            for route in http_routes:
                # Traffic splitting
                destinations = route.get("route", [])
                if len(destinations) > 1:
                    vs_info["has_traffic_split"] = True
                    weights = []
                    for d in destinations:
                        weights.append(
                            {
                                "host": d.get("destination", {}).get("host", ""),
                                "subset": d.get("destination", {}).get("subset", ""),
                                "weight": d.get("weight", 0),
                            }
                        )
                    result["traffic_splits"].append(
                        {
                            "virtual_service": name,
                            "namespace": ns,
                            "weights": weights,
                        }
                    )

                # Retries
                if route.get("retries"):
                    vs_info["has_retries"] = True
                    result["retry_policies"].append(
                        {
                            "virtual_service": name,
                            "namespace": ns,
                            "attempts": route["retries"].get("attempts", 0),
                            "per_try_timeout": route["retries"].get("perTryTimeout", ""),
                            "retry_on": route["retries"].get("retryOn", ""),
                        }
                    )

                # Timeouts
                if route.get("timeout"):
                    vs_info["has_timeout"] = True

                # Fault injection
                if route.get("fault"):
                    vs_info["has_fault_injection"] = True

            result["virtual_services"].append(vs_info)

    # Destination Rules - circuit breakers
    dr = _kubectl_json("kubectl get destinationrules -A -o json 2>/dev/null")
    if dr:
        for item in dr.get("items", []):
            name = item["metadata"]["name"]
            ns = item["metadata"].get("namespace", "")
            host = item.get("spec", {}).get("host", "")
            tp = item.get("spec", {}).get("trafficPolicy", {})

            dr_info = {
                "name": name,
                "namespace": ns,
                "host": host,
                "has_circuit_breaker": False,
                "has_connection_pool": False,
                "subsets": [],
            }

            # Connection pool / circuit breaker
            cb = tp.get("connectionPool") or tp.get("outlierDetection")
            if cb:
                dr_info["has_circuit_breaker"] = True
                outlier = tp.get("outlierDetection", {})
                result["circuit_breakers"].append(
                    {
                        "destination_rule": name,
                        "namespace": ns,
                        "host": host,
                        "consecutive_errors": outlier.get("consecutiveErrors", outlier.get("consecutive5xxErrors", 0)),
                        "interval": outlier.get("interval", ""),
                        "base_ejection_time": outlier.get("baseEjectionTime", ""),
                        "max_ejection_pct": outlier.get("maxEjectionPercent", 0),
                    }
                )

            if tp.get("connectionPool"):
                dr_info["has_connection_pool"] = True

            # Subsets (for canary)
            for sub in item.get("spec", {}).get("subsets", []):
                dr_info["subsets"].append(
                    {
                        "name": sub.get("name", ""),
                        "labels": sub.get("labels", {}),
                    }
                )

            result["destination_rules"].append(dr_info)

    return result


def _prometheus_query_value(query: str) -> float:
    try:
        import prometheus_query as prom

        data = prom._instant(query) or []
    except Exception:
        return 0.0

    total = 0.0
    for item in data:
        try:
            total += float((item.get("value") or [0, 0])[1] or 0)
        except Exception:
            continue
    return round(total, 4)


def _prometheus_url() -> str:
    try:
        import prometheus_query as prom

        return getattr(prom, "PROMETHEUS_URL", "")
    except Exception:
        return os.environ.get("PROMETHEUS_URL", "")


def detect_telemetry_resources() -> List[Dict[str, Any]]:
    """Detect Istio Telemetry resources and summarize enabled providers."""
    data = _kubectl_json("kubectl get telemetries.telemetry.istio.io -A -o json 2>/dev/null")
    if not data:
        data = _kubectl_json("kubectl get telemetry -A -o json 2>/dev/null")
    resources: List[Dict[str, Any]] = []
    if not data:
        return resources

    def providers(blocks: List[Dict[str, Any]]) -> List[str]:
        names: List[str] = []
        for block in blocks or []:
            for provider in block.get("providers", []) or []:
                name = provider.get("name")
                if name and name not in names:
                    names.append(name)
        return names

    for item in data.get("items", []) or []:
        meta = item.get("metadata", {}) or {}
        spec = item.get("spec", {}) or {}
        metrics = spec.get("metrics", []) or []
        access_logging = spec.get("accessLogging", []) or []
        tracing = spec.get("tracing", []) or []
        resources.append(
            {
                "name": meta.get("name", ""),
                "namespace": meta.get("namespace", ""),
                "metrics": len(metrics),
                "access_logging": len(access_logging),
                "tracing": len(tracing),
                "metrics_providers": providers(metrics),
                "access_log_providers": providers(access_logging),
                "tracing_providers": providers(tracing),
                "selector": spec.get("selector", {}),
            }
        )
    return resources


def analyze_telemetry(mesh: Optional[Dict] = None, sidecar: Optional[Dict] = None) -> Dict:
    """Analyze whether service-mesh telemetry can produce live traffic."""
    mesh = mesh or {}
    sidecar = sidecar or {}
    resources = detect_telemetry_resources()
    findings: List[str] = []
    fixes: List[str] = []
    metric_checks: Dict[str, float] = {}
    score = 100.0

    mesh_type = mesh.get("mesh", "none")
    if mesh_type == "none":
        score = 0
        findings.append("No service mesh detected; Istio telemetry metrics cannot be produced.")
        fixes.append(
            "Install Istio/Linkerd or enable mesh injection/ambient mode for the namespaces you want in topology."
        )

    try:
        import prometheus_query as prom

        prom_available = bool(prom.is_available())
    except Exception:
        prom_available = False

    prom_url = _prometheus_url()
    if not prom_available:
        score = min(score, 35)
        findings.append(f"Prometheus is unreachable from the app at {prom_url or 'PROMETHEUS_URL not set'}.")
        fixes.append(
            "Set PROMETHEUS_URL to a reachable Prometheus service or local port-forward, then restart the API."
        )
    else:
        metric_checks = {
            "istio_requests_total_series": _prometheus_query_value('count({__name__="istio_requests_total"})'),
            "istio_request_duration_bucket_series": _prometheus_query_value(
                'count({__name__="istio_request_duration_milliseconds_bucket"})'
            ),
            "istio_request_rps_5m": _prometheus_query_value("sum(rate(istio_requests_total[5m]))"),
            "istio_tcp_sent_bytes_rate_5m": _prometheus_query_value("sum(rate(istio_tcp_sent_bytes_total[5m]))"),
            "istio_scrape_targets_up": _prometheus_query_value('count(up{job=~".*istio.*|.*envoy.*"} == 1)'),
        }
        if metric_checks["istio_requests_total_series"] <= 0:
            score -= 45
            findings.append("Prometheus is reachable, but istio_requests_total has no series.")
            fixes.append("Ensure Prometheus scrapes istiod, Envoy sidecars, ztunnel, or waypoint proxies.")
        elif metric_checks["istio_request_rps_5m"] <= 0:
            score -= 15
            findings.append("Istio request metrics exist, but there is no request rate in the selected 5m window.")
            fixes.append("Generate traffic through the mesh or increase the topology traffic window.")
        if metric_checks["istio_request_duration_bucket_series"] <= 0:
            score -= 10
            findings.append("Istio latency histogram metrics are missing; topology latency labels will be empty.")

    coverage = float(sidecar.get("coverage_pct", 0) or 0)
    if mesh_type not in {"none", ""} and coverage < 80:
        score -= 15
        findings.append(
            f"Mesh data-plane coverage is {coverage}%; workloads outside the mesh will not emit mesh telemetry."
        )
        fixes.append("Enable sidecar injection or ambient mode on application namespaces and restart workloads.")

    if not resources:
        findings.append(
            "No Istio Telemetry resources found. Istio defaults may still emit metrics, but explicit metrics/logging/tracing policy is absent."
        )
        fixes.append("Apply a default Telemetry resource that enables Prometheus metrics and Envoy access logs.")

    if not fixes:
        fixes.append(
            "Telemetry checks look healthy. Use the Topology tab with the live service graph and a non-zero traffic window."
        )

    score = max(0, min(100, score))
    if score >= 85:
        status = "healthy"
    elif prom_available and metric_checks.get("istio_requests_total_series", 0) > 0:
        status = "partial"
    elif prom_available:
        status = "missing_istio_metrics"
    else:
        status = "prometheus_unreachable"

    return {
        "status": status,
        "score": round(score, 1),
        "prometheus_available": prom_available,
        "prometheus_url": prom_url,
        "resources": resources,
        "resource_count": len(resources),
        "metric_checks": metric_checks,
        "rps_5m": metric_checks.get("istio_request_rps_5m", 0.0),
        "findings": findings,
        "recommended_fixes": fixes,
    }


# FullAnalysis


def run_analysis() -> Dict:
    """Run complete service mesh analysis across all mesh types."""
    if not _ENABLED:
        return {"error": "Service mesh analysis is disabled. Set SERVICE_MESH_ENABLED=true."}

    now = datetime.now(timezone.utc).isoformat()
    mesh = detect_mesh()
    mesh_crds = detect_mesh_crds()
    sidecar = analyze_sidecar_injection()
    mtls = analyze_mtls()
    traffic = analyze_traffic_management()
    telemetry = analyze_telemetry(mesh, sidecar)
    gateway_resources = detect_gateway_resources()
    unused = detect_unused_mesh_resources()
    traffic["configuration_issues"] = unused

    # Mesh-specific resources
    istio_res = detect_istio_resources() if mesh["mesh"] == "istio" else {}
    consul_res = detect_consul_resources()
    traefik_res = detect_traefik_resources()
    kong_res = detect_kong_resources()

    # Compute health score
    score = 100.0
    findings = []

    if mesh["mesh"] == "none":
        score = 0
        findings.append("No service mesh detected")
    else:
        if sidecar["coverage_pct"] < 80:
            score -= 20
            findings.append(f"Sidecar coverage only {sidecar['coverage_pct']}% (target: 80%+)")
        if mtls["global_mtls_mode"] != "STRICT":
            score -= 15
            findings.append(f"Global mTLS mode is {mtls['global_mtls_mode']} (should be STRICT)")
        if mtls["unencrypted_services"]:
            score -= 10
            findings.append(f"{len(mtls['unencrypted_services'])} services with disabled/plain TLS")
        if not traffic["circuit_breakers"]:
            score -= 10
            findings.append("No circuit breakers configured")
        if not traffic["retry_policies"]:
            score -= 5
            findings.append("No retry policies configured")
        if telemetry["status"] in {"prometheus_unreachable", "missing_istio_metrics"}:
            score -= 15
            findings.append(f"Telemetry unhealthy: {telemetry['status'].replace('_', ' ')}")
        elif telemetry["status"] == "partial":
            score -= 5
            findings.append("Telemetry partially working; check metric gaps and recent traffic")
        if unused:
            score -= min(10, len(unused) * 2)
            findings.append(f"{len(unused)} mesh routing/configuration issue(s) detected")

    score = max(0, min(100, score))
    level = (
        "excellent"
        if score >= 85
        else "good"
        if score >= 70
        else "fair"
        if score >= 50
        else "poor"
        if score >= 25
        else "critical"
    )

    # Total mesh resource counts
    total_mesh_crds = sum(len(v) for v in mesh_crds.values())
    total_gw_resources = sum(len(v) for v in gateway_resources.values())

    result = {
        "ts": now,
        "scanned": True,
        "mesh": mesh,
        "mesh_crds": mesh_crds,
        "total_mesh_crds": total_mesh_crds,
        "sidecar": sidecar,
        "mtls": mtls,
        "traffic": traffic,
        "telemetry": telemetry,
        "gateway_resources": gateway_resources,
        "total_gateway_resources": total_gw_resources,
        "istio_resources": istio_res,
        "consul_resources": consul_res,
        "traefik_resources": traefik_res,
        "kong_resources": kong_res,
        "unused_resources": unused,
        "unused_count": len(unused),
        "health_score": round(score, 1),
        "health_level": level,
        "findings": findings,
    }

    with _lock:
        global _last_analysis
        _last_analysis = result

    return result


def get_summary() -> Dict:
    with _lock:
        if _last_analysis:
            a = _last_analysis
            return {
                "scanned": True,
                "ts": a["ts"],
                "mesh_type": a["mesh"]["mesh"],
                "mesh_version": a["mesh"]["version"],
                "mesh_count": a["mesh"].get("mesh_count", 0),
                "all_meshes": a["mesh"].get("all_meshes", []),
                "ambient_mode": a["mesh"].get("ambient_mode", False),
                "waypoint_proxies": a["mesh"].get("waypoint_proxies", False),
                "sidecar_coverage_pct": a["sidecar"]["coverage_pct"],
                "ambient_namespaces": a["sidecar"].get("ambient_namespaces", []),
                "pods_ambient": a["sidecar"].get("pods_ambient", 0),
                "mtls_mode": a["mtls"]["global_mtls_mode"],
                "virtual_services": len(a["traffic"]["virtual_services"]),
                "destination_rules": len(a["traffic"]["destination_rules"]),
                "circuit_breakers": len(a["traffic"]["circuit_breakers"]),
                "traffic_splits": len(a["traffic"]["traffic_splits"]),
                "configuration_issues": len(a.get("traffic", {}).get("configuration_issues", [])),
                "telemetry_status": a.get("telemetry", {}).get("status", "unknown"),
                "telemetry_score": a.get("telemetry", {}).get("score", 0),
                "telemetry_rps_5m": a.get("telemetry", {}).get("rps_5m", 0),
                "telemetry_resources": a.get("telemetry", {}).get("resource_count", 0),
                "prometheus_available": a.get("telemetry", {}).get("prometheus_available", False),
                "total_mesh_crds": a.get("total_mesh_crds", 0),
                "total_gateway_resources": a.get("total_gateway_resources", 0),
                "unused_count": a.get("unused_count", 0),
                "health_score": a["health_score"],
                "health_level": a["health_level"],
                "findings": a.get("findings", []),
            }
    return {"scanned": False}


def get_report() -> Optional[Dict]:
    with _lock:
        return _last_analysis


def build_llm_summary() -> str:
    s = get_summary()
    if not s.get("scanned"):
        return "SERVICE MESH: No analysis performed yet."
    lines = [
        "SERVICE MESH INTELLIGENCE:",
        f"  Mesh: {s['mesh_type']} {s['mesh_version']}",
        f"  Sidecar coverage: {s['sidecar_coverage_pct']}%",
        f"  mTLS mode: {s['mtls_mode']}",
        f"  VirtualServices: {s['virtual_services']}, CircuitBreakers: {s['circuit_breakers']}, TrafficSplits: {s['traffic_splits']}",
        f"  Telemetry: {s.get('telemetry_status', 'unknown')} ({s.get('telemetry_score', 0)}/100), RPS 5m={s.get('telemetry_rps_5m', 0)}",
        f"  Health score: {s['health_score']}/100 ({s['health_level']})",
    ]
    return "\n".join(lines)
