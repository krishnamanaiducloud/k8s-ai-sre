# Public Helm Install Guide

Public package:

```text
Artifact Hub:
https://artifacthub.io/packages/helm/k8s-ai-sre/k8s-ai-sre

Helm OCI chart:
oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre

Application image:
docker.io/mohankrishna999/k8s-ai-agent:3.1.11
```

Set common shell variables:

```bash
export CHART_REF=oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre
export CHART_VERSION=3.1.11
export IMAGE_REPOSITORY=docker.io/mohankrishna999/k8s-ai-agent
export IMAGE_TAG=3.1.11
export RELEASE=sre
export NAMESPACE=ai
```

Verify public access:

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION"
docker pull "$IMAGE_REPOSITORY:$IMAGE_TAG"
```

## Install Without Cloning The Repo

This command installs a complete local standalone stack with:

- K8s AI SRE app
- bundled Ollama
- qwen3:8b model pull hook
- local app storage
- local Ollama model PVC
- NodePort UI
- no external Prometheus, Loki, Tempo, Jaeger, or external Ollama required

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  --set profile=local-standalone \
  --set platform.target=kind \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set config.auth.enabled=false \
  --set service.uiNodePort.enabled=true \
  --set service.uiNodePort.port=30800 \
  --set persistence.type=emptyDir \
  --set ollama.enabled=true \
  --set ollama.persistence.enabled=true \
  --set ollama.persistence.size=20Gi \
  --set ollama.modelPull.enabled=true \
  --set config.ollamaModel=qwen3:8b \
  --set metrics.podMonitor.enabled=false \
  --set metrics.prometheusRule.enabled=false \
  --set networkPolicy.enabled=false \
  --set podDisruptionBudget.enabled=false
```

Check:

```bash
kubectl -n "$NAMESPACE" get pods
kubectl -n "$NAMESPACE" get svc
kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE"-k8s-ai-sre
kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE"-k8s-ai-sre-ollama
```

Open UI:

```bash
kubectl -n "$NAMESPACE" port-forward svc/"$RELEASE"-k8s-ai-sre 8800:8000
```

```text
http://localhost:8800/ui
```

Watch Ollama model pull:

```bash
kubectl -n "$NAMESPACE" get jobs
kubectl -n "$NAMESPACE" logs job/"$RELEASE"-k8s-ai-sre-model-pull -f
```

## Use Packaged Profile Files

When installing from OCI, profile files are not available as local `-f` files
until you pull and untar the chart:

```bash
rm -rf k8s-ai-sre
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
ls k8s-ai-sre/values*.yaml
```

Then use the profile files:

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-eks.yaml \
  --set profile=prod-eks \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

## Local Platforms

### Kind

Pure OCI install:

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  --set profile=kind \
  --set platform.target=kind \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set config.auth.enabled=false \
  --set service.uiNodePort.enabled=true \
  --set service.uiNodePort.port=30800 \
  --set persistence.type=emptyDir \
  --set ollama.enabled=true \
  --set ollama.persistence.enabled=false \
  --set ollama.modelPull.enabled=true \
  --set metrics.podMonitor.enabled=false \
  --set metrics.prometheusRule.enabled=false \
  --set networkPolicy.enabled=false \
  --set podDisruptionBudget.enabled=false
```

Profile file install:

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-kind.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

### Minikube

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-minikube.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"

minikube service "$RELEASE"-k8s-ai-sre-ui -n "$NAMESPACE"
```

## Generic Kubernetes Production

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

## Managed Kubernetes

### Amazon EKS

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-eks.yaml \
  --set profile=prod-eks \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

Common EKS PVC override:

```bash
--set persistence.pvc.storageClass=gp3 \
--set ollama.persistence.storageClass=gp3
```

### Azure AKS

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-aks.yaml \
  --set profile=prod-aks \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

Common AKS PVC override:

```bash
--set persistence.pvc.storageClass=managed-csi \
--set ollama.persistence.storageClass=managed-csi
```

### Google GKE

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-gke.yaml \
  --set profile=prod-gke \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

Common GKE PVC override:

```bash
--set persistence.pvc.storageClass=standard-rwo \
--set ollama.persistence.storageClass=standard-rwo
```

## OpenShift

OpenShift profile behavior:

- Enables OpenShift Route
- Removes fixed pod UID
- Uses restricted-SCC friendly security settings
- Disables bundled Ollama by default

```bash
oc new-project "$NAMESPACE" || oc project "$NAMESPACE"

helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-openshift.yaml \
  --set profile=prod-openshift \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set config.ollamaUrl='http://ollama.ai.svc.cluster.local:11434/api/generate'
```

Check:

```bash
oc -n "$NAMESPACE" get pods
oc -n "$NAMESPACE" rollout status deploy/"$RELEASE"-k8s-ai-sre
oc -n "$NAMESPACE" get route
oc -n "$NAMESPACE" get route "$RELEASE"-k8s-ai-sre -o jsonpath='https://{.spec.host}/ui{"\n"}'
```

If your OpenShift cluster requires explicit SCC binding:

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-openshift.yaml \
  --set profile=prod-openshift \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set openshift.scc.createRoleBinding=true \
  --set openshift.scc.name=restricted-v2
```

## OpenShift Enterprise Integrated Stack

Use this when your OpenShift cluster already has platform services such as:

- Prometheus or OpenShift Thanos Query
- Grafana
- Elasticsearch
- Splunk
- Jaeger, Tempo, or OpenTelemetry Collector
- Dynatrace through OTLP/OpenTelemetry
- OpenShift Service Mesh
- AMQ Streams Operator / Strimzi Kafka
- OpenShift GitOps / ArgoCD
- A StorageClass for app PVCs

Create a Secret for integration credentials. Omit keys you do not need:

```bash
oc -n "$NAMESPACE" create secret generic sre-integrations \
  --from-literal=PROMETHEUS_TOKEN='<openshift-monitoring-token-if-required>' \
  --from-literal=GRAFANA_TOKEN='<grafana-token-if-required>' \
  --from-literal=ARGOCD_TOKEN='<argocd-token-if-required>' \
  --from-literal=ELASTIC_API_KEY='<elastic-api-key-if-required>' \
  --from-literal=ELASTIC_USER='<elastic-user-if-required>' \
  --from-literal=ELASTIC_PASS='<elastic-password-if-required>' \
  --from-literal=SPLUNK_TOKEN='<splunk-token-if-required>' \
  --dry-run=client -o yaml | oc apply -f -
```

Install with the integrated profile:

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar

helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-openshift.yaml \
  -f k8s-ai-sre/values-openshift-integrated.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set persistence.pvc.storageClass='<your-storage-class>'
```

If your Prometheus endpoint is the protected OpenShift monitoring Thanos
endpoint, keep the integrated default:

```text
https://thanos-querier.openshift-monitoring.svc.cluster.local:9091
```

If you use a normal in-cluster Prometheus service instead:

```bash
--set config.prometheusUrl='http://prometheus-operated.monitoring.svc.cluster.local:9090'
```

Override integration service URLs as needed:

```bash
--set config.grafanaUrl='http://grafana.monitoring.svc.cluster.local:3000' \
--set config.elastic.url='https://elasticsearch-es-http.openshift-logging.svc.cluster.local:9200' \
--set config.splunk.url='https://splunk.splunk.svc.cluster.local:8089' \
--set config.jaegerUrl='http://jaeger-query.tracing.svc.cluster.local:16686' \
--set config.tempoUrl='' \
--set config.otelCollectorUrl='http://otel-collector.observability.svc.cluster.local:4318' \
--set config.argocd.url='https://openshift-gitops-server.openshift-gitops.svc.cluster.local:443'
```

Dynatrace note: the current agent does not call the Dynatrace API directly.
Use Dynatrace through OpenTelemetry/OTLP export or through a Jaeger/Tempo trace
query backend that the agent can reach.

Check integration status in the UI under integration/status pages, or call:

```bash
oc -n "$NAMESPACE" get route "$RELEASE"-k8s-ai-sre -o jsonpath='https://{.spec.host}/api/integrations/status{"\n"}'
```

## RKE, RKE2, K3s, Rancher, Bare Metal, Custom

Set the profile file you need:

```bash
export PLATFORM_PROFILE=values-rke.yaml       # RKE
# export PLATFORM_PROFILE=values-rke2.yaml    # RKE2
# export PLATFORM_PROFILE=values-k3s.yaml     # K3s
# export PLATFORM_PROFILE=values-rancher.yaml # Rancher-managed
# export PLATFORM_PROFILE=values-baremetal.yaml
# export PLATFORM_PROFILE=values-custom.yaml

helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/"$PLATFORM_PROFILE" \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

K3s usually uses:

```bash
--set persistence.pvc.storageClass=local-path \
--set ollama.persistence.storageClass=local-path
```

## Storage And PVC Customization

List storage classes:

```bash
kubectl get storageclass
# or
oc get storageclass
```

Configure app data and Ollama model storage:

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set persistence.type=pvc \
  --set persistence.pvc.size=20Gi \
  --set persistence.pvc.storageClass=<storage-class> \
  --set persistence.pvc.accessMode=ReadWriteOnce \
  --set ollama.persistence.enabled=true \
  --set ollama.persistence.size=50Gi \
  --set ollama.persistence.storageClass=<storage-class>
```

HA warning: do not use `replicaCount > 1` with a single `ReadWriteOnce` app
PVC. Use `values-ha.yaml` for stateless HA, or a `ReadWriteMany` storage class
such as EFS, Azure Files, NFS, CephFS, or Filestore.

## Auth And OIDC

Production auth:

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set config.auth.enabled=true \
  --set config.auth.readonlyOpen=false
```

OIDC/JWKS federation:

```bash
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG" \
  --set config.auth.enabled=true \
  --set config.auth.readonlyOpen=false \
  --set config.auth.oidc.issuerUrl=https://issuer.example.com \
  --set config.auth.oidc.jwksUrl=https://issuer.example.com/.well-known/jwks.json \
  --set config.auth.oidc.audience=k8s-ai-sre \
  --set-json 'config.auth.groupRoleMapJson={"platform-admins":["admin"],"sre":["sre_operator"],"auditors":["viewer"]}'
```

## Namespace-Scoped RBAC

Use this when a team should only observe one namespace:

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-namespace.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

## GPU Ollama

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-gpu.yaml \
  --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"
```

## Airgapped Install

Mirror these images first:

```text
docker.io/mohankrishna999/k8s-ai-agent:3.1.11
docker.io/mohankrishna999/k8s-ai-agent@sha256:64cdb13cef1d3b48590a3966ecb088d427baf6a85272347a6d303e09a5a77d6d
cgr.dev/chainguard/curl@sha256:01d872228788f6fd15d76e88d97443396fe2d626b9c9c64fdded1a2bec030bf3
```

Then:

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
helm upgrade --install "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f k8s-ai-sre/values-prod.yaml \
  -f k8s-ai-sre/values-airgapped.yaml \
  --set image.repository=registry.local/k8s-ai-agent \
  --set image.tag=3.1.11 \
  --set ollama.image.repository=registry.local/ollama \
  --set tests.image.repository=registry.local/curl \
  --set ollama.modelPull.enabled=false
```

## Upgrade, Rollback, Uninstall

Upgrade:

```bash
helm upgrade "$RELEASE" "$CHART_REF" \
  --version "$CHART_VERSION" \
  -n "$NAMESPACE" \
  --reuse-values
```

Rollback:

```bash
helm history "$RELEASE" -n "$NAMESPACE"
helm rollback "$RELEASE" <revision> -n "$NAMESPACE"
```

Uninstall:

```bash
helm uninstall "$RELEASE" -n "$NAMESPACE"
kubectl delete namespace "$NAMESPACE"
```

