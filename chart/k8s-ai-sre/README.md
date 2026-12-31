# k8s-ai-sre Helm chart

## Ollama and values validation in 3.1.11

Helm validates merged settings with `values.schema.json`. Use the CPU default for
bundled Ollama or apply `-f values-gpu.yaml` last for NVIDIA CUDA. The GPU profile
requires an available GPU, a compatible host driver and NVIDIA's Kubernetes
device plugin. The agent and hook image require Linux amd64. Both Ollama
images also include arm64 builds. Runtime tests covered amd64 only.

Back up the release values and model volume before upgrading. Replace old
Ollama and hook overrides with the new repository **and** digest. Review
`helm get values` privately and merge site overrides onto the new defaults.
Using `--reuse-values` can keep an old image. The same model volume now mounts
at `/home/nonroot/.ollama`. Make sure its existing files are writable by
group 65532 or the group allocated by the platform. If the CSI driver does
not apply volume permissions, stop the writer and have the storage owner
grant access offline before upgrading. Keep the backup until model loading
is verified. The agent and model server default to read-only root filesystems.
The agent uses emptyDir for /tmp and /home/sre/.cache unless you supply
your own mounts there. Its Trivy cache lives under /data. Provision explicit
mounts for any additional writable paths required by custom integrations. Air-gapped operators must
mirror the agent, both hook references, the chosen Ollama image and models.

The optional remote collector is built separately from source. Set its image
field to your own built and verified registry reference before deployment.
The Helm release does not deploy that collector.

Deploys the K8s AI SRE platform on generic Kubernetes, Kind, minikube, EKS,
AKS, GKE, RKE, RKE2, K3s, Rancher-managed clusters, bare metal, and OpenShift.

The chart is profile-driven, similar in spirit to Istio install profiles:
start from `values.yaml`, then layer one or more named values files.

## Internal CA

For private HTTPS endpoints, use an existing Secret in the release namespace
that holds your company's PEM CA certificate bundle. Configure the Secret
name and its certificate key in Helm:

```yaml
internalCA:
  existingSecret: company-internal-ca
  key: ca.crt
```

The agent mounts the certificate read-only and adds it to the image's public
trust roots at startup. Restart the deployment after updating the Secret so
the agent loads the new bundle. For a standalone container, mount the PEM
file read-only and set `INTERNAL_CA_FILE` to its container path.

## Public Artifact Hub / OCI Install

Public package:

```text
Artifact Hub: https://artifacthub.io/packages/helm/k8s-ai-sre/k8s-ai-sre
Chart:        oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre
Chart version: 3.1.11
Image:        docker.io/mohankrishna999/k8s-ai-agent:3.1.11
```

Chart 3.1.11 installs the 3.1.11 agent. Helper images use their own pinned digests.
The hardened application image now uses the exact chart version as its tag.
The bundled Helm CLI moves from 4.2.4 to 4.3.3 to address CVE-2026-63308.
For earlier releases, keep their original image tags. Validate authentication,
storage recovery and local security policy before production use.

The agent and the digest-pinned curl
helper for the model pull hook and Helm connection test use Linux amd64.
For local validation use the packaged chart and preload these images into Kind.

Set common variables:

```bash
export CHART_REF=oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre
export CHART_VERSION=3.1.11
export IMAGE_REPOSITORY=docker.io/mohankrishna999/k8s-ai-agent
export IMAGE_TAG=3.1.11
export RELEASE=sre
export NAMESPACE=ai
```

Verify public pull:

```bash
helm pull "$CHART_REF" --version "$CHART_VERSION"
docker pull "$IMAGE_REPOSITORY:$IMAGE_TAG"
```

Build a local Artifact Hub-ready package from the repo:

```bash
python3 scripts/package_artifacthub.py
```

This writes the validated chart package, Helm `index.yaml`, Artifact Hub
repository metadata, and publish notes to `.deploy/artifacthub/`.

The default image contains the API, UI, integrations, `kubectl`, Helm, and
Trivy. The optional full target adds the local embedding and ML dependencies:

```bash
docker build --target full -t <registry>/k8s-ai-agent:full ./app
docker push <registry>/k8s-ai-agent:full
```

Fast local standalone install, no Git clone required:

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

Open UI:

```bash
kubectl -n "$NAMESPACE" port-forward svc/"$RELEASE"-k8s-ai-sre 8800:8000
```

```text
http://localhost:8800/ui
```

To use the packaged profile files, pull and untar the chart first:

```bash
rm -rf k8s-ai-sre
helm pull "$CHART_REF" --version "$CHART_VERSION" --untar
ls k8s-ai-sre/values*.yaml
```

Then install with profiles:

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

Full public install commands for Kind, minikube, EKS, AKS, GKE, OpenShift,
RKE, RKE2, K.s, Rancher, bare metal, custom Kubernetes, storage classes, HA,
GPU, airgapped, namespace RBAC, and OIDC are maintained in:

```text
https://github.com/krishnamanaiducloud/k8s-ai-sre/blob/main/docs/HELM_PUBLIC_INSTALL.md
```

## Artifact Hub install by environment

Artifact Hub catalogs this OCI chart; Helm pulls the chart from Docker Hub. The
same chart reference is used for every environment. Change only the namespace,
image repository/tag when mirroring, and the host or Secret values required by
the selected profile.

```bash
export CHART_REF=oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre
export CHART_VERSION=3.1.11
export IMAGE_REPOSITORY=docker.io/mohankrishna999/k8s-ai-agent
export IMAGE_TAG=3.1.11
export RELEASE=sre
export NAMESPACE=ai
```

```bash
# Kind / minikube
helm upgrade --install "$RELEASE" "$CHART_REF" --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f values-kind.yaml --set image.repository="$IMAGE_REPOSITORY" \
  --set image.tag="$IMAGE_TAG"

# OpenShift with a native Route
helm upgrade --install "$RELEASE" "$CHART_REF" --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f values-prod.yaml -f values-openshift.yaml \
  --set openshift.route.host=ai-sre.apps.example.com \
  --set image.repository="$IMAGE_REPOSITORY" --set image.tag="$IMAGE_TAG"

# EKS / AKS / GKE
helm upgrade --install "$RELEASE" "$CHART_REF" --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f values-prod.yaml -f values-eks.yaml \
  --set image.repository="$IMAGE_REPOSITORY" --set image.tag="$IMAGE_TAG"

# Rancher / RKE / RKE2 / K.s / bare metal
helm upgrade --install "$RELEASE" "$CHART_REF" --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace \
  -f values-prod.yaml -f values-rancher.yaml \
  --set image.repository="$IMAGE_REPOSITORY" --set image.tag="$IMAGE_TAG"
```

For production authentication, create or reference the auth Secret rather than
putting tokens in shell history:

```bash
kubectl -n "$NAMESPACE" create secret generic sre-auth \
  --from-literal=ADMIN_TOKEN='<admin-token>' \
  --from-literal=VIEWER_TOKEN='<viewer-token>' \
  --from-literal=APP_SESSION_SECRET='<64-char-secret>' \
  --from-literal=RBAC_SERVICE_TOKENS_JSON='[]' \
  --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install "$RELEASE" "$CHART_REF" --version "$CHART_VERSION" \
  -n "$NAMESPACE" --create-namespace -f values-prod.yaml \
  --set auth.existingSecret=sre-auth \
  --set image.repository="$IMAGE_REPOSITORY" --set image.tag="$IMAGE_TAG"
```

## Profiles

Core install profiles:

| Profile file | Purpose |
|---|---|
| `values.yaml` | Safe portable default; use local/demo profiles for bundled Ollama |
| `values-dev.yaml` | Developer profile, NodePort UI, no auth, no monitoring CRDs |
| `values-demo.yaml` | Self-contained demo with bundled Ollama |
| `values-minimal.yaml` | Smallest practical install, no monitoring CRDs |
| `values-staging.yaml` | Prod-like auth and PVC without full lockdown |
| `values-prod.yaml` | Production single-replica PVC, auth, NetworkPolicy, metrics |
| `values-ha.yaml` | Multi-replica stateless API/UI profile with HPA and spread rules |
| `values-airgapped.yaml` | Preloaded/mirrored images and no model-pull hook |
| `values-namespace.yaml` | Namespace-scoped RBAC with no cluster-scoped reads |
| `values-gpu.yaml` | GPU Ollama overlay |

Platform profiles:

| Profile file | Platform |
|---|---|
| `values-kind.yaml` | Kind |
| `values-minikube.yaml` | minikube |
| `values-eks.yaml` | Amazon EKS |
| `values-aks.yaml` | Azure AKS |
| `values-gke.yaml` | Google GKE |
| `values-openshift.yaml` | OpenShift with Route and random UID compatibility |
| `values-rke.yaml` | Rancher RKE |
| `values-rke2.yaml` | Rancher RKE2 |
| `values-k.s.yaml` | K.s |
| `values-rancher.yaml` | Rancher-managed downstream clusters |
| `values-baremetal.yaml` | Bare-metal Kubernetes |
| `values-custom.yaml` | Custom/on-prem distributions |

Layer profiles from broad behavior to platform-specific behavior:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  -f ./chart/k8s-ai-sre/values-eks.yaml \
  --set profile=prod-eks \
  --set image.repository=registry.example.com/k8s-ai-agent \
  --set image.tag=3.1.11
```

## Quick Start

```bash
docker build -t k8s-ai-agent:3.1.11 ./app

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  --set image.repository=k8s-ai-agent \
  --set image.tag=3.1.11
```

The default profile deploys:

1. K8s AI SRE application
2. Cluster-reader RBAC
.. ClusterIP service on port `8000`
4. PodMonitor and PrometheusRule when CRDs exist

Use `values-dev.yaml`, `values-demo.yaml`, `values-kind.yaml`,
`values-local.yaml`, `values-minikube.yaml`, or `values-minimal.yaml` for a
self-contained local install with bundled Ollama and the `qwen3:8b` model pull
hook.

## Kind

```bash
docker build -t k8s-ai-agent:3.1.11 ./app
kind load docker-image k8s-ai-agent:3.1.11 --name aiops-demo

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-kind.yaml
```

Open the UI through NodePort `30800` or port-forward:

```bash
kubectl -n ai port-forward svc/sre-k8s-ai-sre 8000:8000
```

## minikube

```bash
eval $(minikube docker-env)
docker build -t k8s-ai-agent:3.1.11 ./app

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-minikube.yaml

minikube service sre-k8s-ai-sre-ui -n ai
```

## OpenShift

The OpenShift profile avoids fixed pod UIDs and enables a Route. Bundled
Ollama is disabled by default because many official LLM images are not random
UID clean without additional image hardening. Point `config.ollamaUrl` at an
OpenShift-compatible Ollama deployment or external service.

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-openshift.yaml \
  --set image.repository=quay.io/example/k8s-ai-agent \
  --set image.tag=3.1.11

oc get route -n ai
```

If your cluster requires explicit SCC binding:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-openshift.yaml \
  --set openshift.scc.createRoleBinding=true \
  --set openshift.scc.name=restricted-v2
```

## OpenShift Enterprise Integrated Stack

Use `values-openshift-integrated.yaml` when your OpenShift cluster already has
Prometheus/Thanos, Grafana, Elasticsearch, Splunk, Jaeger/Tempo/OpenTelemetry,
Dynatrace through OTLP, OpenShift Service Mesh, AMQ Streams/Strimzi, OpenShift
GitOps/ArgoCD, and a PVC StorageClass.

Create a Secret for integration credentials first:

```bash
oc -n ai create secret generic sre-integrations \
  --from-literal=PROMETHEUS_TOKEN='<openshift-monitoring-token-if-required>' \
  --from-literal=GRAFANA_TOKEN='<grafana-token-if-required>' \
  --from-literal=ARGOCD_TOKEN='<argocd-token-if-required>' \
  --from-literal=ELASTIC_API_KEY='<elastic-api-key-if-required>' \
  --from-literal=SPLUNK_TOKEN='<splunk-token-if-required>' \
  --from-literal=BACKSTAGE_TOKEN='<backstage-token-if-required>' \
  --dry-run=client -o yaml | oc apply -f -
```

Install:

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

The integrated profile adds OpenShift/Strimzi/service-mesh RBAC and configures
the app to read tokens from the `sre-integrations` Secret. Dynatrace is consumed
through OpenTelemetry/OTLP or a Jaeger/Tempo query backend; direct Dynatrace API
calls are not enabled by this chart.

Backstage is optional. Set `config.backstage.url` and optionally
`config.backstage.catalogUrl`; keep `BACKSTAGE_TOKEN` in the integrations
Secret.

## EKS

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  -f ./chart/k8s-ai-sre/values-eks.yaml \
  --set profile=prod-eks \
  --set image.repository=<account>.dkr.ecr.<region>.amazonaws.com/k8s-ai-agent \
  --set image.tag=3.1.11
```

The EKS profile sets `platform.target=eks`, uses `gp.` as the PVC storage
class hint, and includes disabled ALB ingress annotations. Enable ingress only
when your AWS Load Balancer Controller is installed.

## AKS

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  -f ./chart/k8s-ai-sre/values-aks.yaml \
  --set profile=prod-aks \
  --set image.repository=<registry>.azurecr.io/k8s-ai-agent \
  --set image.tag=3.1.11
```

The AKS profile sets `platform.target=aks`, uses `managed-csi` as the PVC
storage class hint, and keeps provider-specific ingress disabled by default.

## GKE

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  -f ./chart/k8s-ai-sre/values-gke.yaml \
  --set profile=prod-gke \
  --set image.repository=<region>-docker.pkg.dev/<project>/<repo>/k8s-ai-agent \
  --set image.tag=3.1.11
```

## RKE, RKE2, K3s, Rancher, Bare Metal, Custom

```bash
# Pick one platform profile:
PROFILE=values-rke2.yaml

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  -f ./chart/k8s-ai-sre/${PROFILE} \
  --set image.repository=registry.example.com/k8s-ai-agent \
  --set image.tag=3.1.11
```

Use `values-k.s.yaml` for K.s local-path storage. Bare-metal and custom
profiles intentionally avoid cloud load balancer assumptions.

## Authentication, RBAC, and OIDC

Enable app authentication in production:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  --set config.auth.enabled=true \
  --set config.auth.readonlyOpen=false
```

Use an existing Secret for durable tokens:

```bash
kubectl -n ai create secret generic sre-auth \
  --from-literal=ADMIN_TOKEN='<admin-token>' \
  --from-literal=VIEWER_TOKEN='<viewer-token>' \
  --from-literal=APP_SESSION_SECRET='<64-char-secret>' \
  --from-literal=RBAC_SERVICE_TOKENS_JSON='[]'

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  --set auth.existingSecret=sre-auth
```

OIDC/JWKS federation:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  --set config.auth.oidc.issuerUrl=https://issuer.example.com \
  --set config.auth.oidc.jwksUrl=https://issuer.example.com/.well-known/jwks.json \
  --set config.auth.oidc.audience=k8s-ai-sre \
  --set-json 'config.auth.groupRoleMapJson={"platform-admins":["admin"],"sre":["sre_operator"],"auditors":["viewer"]}'
```

## Airgapped Installs

Mirror or preload these images:

- Application image from `image.repository:image.tag`
- `docker.io/mohankrishna999/k8s-ai-agent` with the CPU or CUDA Ollama digest when `ollama.enabled=true`
- `docker.io/mohankrishna999/k8s-ai-agent@sha256:1f6a7f82997b2e21c47e8b692ea617472d3c2419e5b2794a9aaf21bc89b194fd` for Helm test and model pull hook (chart 3.1.11)

Then disable online model pull:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-prod.yaml \
  -f ./chart/k8s-ai-sre/values-airgapped.yaml \
  --set image.repository=registry.local/k8s-ai-agent \
  --set ollama.image.repository=registry.local/ollama \
  --set tests.image.repository=registry.local/curl
```

## Important Values

| Key | Default | Notes |
|---|---|---|
| `profile` | `default` | Install profile label |
| `platform.target` | `generic` | Platform metadata and platform-aware behavior |
| `image.repository` | `docker.io/mohankrishna999/k8s-ai-agent` | Override to `k8s-ai-agent` for kind-loaded local images |
| `image.tag` | `3.1.11` | Pinned default agent image |
| `config.ollamaModel` | `qwen3:8b` | Model used by bundled or external Ollama |
| `config.ollamaUrl` | bundled service URL | Set external Ollama URL when `ollama.enabled=false` |
| `config.llm.profileRoutingEnabled` | `false` | Enables one-pod task routing across named LLM profiles |
| `config.llm.modelProfiles` | see `values.yaml` | Maps profile names to provider/model/task metadata |
| `config.llm.extraModels` | `[]` | Optional extra Ollama models to pre-pull in the model-pull hook |
| `config.externalLlm.enabled` | `false` | Opt-in external LLM backend for approved pilots |
| `config.externalLlm.provider` | `openai-compatible` | `openai-compatible` or `anthropic` |
| `config.externalLlm.baseUrl` | `""` | External provider base URL; API key must come from a Secret |
| `config.rag.profiles` | see `values.yaml` | Names local RAG collections such as runbooks, incidents, and architecture |
| `config.auth.enabled` | `false` | Enable in prod |
| `auth.existingSecret` | `""` | Preferred for production secrets |
| `rbac.scope` | `cluster` | Use `namespace` for least-privilege team installs |
| `rbac.readSecrets` | `false` | Enable only where secret inspection is explicitly approved |
| `config.audit.enabled` | `true` | Stores pilot audit events in SQLite by default |
| `persistence.type` | `emptyDir` | Use `pvc` for durable history |
| `networkPolicy.enabled` | `false` | Enable only when your CNI enforces NetworkPolicy |
| `openshift.route.enabled` | `false` | Enabled by `values-openshift.yaml` |
| `openshift.randomUidCompatible` | `false` | Enabled by `values-openshift.yaml` |
| `ollama.enabled` | `false` | Enable in local/demo profiles or use external Ollama |
| `ollama.modelPull.enabled` | `true` | Disable for airgapped installs |
| `tests.enabled` | `true` | Creates a Helm test pod |
| `extraObjects` | `[]` | Render additional Kubernetes objects through Helm |

## Kubernetes API access

When both `networkPolicy.enabled` and `networkPolicy.egress.kubernetesApi` are true, a connected Helm installation reads the `kubernetes` Service and the `kubernetes` EndpointSlice in the `default` namespace. The policy permits TCP to individual Service and backend addresses. This covers CNIs that enforce policy before or after Service address translation.

For offline rendering, GitOps, other EndpointSlice names or installers without read access, set `networkPolicy.egress.kubernetesApiTargets` explicitly. An offline render without targets omits API access. Explicit targets replace discovery. Include every API Service IP and HTTPS backend IP with its actual port. Use plain IP addresses without CIDR suffixes. Replace both examples below with your cluster's addresses.

```yaml
networkPolicy:
  enabled: true
  egress:
    kubernetesApi: true
    kubernetesApiTargets:
      - {ip: "192.0.2.10", port: 443}
      - {ip: "192.0.2.20", port: 6443}
```

Inspect the Service with `kubectl -n default get svc kubernetes -o yaml` and the backends with `kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o yaml`. Update the release after an address or port change. Verify a permitted read from the application pod and confirm that an unrelated client cannot connect. A successful Helm connection test alone checks ingress only.

## Validation

Render every profile:

```bash
for f in chart/k8s-ai-sre/values*.yaml; do
  helm template sre chart/k8s-ai-sre -n ai -f "$f" >/tmp/k8s-ai-sre.yaml
done
```

Lint and run the built-in connection test:

```bash
helm lint ./chart/k8s-ai-sre
helm test sre -n ai
```

### Storage and upgrades

Set `persistence.type` to `pvc` for durable history or `emptyDir` for
temporary storage. Unknown types and read-only claims fail rendering. With
`ReadWriteOnce` or `ReadWriteOncePod`, keep one replica and disable autoscaling
or cap it at one. Leave `deployment.strategy` empty for the default `Recreate`
strategy. A custom strategy must specify `type: Recreate` and omit
`rollingUpdate`. Allow for downtime while the old writer stops and the new
pod mounts the claim. A writable shared volume alone does not provide
high availability for SQLite.

### Integration credential rotation

The app reads integration credentials from environment variables at startup.
When `integrations.createSecret=true` and `integrations.existingSecret` is
empty, the pod template records the Helm release revision. Each live Helm
upgrade replaces the pod, even if the credentials are unchanged. The marker
contains no password or password digest. A Helm rollback can restore an
older chart-managed Secret. Verify that the restored credentials are still
valid and rotate revoked credentials before resuming traffic.

For production, prefer `integrations.existingSecret`. Changes to an external
Secret under the same name need an explicit restart, including after a
rollback. Offline `helm template` renders also keep a constant revision.
For GitOps, change a non-sensitive pod annotation in the deployment source
when rotating credentials. For an operator-managed restart, replace the
deployment name and namespace with those of the selected release.

```bash
kubectl -n ai rollout restart deployment/sre-k8s-ai-sre
kubectl -n ai rollout status deployment/sre-k8s-ai-sre --timeout=5m
```

Verify a read-only request to the integration after the rollout.

## Uninstall

```bash
helm uninstall sre -n ai
kubectl delete secret sre-k8s-ai-sre-auth -n ai
```

The generated auth Secret is kept by default with `helm.sh/resource-policy:
keep` so uninstalling the chart does not silently rotate production tokens.

## Signature verification

For releases signed with the [Cosign release key](https://raw.githubusercontent.com/krishnamanaiducloud/k8s-ai-sre/main/cosign.pub), check the SHA-256 fingerprint of the DER public key against `artifacthub.io/signKey` and a trusted copy. Verify the immutable chart manifest digest using `cosign verify --key cosign.pub --new-bundle-format=false registry-1.docker.io/mohankrishna999/k8s-ai-sre@sha256:<digest>`. The Signed badge depends on registry evidence for each version.
