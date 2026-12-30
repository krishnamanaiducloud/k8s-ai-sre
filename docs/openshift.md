# OpenShift

OpenShift support is Helm-first. For first pilots, treat OpenShift as preview
until rendered manifests are validated in the target customer cluster.

## Recommended Pilot Posture

- Use `values-production.yaml` or `values-prod.yaml` plus
  `values-openshift.yaml`.
- Prefer restricted-v2 compatibility.
- Do not grant `anyuid` by default.
- Prefer external Ollama for the first OpenShift pilot.
- Use Route support from the chart.

```bash
oc new-project ai

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-prod.yaml \
  -f chart/k8s-ai-sre/values-openshift.yaml \
  --set config.ollamaUrl=http://<external-ollama-host>:11434/api/generate \
  --set config.corsAllowOrigins=https://<route-host>

oc -n ai rollout status deploy/sre-k8s-ai-sre --timeout=180s
oc -n ai get route
oc -n ai get route sre-k8s-ai-sre -o jsonpath='https://{.spec.host}/ui{"\n"}'
```

Bundled Ollama is disabled in the OpenShift profile because GPU, PVC, and SCC
requirements vary widely by cluster.

## SCC And UID Model

The OpenShift profile is designed for `restricted-v2`:

- `podSecurityContext` is `null` so OpenShift can assign a project-specific
  random non-root UID.
- Container hardening keeps `allowPrivilegeEscalation=false` and drops all
  Linux capabilities.
- The chart does not request `anyuid`.
- `openshift.scc.createRoleBinding=false` by default. Enable it only when the
  cluster requires an explicit restricted-v2 role binding:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai \
  -f chart/k8s-ai-sre/values-production.yaml \
  -f chart/k8s-ai-sre/values-openshift.yaml \
  --set openshift.scc.createRoleBinding=true \
  --set openshift.scc.name=restricted-v2
```

## Diagnostics

The app exposes OpenShift diagnostics without breaking vanilla Kubernetes:

```bash
curl -H "Authorization: Bearer <admin-token>" https://<route-host>/api/openshift/status
curl -H "Authorization: Bearer <admin-token>" https://<route-host>/api/openshift/diagnostics
```

The diagnostics report checks OpenShift Routes, SCCs, ClusterOperators, OLM
CSVs/subscriptions, and MachineConfigPools when the service account has
permission. Missing permissions are reported as unavailable instead of failing
the app.

The Helm chart grants read-only permissions for:

- `route.openshift.io/routes`
- `security.openshift.io/securitycontextconstraints`
- `config.openshift.io/clusteroperators` and `clusterversions`
- `operators.coreos.com` CSVs/subscriptions/install plans/operator groups
- `machineconfiguration.openshift.io/machineconfigpools`
- `image.openshift.io/imagestreams`

## Validation

Run these before a customer OpenShift pilot:

```bash
helm lint chart/k8s-ai-sre
helm template sre chart/k8s-ai-sre -n ai \
  -f chart/k8s-ai-sre/values-production.yaml \
  -f chart/k8s-ai-sre/values-openshift.yaml

oc adm policy who-can use scc restricted-v2
oc -n ai auth can-i get routes.route.openshift.io --as system:serviceaccount:ai:sre-k8s-ai-sre
oc auth can-i get clusteroperators.config.openshift.io --as system:serviceaccount:ai:sre-k8s-ai-sre
```
