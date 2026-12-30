# Pilot Quickstart

K8s AI SRE reduces Kubernetes incident investigation time with evidence-based
RCA, local/on-prem AI, and safe remediation recommendations.

Helm is the primary supported install path. Raw manifests are for development
and debugging.

Official pilot defaults are release `sre`, namespace `ai`, and kind cluster
`aiops-demo`. If an older local machine has a Helm release named
`k8s-ai-sre`, treat it as a previously deployed legacy example and reinstall
with `sre` for the documented quickstart.

## Pilot Validation Phases

Current repo-only mode intentionally does not create or validate a live kind
cluster, does not require Ollama, and does not call live Kubernetes APIs.

### Phase A: Repo/Static Readiness

Run these before scheduling a live rehearsal:

```bash
ruff check app/
python -m py_compile app/api.py
python scripts/route_smoke.py --static-only
helm lint chart/k8s-ai-sre
python scripts/helm_profile_tests.py
python scripts/validate_pilot.py --static-only
python scripts/demo_lab_validate.py
python scripts/demo_rca_smoke.py --static-only
python scripts/support_bundle.py --check
```

For an auth-enabled pilot API later, use:

```bash
export K8S_AI_BASE_URL=http://localhost:8800
export K8S_AI_EXPECT_AUTH=true
export K8S_AI_ADMIN_TOKEN=<admin-token>
python scripts/route_smoke.py --base-url "$K8S_AI_BASE_URL" --expect-auth --admin-token "$K8S_AI_ADMIN_TOKEN"
```

PowerShell equivalent:

```powershell
$env:K8S_AI_BASE_URL = "http://localhost:8800"
$env:K8S_AI_EXPECT_AUTH = "true"
$env:K8S_AI_ADMIN_TOKEN = "<admin-token>"
python scripts/route_smoke.py --base-url $env:K8S_AI_BASE_URL --expect-auth --admin-token $env:K8S_AI_ADMIN_TOKEN
```

### Phase B: Live Kind Rehearsal Later

Run this only when you are intentionally validating a clean local cluster:

```bash
make kind-clean
make kind-create
make kind-build-load
make kind-install
make kind-observability
make kind-smoke
make pilot-validate
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
```

Do not claim live validation passed until Phase B has been run on a clean
cluster.

## Prerequisites

- Docker
- kind
- kubectl
- Helm
- Python 3.11+
- 8 GB free memory for the bundled local Ollama demo

## 5-Minute Kind Install

```bash
kind create cluster --name aiops-demo --config kind-cluster.yaml
IMAGE=k8s-ai-agent:3.1.10 sh ./app/build-image.sh --build-arg INSTALL_TRIVY=1
kind load docker-image k8s-ai-agent:3.1.10 --name aiops-demo

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-kind.yaml

kubectl -n ai rollout status deploy/sre-k8s-ai-sre --timeout=180s
bash scripts/install_observability_kind.sh
kubectl top nodes
kubectl top pods -n ai
python scripts/route_smoke.py --base-url http://localhost:8800
python scripts/support_bundle.py --live
```

Open `http://localhost:8800/ui`.

The observability installer deploys Metrics Server, Prometheus, Loki, and Tempo
for the local rehearsal. Metrics Server is required for `kubectl top` and for
CPU/memory fallbacks when Prometheus history is not available.

## Production Helm Pilot

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-prod.yaml \
  --set image.repository=<registry>/k8s-ai-agent \
  --set image.tag=3.1.10 \
  --set config.corsAllowOrigins=https://<pilot-host>
```

For production-like pilots, set auth tokens through the chart auth Secret or an
existing Secret. Put integration credentials in an existing Secret or in
`integrations.secret` with `integrations.createSecret=true`.

## Ollama

Kind demo: `values-kind.yaml` deploys bundled Ollama and enables operational
LLM polish on top of deterministic RCA. If the demo host is CPU/RAM
constrained, set `--set config.llm.operationalEnabled=false`; deterministic RCA
continues to work.

Production/OpenShift: prefer an external hardened Ollama service:

```bash
--set config.ollamaUrl=http://<ollama-host>:11434/api/generate
```

## RCA Demo

```bash
./demo/lab.sh deploy crashloop-app
kubectl -n ai-demo get pods -w
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --strict-live
./demo/lab.sh cleanup crashloop-app
```

Expected output includes a summary, likely root cause, evidence, recommended
safe fix, validation commands, rollback plan, and prevention guidance.

Additional repeatable failure scenarios are documented in
`docs/demo-broken-app-lab.md`.

## Verify

```bash
ruff check app/
python -m py_compile app/api.py
python scripts/route_smoke.py --static-only
helm lint chart/k8s-ai-sre
python scripts/helm_profile_tests.py
python scripts/demo_rca_smoke.py --static-only
python scripts/validate_pilot.py --static-only
python scripts/support_bundle.py --check
```

Before a customer handoff, generate a support bundle and follow
`docs/customer-pilot-handoff.md`.

## Uninstall

```bash
helm uninstall sre -n ai
kind delete cluster --name aiops-demo
```

## Known Limitations

- SQLite/local persistence is the default.
- Run one app replica unless PostgreSQL and Redis are added.
- Bundled Ollama requires material CPU/memory and model download time.
- OpenShift support is Helm-render validated and should be customer-cluster
  validated before a regulated pilot.
