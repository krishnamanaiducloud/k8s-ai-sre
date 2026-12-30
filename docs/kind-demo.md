# Kind Demo

Blessed local demo defaults:

- Cluster: `aiops-demo`
- Namespace: `ai`
- Helm release: `sre`
- Image: `k8s-ai-agent:latest`
- UI/API: `http://localhost:8800`

`localhost:8800` is guaranteed only when the cluster is created from this
repo's `kind-cluster.yaml`, which maps host port 8800 to NodePort 30800. Older
local clusters may expose a different host port; recreate the kind cluster when
you want to validate the documented quickstart exactly.

## Repo-Only Checks Before Live Kind

```bash
python scripts/validate_pilot.py --static-only
python scripts/route_smoke.py --static-only
python scripts/demo_rca_smoke.py --static-only
```

## Make Targets

```bash
make kind-create
make kind-build-load
make kind-install
make kind-observability
make kind-smoke
make kind-reset
make kind-clean
```

## PowerShell/Bash Equivalent

```bash
kind create cluster --name aiops-demo --config kind-cluster.yaml
IMAGE=k8s-ai-agent:latest sh ./app/build-image.sh --build-arg INSTALL_TRIVY=1
kind load docker-image k8s-ai-agent:latest --name aiops-demo
helm upgrade --install sre ./chart/k8s-ai-sre -n ai --create-namespace -f chart/k8s-ai-sre/values-kind.yaml
kubectl -n ai rollout status deploy/sre-k8s-ai-sre --timeout=180s
bash scripts/install_observability_kind.sh
kubectl top nodes
kubectl top pods -n ai
python scripts/route_smoke.py --base-url http://localhost:8800
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
```

`scripts/install_observability_kind.sh` installs Metrics Server in
`kube-system`, Prometheus in `monitoring`, Loki in `logging`, and Tempo in
`tracing`. Metrics Server uses the kind-compatible `--kubelet-insecure-tls`
argument so `kubectl top` works on local kind nodes.

The kind profile deploys bundled Ollama and enables operational LLM polish on
top of deterministic RCA. If a laptop is CPU/RAM constrained, install with
`--set config.llm.operationalEnabled=false`; RCA still works without LLM
polish.

## Cleanup

```bash
helm uninstall sre -n ai
kind delete cluster --name aiops-demo
```
