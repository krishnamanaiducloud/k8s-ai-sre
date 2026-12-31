# Installation

Helm is the primary supported installation method for pilots and production-like
deployments.

## Local Kind

Use `chart/k8s-ai-sre/values-kind.yaml`:

```bash
kind create cluster --name aiops-demo --config kind-cluster.yaml
docker build -t k8s-ai-agent:3.1.11 ./app
kind load docker-image k8s-ai-agent:3.1.11 --name aiops-demo
helm upgrade --install sre ./chart/k8s-ai-sre -n ai --create-namespace -f chart/k8s-ai-sre/values-kind.yaml
```

## Production Pilot

Use `chart/k8s-ai-sre/values-prod.yaml` and override registry, ingress/route,
CORS origin, and external Ollama endpoint as needed.

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-prod.yaml \
  --set image.repository=<registry>/k8s-ai-agent \
  --set image.tag=3.1.11 \
  --set config.corsAllowOrigins=https://<pilot-host>
```

## Raw Manifests

Raw manifests under `app/*.yaml`, `ollama.yaml`, `openwebui.yaml`, and `ui.yaml`
are retained for development/debugging. They are not the primary pilot install
path.
