# Air-Gapped Install

Use this when the cluster cannot pull images or models from the internet.

## Prepare Images

Mirror these images into your internal registry:

- K8s AI SRE application image.
- Ollama image if using bundled Ollama.
- Helm test image if chart tests are enabled.
- Any demo workload images you plan to use, such as `busybox:1.36`.

## Values

Use either profile name:

```bash
chart/k8s-ai-sre/values-airgapped.yaml
chart/k8s-ai-sre/values-airgap.yaml
```

Example:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-production.yaml \
  -f chart/k8s-ai-sre/values-airgapped.yaml \
  --set image.repository=registry.internal/k8s-ai-agent \
  --set image.tag=3.1.10
```

## Ollama

For air-gapped pilots, preload model files or point K8s AI SRE at an external
Ollama endpoint that already has the approved model.

```bash
--set config.ollama.url=http://ollama.ai.svc.cluster.local:11434/api/generate
--set ollama.modelPull.enabled=false
```

## Validate

```bash
helm lint chart/k8s-ai-sre
helm template sre chart/k8s-ai-sre -n ai \
  -f chart/k8s-ai-sre/values-production.yaml \
  -f chart/k8s-ai-sre/values-airgapped.yaml
```
