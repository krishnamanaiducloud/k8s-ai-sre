# Ollama Model Setup

K8s AI SRE supports local/on-prem LLMs through Ollama. Deterministic RCA and
cluster diagnostics still work when the LLM is unavailable, but the AI narrative
is better when Ollama is reachable.

External hosted LLMs are optional and disabled by default. See
[External LLM Providers](external-llm.md) before enabling any provider that can
receive prompt context outside the cluster boundary.

## Local kind

Use the kind values profile for a demo-friendly setup:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-kind.yaml
```

## External Ollama

Use this for production-like pilots and OpenShift:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-production.yaml \
  --set ollama.enabled=false \
  --set config.ollama.url=http://ollama.example.internal:11434/api/generate
```

## External LLM Providers

External OpenAI-compatible or Anthropic providers can be enabled with
`config.externalLlm.enabled=true`, but this is not the default pilot posture.
Use a Kubernetes Secret for `EXTERNAL_LLM_API_KEY`; do not put provider tokens
in ConfigMaps or committed values files.

## Model Selection

Choose a model that fits available CPU/GPU and memory. Start with the chart
default for pilots, then tune after measuring latency and answer quality.

## Validate

```bash
kubectl -n ai get pods
kubectl -n ai logs deploy/sre-k8s-ai-sre --tail=100
curl -s http://localhost:8800/api/llm/status | jq
```
