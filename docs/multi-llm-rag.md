# Multi-LLM and RAG Profiles

K8s AI SRE can run one agent pod with multiple task profiles for LLM and RAG
routing. Profiles do not require multiple app pods. On small kind/laptop
deployments, several profiles can intentionally point to the same lightweight
Ollama model.

## Default Local Demo Posture

`values-kind.yaml` enables profile routing and maps all LLM profiles to
`qwen3:1.7b`:

- `default` for quick summaries.
- `operational` for Kubernetes RCA and remediation explanations.
- `generic` for general questions.
- `rag` for RAG-grounded synthesis.
- `code` for Dockerfile, Helm, YAML, and code assistance.

This avoids loading large models on the local kind host while still exposing
the product routing shape.

## Helm Values

```yaml
config:
  llm:
    profileRoutingEnabled: true
    defaultProfile: default
    modelProfiles:
      generic:
        provider: ollama
        model: qwen3:1.7b
        taskTypes: ["generic"]
      operational:
        provider: ollama
        model: qwen3:1.7b
        taskTypes: ["incident_rca", "kubernetes_rca", "remediation"]
      rag:
        provider: ollama
        model: qwen3:1.7b
        taskTypes: ["rag", "large_document_analysis"]
    taskProfileMap:
      generic: generic
      incident_rca: operational
      rag: rag
```

For larger hosts, you can pre-pull optional extra local models:

```yaml
config:
  llm:
    extraModels:
      - qwen3.5:2b
```

Do not enable large models such as `qwen3:14b-q4_K_M` on small laptop kind
clusters. The model package alone is larger than many default WSL memory
limits, before runtime and Kubernetes overhead.

## External LLM Profiles

External providers remain disabled by default. When a customer explicitly
approves an external endpoint, configure `config.externalLlm` and inject
`EXTERNAL_LLM_API_KEY` through the integrations Secret. The same config is
visible to the multi-LLM router without putting secrets in ConfigMaps.

```yaml
config:
  externalLlm:
    enabled: true
    provider: openai-compatible
    baseUrl: https://llm-gateway.example.com/v1
    model: approved-enterprise-model
```

## RAG Profiles

One pod can expose multiple local RAG knowledge spaces. The default profiles
are:

- `runbooks`: SRE runbooks, Kubernetes references, and SOPs.
- `incidents`: historical incident and postmortem learning.
- `architecture`: service ownership, architecture, and Backstage context.

```yaml
config:
  rag:
    defaultProfile: runbooks
    profiles:
      runbooks:
        collection: sre_sops
        topK: 4
      incidents:
        collection: sre_sops_incidents
        topK: 4
      architecture:
        collection: sre_sops_architecture
        topK: 4
```

APIs:

```bash
curl http://localhost:8800/api/ai/llm/status
curl http://localhost:8800/api/rag/profiles
curl -s http://localhost:8800/api/rag/query \
  -H 'Content-Type: application/json' \
  -d '{"profile":"runbooks","query":"CrashLoopBackOff safe fix","k":4}'
```
