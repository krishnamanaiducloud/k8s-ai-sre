# External LLM Providers

K8s AI SRE defaults to deterministic RCA plus local/on-prem Ollama. External
LLM providers are supported only as an opt-in narrative backend and are disabled
by default.

Use this only when the pilot/customer has approved sending prompt context to an
external endpoint.

## Supported Providers

- `openai-compatible`: OpenAI-compatible chat completions APIs, including many
  private gateways, hosted vLLM, OpenRouter-style gateways, and compatible
  enterprise proxies.
- `anthropic`: Anthropic Messages API format.

Deterministic RCA, evidence collection, pattern matching, timelines, and safe
remediation recommendations continue to work without an external LLM.

## Helm Configuration

Production example using an existing Kubernetes Secret:

```bash
kubectl -n ai create secret generic sre-integrations \
  --from-literal=EXTERNAL_LLM_API_KEY='<approved-provider-token>'

helm upgrade --install sre ./chart/k8s-ai-sre -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-production.yaml \
  --set integrations.existingSecret=sre-integrations \
  --set config.externalLlm.enabled=true \
  --set config.externalLlm.provider=openai-compatible \
  --set config.externalLlm.baseUrl=https://llm-gateway.example.com/v1 \
  --set config.externalLlm.model=approved-rca-model
```

Anthropic example:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre -n ai \
  -f chart/k8s-ai-sre/values-production.yaml \
  --set integrations.existingSecret=sre-integrations \
  --set config.externalLlm.enabled=true \
  --set config.externalLlm.provider=anthropic \
  --set config.externalLlm.baseUrl=https://api.anthropic.com \
  --set config.externalLlm.model=claude-3-5-sonnet-latest
```

## Environment Variables

| Variable | Default | Description |
|---|---:|---|
| `EXTERNAL_LLM_ENABLED` | `false` | Enables external provider routing for `agent.call_llm()` |
| `EXTERNAL_LLM_PROVIDER` | `openai-compatible` | `openai-compatible` or `anthropic` |
| `EXTERNAL_LLM_BASE_URL` | empty | Provider base URL or full chat/messages URL |
| `EXTERNAL_LLM_MODEL` | empty | Provider model/deployment name |
| `EXTERNAL_LLM_ALLOW_MODEL_OVERRIDE` | `false` | Allows request call sites to override `EXTERNAL_LLM_MODEL`; keep false for pilots |
| `EXTERNAL_LLM_API_KEY` | empty | Secret token injected from Kubernetes Secret |
| `EXTERNAL_LLM_REQUIRE_API_KEY` | `true` | Set false only for approved private unauthenticated gateways |
| `EXTERNAL_LLM_TIMEOUT` | `45` | Request timeout in seconds |
| `EXTERNAL_LLM_MAX_TOKENS` | `768` | Max generated tokens for narrative response |
| `EXTERNAL_LLM_TEMPERATURE` | `0.0` | Temperature for deterministic responses |

Do not place `EXTERNAL_LLM_API_KEY` in ConfigMaps, checked-in values files, or
release notes.

## Validate

```bash
curl -H "Authorization: Bearer <admin-token>" http://localhost:8800/api/llm/status | jq
```

Expected disabled default:

```json
{
  "provider": "ollama",
  "external_enabled": false
}
```

When enabled, the endpoint reports the configured provider and a redacted/safe
base URL. It does not return API keys.
