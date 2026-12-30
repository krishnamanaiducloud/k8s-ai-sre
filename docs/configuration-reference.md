# Configuration Reference

Prefer Helm values over raw manifests.

## Core Values

- `image.repository`, `image.tag`, `image.pullPolicy`
- `config.auth.enabled`
- `config.cors.allowOrigins`
- `config.ollama.url`
- `config.llm.profileRoutingEnabled`
- `config.llm.modelProfiles`
- `config.externalLlm.enabled`
- `config.rag.profiles`
- `config.backstage.url`
- `config.remediation.enabled`
- `config.remediation.dryRun`
- `config.audit.backend`
- `config.features`
- `rbac.readSecrets`
- `networkPolicy.enabled`

## Profiles

- `values-kind.yaml`: local kind demo.
- `values-production.yaml`: production-like pilot defaults.
- `values-prod.yaml`: production profile.
- `values-openshift.yaml`: OpenShift overlay.
- `values-airgapped.yaml` or `values-airgap.yaml`: air-gapped overlay.

## Validate Configuration

```bash
python scripts/helm_profile_tests.py
helm template sre chart/k8s-ai-sre -n ai \
  -f chart/k8s-ai-sre/values-production.yaml
```

## Environment Variables

Most runtime settings are injected by the chart ConfigMap/Secret templates. Keep
tokens and passwords in Secrets.

### External LLM

External LLM support is disabled by default. Configure it only after the
customer approves the data boundary:

- `config.externalLlm.enabled`: default `false`
- `config.externalLlm.provider`: `openai-compatible` or `anthropic`
- `config.externalLlm.baseUrl`: provider base URL
- `config.externalLlm.model`: approved model/deployment name
- `config.externalLlm.requireApiKey`: default `true`
- `integrations.existingSecret`: preferred Secret source for
  `EXTERNAL_LLM_API_KEY`

Do not put provider tokens in ConfigMaps or committed values files.

### Multi-LLM and RAG Profiles

One agent pod can expose multiple task profiles without running multiple app
pods. Use [Multi-LLM and RAG Profiles](multi-llm-rag.md) for examples.

- `config.llm.profileRoutingEnabled`: enables task-to-profile routing.
- `config.llm.defaultProfile`: fallback profile name.
- `config.llm.modelProfiles`: named provider/model/task profile definitions.
- `config.llm.taskProfileMap`: explicit task-to-profile overrides.
- `config.llm.extraModels`: optional extra Ollama models to pre-pull.
- `config.rag.defaultProfile`: default RAG knowledge profile.
- `config.rag.profiles`: named local RAG collections.

### Backstage

Backstage support is optional and appears in the UI at `Configure -> Backstage`.

- `config.backstage.url`: Backstage base URL, for example
  `https://backstage.example.com`.
- `config.backstage.catalogUrl`: optional catalog URL. If omitted, the UI and
  status metadata assume `<BACKSTAGE_URL>/catalog`.
- `integrations.existingSecret`: preferred Secret source for `BACKSTAGE_TOKEN`.
- `integrations.secret.backstageToken`: non-production convenience value when
  `integrations.createSecret=true`.

Do not put Backstage tokens in ConfigMaps or committed values files.
