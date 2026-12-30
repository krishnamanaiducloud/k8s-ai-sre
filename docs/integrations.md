# Integrations

Integrations are optional. The first pilot should work without any external
SaaS dependency.

## Supported Integration Areas

- Ollama/local LLM.
- Prometheus metrics.
- Loki, Elasticsearch, and Splunk logs.
- Jaeger/Tempo traces.
- ArgoCD and GitOps status.
- Backstage developer portal and service catalog status.
- Trivy image scanning and SBOM generation.
- Slack, Teams, PagerDuty, and ServiceNow hooks where configured.

## Safe Pilot Guidance

- Start with Kubernetes events/status and Ollama.
- Add Prometheus/logs/traces only if the customer already has them available.
- Store tokens and credentials in Kubernetes Secrets, not ConfigMaps.
- Audit credential changes and scanner/report exports.

## Backstage

Backstage is optional. The UI exposes it under `Configure -> Backstage`.

Without an external Backstage instance, K8s AI SRE still shows a local
Backstage-style catalog from Kubernetes inventory and the AI SRE Operations
Prompt Pack:

- `GET /api/backstage/catalog`
- local workloads, services, ingress/route APIs, namespaces
- ownership/system metadata inferred from Kubernetes labels and annotations
- service selector mismatch checks
- operational prompt templates for RCA, pattern detection, prediction,
  recommendations, deployment risk, and safe execution

Use non-secret Helm values for portal URLs:

```yaml
config:
  backstage:
    url: "https://backstage.example.com"
    catalogUrl: "https://backstage.example.com/catalog"
```

Store tokens in a Kubernetes Secret, not a ConfigMap:

```bash
kubectl -n ai create secret generic sre-integrations \
  --from-literal=BACKSTAGE_TOKEN='<token>'
helm upgrade --install sre chart/k8s-ai-sre -n ai \
  --reuse-values \
  --set integrations.existingSecret=sre-integrations
```

External catalog ingestion and ownership sync are planned follow-up work. The
local catalog never invents services, owners, dependencies, or metrics.

## Validate

```bash
curl -s http://localhost:8800/api/integrations/status | jq
curl -s http://localhost:8800/api/backstage/catalog | jq
curl -s http://localhost:8800/api/observability/status | jq
curl -s http://localhost:8800/api/traces/status | jq
```
