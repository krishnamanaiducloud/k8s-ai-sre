# Security

Pilot security defaults are centered on safe investigation, not automated
cluster mutation.

## Production/Pilot Defaults

- Auth enabled in `values-prod.yaml`.
- `values-production.yaml` is provided as a production alias with the same safe
  posture.
- Remediation disabled.
- Remediation dry-run enabled.
- Secret reads disabled by default with `rbac.readSecrets=false`.
- NetworkPolicy enabled where the CNI enforces it.
- Audit logging enabled.
- Integration credentials use Kubernetes Secrets.
- External LLM providers are disabled by default. If enabled, provider API keys
  must be injected through Kubernetes Secrets, and prompt data may leave the
  cluster boundary depending on the provider endpoint.
- Production values use a read-only root filesystem with writable `/tmp`,
  `/data`, and Trivy cache mounts.

Local kind values keep auth and NetworkPolicy relaxed for demo speed and set
`INSECURE_DEMO_MODE=true`; do not use that profile for customer environments.

Runtime posture is available at:

```bash
curl -H "Authorization: Bearer <admin-token>" http://localhost:8800/api/security/posture
```

## Audit Log

The audit log stores events in SQLite at `/data/audit.db` by default and can
use PostgreSQL when `AUDIT_BACKEND=postgres` and `AUDIT_DATABASE_URL` are set.
Events include actor, source IP, action, resource, namespace, cluster, request
ID, result, reason, and redacted metadata.

Initial audited actions:

- Login success/failure.
- `/api/analyze` RCA requests.
- Incident timeline views.
- Remediation recommendations, approvals, and execution attempts.
- GitOps patch/reconcile requests.
- Security config changes and scanner credential changes.
- Secret access attempts.
- Scanner execution and report exports.
- Auth middleware denials.

Read events:

```bash
curl -H "Authorization: Bearer <admin-token>" http://localhost:8800/api/audit
```

Audit failures are best-effort unless `AUDIT_STRICT=true`.

For PostgreSQL audit storage, create a Secret containing the connection URL and
reference it from Helm:

```bash
kubectl -n ai create secret generic audit-postgres \
  --from-literal=AUDIT_DATABASE_URL='postgresql://user:pass@postgres:5432/k8s_ai_sre'

helm upgrade --install sre ./chart/k8s-ai-sre -n ai \
  -f chart/k8s-ai-sre/values-production.yaml \
  --set config.audit.backend=postgres \
  --set config.audit.databaseUrlSecretName=audit-postgres
```

Do not place database passwords, registry credentials, tokens, webhooks, or raw
request payloads in ConfigMaps or audit metadata.

## External LLM Data Boundary

The default LLM posture is local/on-prem Ollama. External providers require
`EXTERNAL_LLM_ENABLED=true` and an explicit provider endpoint/model. Treat this
as a customer security decision because RCA prompts can include Kubernetes
metadata, events, logs, object names, namespaces, and remediation context.

Use an existing integrations Secret for provider keys:

```bash
kubectl -n ai create secret generic sre-integrations \
  --from-literal=EXTERNAL_LLM_API_KEY='<approved-provider-token>'
```

Then reference that Secret in Helm with `integrations.existingSecret`.
