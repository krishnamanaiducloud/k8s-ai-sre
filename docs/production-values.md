# Production Values

Use `chart/k8s-ai-sre/values-prod.yaml` or the equivalent
`chart/k8s-ai-sre/values-production.yaml` for first production-like pilots.

Security posture in this profile:

- Auth enabled.
- Read-only open mode disabled.
- `rbac.readSecrets=false`.
- NetworkPolicy enabled.
- Auto-remediation disabled.
- Remediation dry-run enabled.
- Audit logging enabled to `/data/audit.db`.
- CORS must be set to an explicit pilot UI origin.
- Read-only root filesystem enabled with explicit writable mounts.
- Optional PostgreSQL audit backend through a Secret-provided
  `AUDIT_DATABASE_URL`.

## Credentials

Do not put passwords, tokens, webhooks, or service credentials in ConfigMaps.
Use either an existing Secret:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-prod.yaml \
  --set integrations.existingSecret=k8s-ai-sre-integrations
```

or let the chart create an integration Secret:

```bash
--set integrations.createSecret=true \
--set integrations.secret.servicenowUser=<user> \
--set integrations.secret.servicenowPassword=<password>
```

Prefer `--set-file` or a private values file for real secrets.

## PostgreSQL Audit Store

SQLite remains the local fallback. For enterprise pilots that require central
audit storage:

```bash
kubectl -n ai create secret generic audit-postgres \
  --from-literal=AUDIT_DATABASE_URL='postgresql://user:pass@postgres:5432/k8s_ai_sre'

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-production.yaml \
  --set config.audit.backend=postgres \
  --set config.audit.databaseUrlSecretName=audit-postgres
```
