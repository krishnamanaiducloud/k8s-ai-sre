# Support Bundle

Use a support bundle when handing a pilot to another engineer or when opening a
support issue. The bundle is redacted best-effort and contains validation
outputs, selected docs, Helm values, feature maturity, and optional live cluster
diagnostics.

## Static Bundle

Does not require Kubernetes, Ollama, Helm connectivity, or a running app:

```bash
python scripts/support_bundle.py --static-only
```

The command prints the generated zip path under `.deploy/support/`.

## Live Bundle

Run only when intentionally collecting details from a pilot cluster:

```bash
export K8S_AI_BASE_URL=http://localhost:8800
export K8S_AI_ADMIN_TOKEN=<admin-token>
python scripts/support_bundle.py --live --expect-auth
```

PowerShell:

```powershell
$env:K8S_AI_BASE_URL = "http://localhost:8800"
$env:K8S_AI_ADMIN_TOKEN = "<admin-token>"
python scripts/support_bundle.py --live --expect-auth
```

Live mode collects:

- `kubectl get nodes`
- app namespace pods and events
- recent app logs
- Helm status and rendered values
- auth-aware route smoke output

## Redaction

The script redacts common token, password, secret, API key, and bearer-token
patterns before writing files. Still review the zip before sharing outside the
team, especially if live mode was used.

Do not include raw Kubernetes Secret manifests, private kubeconfigs, customer
application logs containing regulated data, or provider API keys in external
handoffs.

## Validation

```bash
python scripts/support_bundle.py --check
```

This check is included in static pilot validation.
