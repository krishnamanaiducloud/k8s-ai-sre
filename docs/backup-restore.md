# Backup And Restore

## Current Pilot State

Local/kind mode uses SQLite files for lightweight persistence. This is suitable
for demos and controlled pilots, not HA production.

## What To Back Up

- SQLite database files used by incidents, chat history, audit logs, and
  remediation history.
- Helm values used for the release.
- Kubernetes Secrets containing integration credentials.
- RAG/vector store data if enabled.

## Example Support Backup

```bash
kubectl -n ai get deploy,svc,cm,secret -o yaml > support-ai-resources.yaml
kubectl -n ai logs deploy/sre-k8s-ai-sre --tail=1000 > support-ai-api.log
```

If persistence is mounted on a PVC, use the customer's approved volume snapshot
or backup tool.

## Restore

1. Install the same chart version.
2. Restore Secrets and values.
3. Restore PVC or SQLite files through the approved storage workflow.
4. Run `python scripts/route_smoke.py --static-only`, then run live smoke
   against the restored endpoint when the cluster is intentionally available.

## HA Roadmap

See `persistence-ha-roadmap.md` for PostgreSQL and Redis migration phases.
