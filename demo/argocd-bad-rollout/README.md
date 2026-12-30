# ArgoCD Bad Rollout

This scenario is optional. `./demo/lab.sh deploy all` skips it unless the
ArgoCD `applications.argoproj.io` CRD exists.

Deploy:

```bash
./demo/lab.sh deploy argocd-bad-rollout
```

Expected Kubernetes symptom:

- ArgoCD Application is degraded or unable to sync.
- Source repo/path is intentionally invalid.

Expected AI RCA:

- Root cause: ArgoCD Application points to an invalid Git source/path.
- Evidence: Application sync status, conditions, and source configuration.
- Safe fix: correct repo URL/path/revision and sync through the GitOps workflow.

Validate:

```bash
kubectl -n argocd describe application k8s-ai-sre-demo-bad-rollout
```

Cleanup:

```bash
./demo/lab.sh cleanup argocd-bad-rollout
```
