# Deployment options

This directory contains deployment artifacts beyond the raw Kubernetes YAML
manifests in the repo root.

## Helm (recommended)

The Helm chart lives at `@chart/k8s-ai-sre`. See its
[README](../chart/k8s-ai-sre/README.md) for install instructions and the
values reference.

```bash
helm install sre ../chart/k8s-ai-sre \
  --namespace ai --create-namespace \
  -f ../chart/k8s-ai-sre/values-prod.yaml
```

## ArgoCD

`argocd-application.yaml` ships the chart via GitOps. Edit the `repoURL` /
`targetRevision` / `valueFiles` fields to match your environment, then:

```bash
kubectl apply -f argocd-application.yaml
argocd app sync k8s-ai-sre
```

## Raw YAML (legacy path)

For quick demos and kind clusters without Helm/ArgoCD, the original
single-file manifests remain at the repo root:
- `app/api-deployment.yaml`
- `app/rbac.yaml`
- `ollama.yaml` (or `ollama-pvc.yaml`)
- `openwebui.yaml`
- `ui.yaml`

Apply with `./demo.sh apply` or `kubectl apply -f`.

## Choosing a path

| Use case | Path |
|---|---|
| Local kind / WSL / quick demo | Raw YAML via `./demo.sh apply` |
| Single-cluster production | Helm chart with `values-prod.yaml` |
| Multi-cluster / declarative / git-backed | ArgoCD Application → Helm chart |
| Kustomize shop | (not yet provided — PRs welcome; the Helm chart is straightforward to kustomize-ify) |
