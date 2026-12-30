# Broken-App Demo Lab

This lab installs intentionally broken Kubernetes workloads so a pilot user can
exercise the core K8s AI SRE workflow:

1. Install K8s AI SRE with Helm.
2. Deploy one broken workload into `ai-demo`.
3. Observe the Kubernetes symptom.
4. Ask K8s AI SRE for RCA.
5. Review evidence, timeline, and the safe fix.
6. Clean up the workload.

The scenarios are designed for kind and do not require cloud resources.

## Quick Start

```bash
# Deploy one scenario
./demo/lab.sh deploy crashloop-app

# Watch symptoms
kubectl -n ai-demo get pods,pvc,hpa,svc
kubectl -n ai-demo get events --sort-by=.lastTimestamp

# Resolve the failing pod, then ask the API for RCA
POD="$(kubectl -n ai-demo get pod -l app=crashloop-app -o jsonpath='{.items[0].metadata.name}')"
curl -s http://localhost:8800/api/analyze \
  -H 'Content-Type: application/json' \
  -d "{\"question\":\"Why is pod ai-demo/${POD} failing? Include evidence, safest fix, validation command, and rollback cleanup command.\",\"stream\":false}" | jq

# Clean up one scenario
./demo/lab.sh cleanup crashloop-app
```

Deploy everything that works on plain kind:

```bash
./demo/lab.sh deploy all
./demo/lab.sh status
./demo/lab.sh cleanup all
```

Compatibility wrappers remain available:

```bash
./demo/deploy-demo.sh crashloop-app
./demo/cleanup-demo.sh crashloop-app
```

## Scenarios

| Scenario | Expected Kubernetes symptom | Safe fix |
| --- | --- | --- |
| `crashloop-app` | `CrashLoopBackOff` | Fix the container command/image and roll out |
| `oomkill-app` | `OOMKilled` restarts | Raise memory limit or fix memory growth |
| `imagepullbackoff-app` | `ImagePullBackOff` | Correct image/tag or registry credentials |
| `bad-readiness-probe` | Pod running but not ready | Point readiness probe at a valid endpoint |
| `bad-liveness-probe` | Repeated liveness restarts | Fix liveness probe target/thresholds |
| `pending-insufficient-cpu` | Pod `Pending` with insufficient CPU | Reduce request or add capacity |
| `pvc-pending` | PVC `Pending` | Use a valid StorageClass or pre-provision PV |
| `service-selector-mismatch` | Service has no endpoints | Align Service selector with pod labels |
| `configmap-missing` | `CreateContainerConfigError` | Create ConfigMap or change reference |
| `secret-missing` | `CreateContainerConfigError` | Create Secret or change reference |
| `hpa-not-scaling` | HPA cannot calculate CPU metric | Add CPU requests and metrics-server |
| `argocd-bad-rollout` | ArgoCD app degraded/out-of-sync | Fix Git source/manifest and sync |
| `fluent-bit-buffering` | Buffer files grow and pod may be evicted | Fix output destination/backpressure |

`argocd-bad-rollout` is skipped by `deploy all` unless
`applications.argoproj.io` exists.

## Expected AI RCA Shape

For each scenario, the AI answer should include:

- Summary of what is broken.
- Severity and confidence.
- Root cause or likely cause.
- Evidence from pod status, events, probes, PVCs, HPA, or Services.
- Timeline of recent Kubernetes events.
- Blast radius in namespace `ai-demo`.
- Safe recommended fix.
- Validation command.
- Rollback or cleanup command.

## Useful Validation Commands

```bash
kubectl -n ai-demo get pods -o wide
kubectl -n ai-demo describe pod -l app=crashloop-app
kubectl -n ai-demo get events --sort-by=.lastTimestamp
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
python scripts/demo_lab_validate.py
```

## Cleanup

```bash
./demo/lab.sh cleanup all
kubectl delete namespace ai-demo --ignore-not-found=true
```
