# Demo Broken-App Lab

The broken-app lab in `demo/` provides repeatable Kubernetes failure scenarios
for kind-based pilots.

## Install A Scenario

```bash
./demo/lab.sh deploy crashloop-app
kubectl -n ai-demo get pods,pvc,hpa,svc
kubectl -n ai-demo get events --sort-by=.lastTimestamp
```

## Ask For RCA

```bash
curl -s http://localhost:8800/api/analyze \
  -H 'Content-Type: application/json' \
  -d '{"question":"What is broken in namespace ai-demo? Include evidence, root cause, safe fix, validation commands, rollback plan, and prevention.","stream":false}' | jq
```

## Scenarios

- `crashloop-app`
- `oomkill-app`
- `imagepullbackoff-app`
- `bad-readiness-probe`
- `bad-liveness-probe`
- `pending-insufficient-cpu`
- `pvc-pending`
- `service-selector-mismatch`
- `configmap-missing`
- `secret-missing`
- `hpa-not-scaling`
- `argocd-bad-rollout`
- `fluent-bit-buffering`

`argocd-bad-rollout` is optional and skipped unless ArgoCD CRDs are installed.

## Deploy All

```bash
./demo/lab.sh deploy all
./demo/lab.sh status
```

## Cleanup

```bash
./demo/lab.sh cleanup all
```

## Static Validation

```bash
python scripts/demo_lab_validate.py
python scripts/demo_rca_smoke.py --static-only
```

This checks that every scenario has manifests, README guidance, and parseable
YAML, and that the primary CrashLoopBackOff RCA contract includes summary,
cause, evidence, recommended action, validation, and rollback/cleanup fields.
It does not require a Kubernetes cluster.

## Live RCA Smoke Later

After a clean kind install and after deploying `crashloop-app`, run:

```bash
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
```

For auth-enabled pilot installs:

```bash
K8S_AI_ADMIN_TOKEN=<admin-token> \
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live --expect-auth
```
