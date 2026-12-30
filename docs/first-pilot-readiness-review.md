# First Pilot Readiness Review

Decision: go for first internal pilot; conditional go for first external pilot.

## Blocking Issues

- A clean kind install and RCA demo still need to be validated on a machine with
  `kind`, `kubectl`, `helm`, and Docker on the same PATH.
- External customer pilot should use production values with auth, non-wildcard
  CORS, dry-run remediation, and documented persistence limitations.

## Non-Blocking Issues

- UI navigation source is not available; static bundle should not be edited
  directly for large nav changes.
- PostgreSQL and Redis are still roadmap for HA/multi-replica operation.
- OpenShift support is ready for validation but should be described as
  pilot/preview until tested in the target environment.
- Cosign signing is documented as a plan, not required for internal pilot.

## Pilot Install Checklist

- Build or pull the application image.
- Create kind cluster `aiops-demo` or target pilot namespace.
- Install with Helm.
- Verify pods, service, and UI/API access.
- Run `python scripts/validate_pilot.py --static-only` before live rehearsal.
- Deploy one broken-app scenario.

## Pilot Demo Checklist

- Open dashboard/API.
- Deploy `crashloop-app`.
- Show Kubernetes symptom and events.
- Call `/api/analyze`.
- Show summary, root cause, evidence, timeline, safe fix, validation, rollback,
  and audit event.
- Clean up with `./demo/lab.sh cleanup all`.

## Support Runbook

```bash
kubectl -n ai get pods,svc,cm,secret
kubectl -n ai logs deploy/sre-k8s-ai-sre --tail=200
kubectl -n ai describe deploy/sre-k8s-ai-sre
python scripts/route_smoke.py --static-only
python scripts/demo_lab_validate.py
python scripts/demo_rca_smoke.py --static-only
helm -n ai status sre
helm -n ai get values sre
```

## What To Tell Customers Honestly

K8s AI SRE helps reduce Kubernetes incident investigation time with
evidence-based RCA and safe remediation recommendations. The first pilot is best
for single-cluster, single-replica validation with local/on-prem AI. HA
persistence, Redis-backed distributed state, and full OpenShift certification
should be treated as roadmap or customer-specific validation items.
