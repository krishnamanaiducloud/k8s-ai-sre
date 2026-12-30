# Customer Pilot Handoff

This checklist turns a working internal demo into a controlled pilot handoff.
Use it before sharing the product with a customer engineer.

## Product Scope To State Clearly

K8s AI SRE reduces Kubernetes incident investigation time with evidence-based
RCA, local/on-prem AI, and safe remediation recommendations.

Do not claim:

- Full HA production readiness without PostgreSQL and Redis migration evidence.
- OpenShift production support without target-cluster validation.
- Autonomous remediation unless the customer explicitly enables it.
- External LLM data-boundary approval unless the customer has approved the
  provider endpoint and prompt handling.

## Pre-Handoff Gates

```bash
python scripts/validate_pilot.py --static-only
python scripts/production_gate.py
python scripts/support_bundle.py --check
```

For a live kind rehearsal:

```bash
make kind-clean
make kind-create
make kind-build-load
make kind-install
make kind-observability
make kind-smoke
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
```

For a customer cluster, capture evidence under `.deploy/evidence/` and run:

```bash
python scripts/production_gate.py --strict
```

## Handoff Package

Include:

- Install command used.
- Helm values profile and overrides.
- Access URL and auth instructions.
- Demo broken-app scenario chosen.
- Expected RCA output structure.
- Known limitations.
- Support bundle zip from `python scripts/support_bundle.py --live`.
- Rollback/uninstall command.

## Customer Demo Script

1. Install with Helm.
2. Open `/ui` and show cluster health.
3. Deploy the CrashLoopBackOff demo scenario.
4. Run `/api/analyze` or the RCA workflow.
5. Show summary, root cause, evidence, timeline, safe fix, validation command,
   rollback plan, and prevention recommendation.
6. Show audit log entry for the RCA/remediation recommendation.
7. Uninstall cleanly.

## Go / No-Go

Go when:

- Static validation passes.
- Live install and route smoke pass in the target environment.
- The RCA demo works with deterministic evidence.
- Auth, CORS, remediation dry-run, NetworkPolicy, and Secret-read settings are
  reviewed.
- The support bundle is generated and reviewed.

No-go when:

- `/api/health` version does not match the release.
- Protected endpoints unexpectedly allow unauthenticated access.
- Remediation is not dry-run/disabled by default.
- Customer data-boundary questions are unresolved.
- OpenShift behavior is assumed rather than validated.
