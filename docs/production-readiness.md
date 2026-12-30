# Production Readiness

Use a local Kind pilot to rehearse deployment and recovery. Production approval
requires evidence from the intended target and a review of the exact release.
Follow the [production evidence procedure](PRODUCTION_EVIDENCE.md) to identify
the reviewed Helm archive and Docker images before recording results.

Use this gate before calling a build production-grade:

```bash
python scripts/production_gate.py --write-evidence-template
python scripts/production_gate.py --strict
python scripts/support_bundle.py --check
```

For OpenShift customers, require OpenShift evidence too:

```bash
python scripts/production_gate.py --strict --include-openshift
```

## Gate Levels

| Level | Meaning | Command |
| --- | --- | --- |
| Repo/static | Code, Helm, docs, demo lab, and security defaults validate locally | `python scripts/validate_pilot.py --static-only` |
| Internal pilot | Clean kind install, live smoke, and broken-app RCA demo pass | `python scripts/validate_pilot.py --live --base-url http://localhost:8800` |
| Production gate | Repository checks, four image scan sets and reviewed production records for the same release and target. | `python scripts/production_gate.py --strict` |
| Support handoff | Redacted static/live support bundle and customer handoff checklist are available | `python scripts/support_bundle.py --live` |

## Required Evidence

Place one record per category under `.deploy/evidence/` or select a separate
directory with `--evidence-dir`. Use the [required fields](PRODUCTION_EVIDENCE.md#production-records).
Signing evidence must be positive verification output; notes such as "Cosign
not installed" or "artifact not signed" remain blockers.

- `auth-smoke-YYYYMMDD.txt`: auth-enabled smoke output with protected endpoints accepting a real admin token.
- `target-cluster-YYYYMMDD.md` records installation, health, routes and RCA on the production target.
- `security-review-YYYYMMDD.md`: security review sign-off, residual risks, and approved compensating controls.
- `backup-restore-YYYYMMDD.md`: backup and restore drill result for the selected persistence mode.
- Preserve the complete `scans/` directory with Syft CycloneDX inventories and all raw Trivy and Grype reports.
- `cosign-verify-YYYYMMDD.txt`: image/chart signing or verification output.
- `openshift-YYYYMMDD.md`: OpenShift validation output when OpenShift is in scope.

## External Production Blockers

These are not repo-only tasks and remain required before claiming external
customer production readiness:

- Validate the production Helm profile in the target cluster.
- Run auth-enabled smoke with a real admin token and non-wildcard CORS.
- Complete customer/internal security review.
- Generate and retain SBOM for the exact release image.
- Sign or verify release artifacts according to the customer policy.
- Run a backup/restore drill for the selected persistence mode.
- Generate and review a support bundle for the exact pilot environment.
- Validate OpenShift restricted-v2/SCC/Route behavior on a real OpenShift cluster when OpenShift is in scope.

## HA And Persistence

The first production deployment should stay single-replica unless the customer
accepts the current SQLite/local-state limitations. Full multi-replica
production requires a separate PostgreSQL and Redis migration sprint covering:

- Incidents.
- RCA sessions.
- Timelines and hypotheses.
- Chat history.
- Remediation history.
- Audit logs beyond the existing optional audit PostgreSQL backend.
- Rate limiting, idempotency, signal bus, cache, and session state.

Do not claim full HA production readiness until the production gate passes and
the persistence/Redis migration has been validated.
