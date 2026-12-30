# Product Readiness Gap Analysis

Date: 2026-07-06
Version reference: 3.1.0

Product direction:

K8s AI SRE reduces Kubernetes incident investigation time by using
deterministic evidence, local/on-prem AI, and safe remediation
recommendations.

This analysis reflects the current repository state after the pilot-readiness
work already present in the repo: Helm-first install docs, kind demo defaults,
secure production values, audit logging, deterministic CrashLoopBackOff demo,
structured RCA envelope, feature visibility metadata, and validation scripts.

## 1. Installation Experience

- Current state: Helm is documented as the primary install path. Raw manifests
  are positioned as development/debug paths. Pilot docs and chart docs exist.
- Problem: The install surface is still broad, with multiple scripts, chart
  profiles, and legacy references that can confuse a first-time customer.
- Customer impact: Pilot engineers may choose a non-primary path and hit
  unsupported behavior before they see the core RCA workflow.
- Recommended fix: Keep README short, point to one quickstart, and make every
  install snippet use the same release, namespace, image tag, and validation
  commands.
- Files likely affected: `README.md`, `docs/installation.md`,
  `docs/pilot-quickstart.md`, `chart/k8s-ai-sre/README.md`, `demo.sh`,
  `clean.sh`, `Makefile`.
- Priority: P1
- Effort: M
- Blocks first pilot customer: No for internal pilot; possible for external
  pilot if docs drift returns.

## 2. Local Kind Demo Experience

- Current state: The blessed local cluster is `aiops-demo`, namespace `ai`, and
  the Makefile exposes kind lifecycle targets. A CrashLoopBackOff demo exists.
- Problem: The demo still depends on a clean local Docker/kind/Helm environment
  and may fail if ports, image tags, or previous clusters are stale.
- Customer impact: A pilot kickoff can lose time on setup issues instead of
  demonstrating RCA value.
- Recommended fix: Run a full clean-machine rehearsal, document known Windows
  and PowerShell alternatives, and keep `scripts/validate_pilot.py` as the
  pre-demo gate.
- Files likely affected: `Makefile`, `docs/kind-demo.md`,
  `docs/pilot-quickstart.md`, `scripts/validate_pilot.py`,
  `scripts/demo_rca_smoke.py`.
- Priority: P0
- Effort: M
- Blocks first pilot customer: Yes, if a clean kind rehearsal has not passed.

## 3. OpenShift Readiness

- Current state: OpenShift values and docs exist. The recommended pilot posture
  is external Ollama for OpenShift. Route support is documented.
- Problem: OpenShift is render/documentation ready, but not proven against each
  customer cluster's SCC, ingress, image registry, and network policy setup.
- Customer impact: Regulated customers may require more validation before
  installing an on-prem AI agent.
- Recommended fix: Treat OpenShift as preview until validated in the target
  cluster. Add a recorded `helm template` and `oc` install rehearsal for the
  customer's platform version.
- Files likely affected: `chart/k8s-ai-sre/values-openshift.yaml`,
  `docs/openshift.md`, `scripts/helm_profile_tests.py`.
- Priority: P1
- Effort: M
- Blocks first pilot customer: No for Kubernetes/kind pilot; yes for an
  OpenShift-only external pilot.

## 4. Helm Chart Maturity

- Current state: Helm chart exists with default, kind, production, and
  OpenShift-style profiles. Lint and profile test scripts exist.
- Problem: Chart maturity now depends on keeping optional CRD resources, secret
  handling, and profile drift under test.
- Customer impact: A chart render failure or unexpected CRD assumption blocks
  customer install automation.
- Recommended fix: Keep `helm lint` and profile templates in CI. Document CRD
  opt-ins for ServiceMonitor, PodMonitor, PrometheusRule, and Route.
- Files likely affected: `chart/k8s-ai-sre/values*.yaml`,
  `chart/k8s-ai-sre/templates/*`, `scripts/helm_profile_tests.py`,
  `docs/installation.md`.
- Priority: P0
- Effort: M
- Blocks first pilot customer: Yes if chart lint/template fails for the chosen
  profile.

## 5. Security Defaults

- Current state: Production values enable auth, avoid wildcard CORS, disable
  secret value reads by default, enable NetworkPolicy where supported, and keep
  remediation disabled/dry-run.
- Problem: Local/kind remains intentionally permissive and must not be confused
  with production posture.
- Customer impact: A customer could evaluate the wrong profile and conclude the
  product is insecure by default.
- Recommended fix: Keep visible warnings in docs and chart comments. Make
  production values the only supported external pilot profile.
- Files likely affected: `chart/k8s-ai-sre/values.yaml`,
  `chart/k8s-ai-sre/values-kind.yaml`, `chart/k8s-ai-sre/values-prod.yaml`,
  `docs/security.md`, `docs/production-values.md`.
- Priority: P0
- Effort: S
- Blocks first pilot customer: Yes for external pilot unless production values
  are used and reviewed.

## 6. Audit Logging

- Current state: Minimal SQLite audit logging exists with `GET /api/audit`.
  RCA/analyze, incident timeline views, remediation attempts, login attempts,
  and denials are audited.
- Problem: Audit is local SQLite and not yet integrated with enterprise SIEM,
  PostgreSQL retention, or tamper-resistant storage.
- Customer impact: Security teams may approve an internal pilot but defer
  production approval until audit export and retention are stronger.
- Recommended fix: Add audit export, retention controls, and PostgreSQL-backed
  audit events in the persistence phase. Keep redaction tests mandatory.
- Files likely affected: `app/audit_log.py`, `app/auth.py`,
  `app/routers/admin.py`, `docs/security.md`,
  `docs/persistence-ha-roadmap.md`.
- Priority: P1
- Effort: L
- Blocks first pilot customer: No for internal pilot; possible for regulated
  external pilot.

## 7. PostgreSQL Readiness

- Current state: SQLite/local persistence is the default. A persistence/HA
  roadmap exists. PostgreSQL is not yet the production persistence layer.
- Problem: SQLite is not appropriate for multi-replica production or durable
  enterprise retention.
- Customer impact: External pilots must be scoped as single-replica and limited
  retention unless PostgreSQL is implemented.
- Recommended fix: Implement a database abstraction and migrations for
  incidents, RCA sessions, timelines, hypotheses, chat history, remediation
  history, and audit events.
- Files likely affected: `app/incident_store.py`, `app/chat_history.py`,
  `app/audit_log.py`, `app/anomaly_detector.py`,
  `app/synthetic_monitor.py`, `chart/k8s-ai-sre/values*.yaml`,
  `docs/persistence-ha-roadmap.md`.
- Priority: P1
- Effort: XL
- Blocks first pilot customer: No for internal/single-replica pilot; yes for
  serious production pilot.

## 8. Redis Readiness

- Current state: Process-local state remains the default. Redis is documented as
  a scaling roadmap item.
- Problem: Idempotency, rate limit state, signal bus state, and background job
  status are not distributed across replicas.
- Customer impact: Horizontal scaling can produce inconsistent behavior across
  pods.
- Recommended fix: Add an optional Redis adapter with in-memory fallback and
  health checks. Keep Redis disabled by default for kind.
- Files likely affected: `app/api.py`, `app/hardening.py`,
  `app/signal_bus.py`, `app/executor.py`, `chart/k8s-ai-sre/values*.yaml`,
  `docs/persistence-ha-roadmap.md`.
- Priority: P2
- Effort: L
- Blocks first pilot customer: No for single-replica pilot; yes for HA pilot.

## 9. UI/UX Clarity

- Current state: The UI is a large source-like static React bundle. Feature
  metadata is available at `/api/features`, and the sidebar/command palette now
  filter Advanced/Labs visibility without deleting direct routes.
- Problem: The UI still exposes many deep features and has limited source
  modularity, which makes product polishing slower and riskier.
- Customer impact: Pilot users can be distracted from the main RCA workflow or
  encounter incomplete Advanced/Labs surfaces.
- Recommended fix: Keep Main features prominent, hide Labs by default, and plan
  a future frontend source split before major UX work.
- Files likely affected: `app/static/index.html`, `app/feature_flags.py`,
  `docs/feature-flags.md`.
- Priority: P1
- Effort: M
- Blocks first pilot customer: No after feature visibility filtering; monitor
  during demo rehearsal.

## 10. Core Incident RCA Workflow

- Current state: `/api/analyze` returns a structured AIResponse envelope with
  a normalized `rca` object. Legacy chat/generate endpoints keep their response
  shapes and can now request additive RCA metadata.
- Problem: RCA quality still depends on collected cluster evidence and the
  deterministic demo being present in the target cluster.
- Customer impact: If evidence is thin, answers may feel generic and reduce
  buyer confidence.
- Recommended fix: Keep the first pilot centered on the deterministic
  CrashLoopBackOff workflow, expand evidence extractors incrementally, and add
  smoke tests for every new RCA scenario.
- Files likely affected: `app/response_envelope.py`, `app/rca_metadata.py`,
  `app/agent.py`, `app/unified_timeline.py`, `scripts/demo_rca_smoke.py`,
  `docs/rca-workflow.md`.
- Priority: P0
- Effort: M
- Blocks first pilot customer: Yes, if the deterministic RCA demo fails.

## 11. Documentation Gaps

- Current state: Practical docs exist for pilot quickstart, installation, kind,
  production values, OpenShift, security, RCA workflow, limitations,
  troubleshooting, release checklist, and persistence/HA roadmap.
- Problem: Docs are extensive and can drift as scripts, chart values, and UI
  behavior evolve.
- Customer impact: Customer engineers may lose trust if docs disagree with the
  repo.
- Recommended fix: Add doc checks to release checklist and keep the README as a
  short product entry point rather than a full manual.
- Files likely affected: `README.md`, `docs/*`, `CONTRIBUTING.md`.
- Priority: P1
- Effort: M
- Blocks first pilot customer: No if pilot quickstart remains accurate.

## 12. Testing Gaps

- Current state: Route smoke, Helm lint/profile tests, response envelope tests,
  feature flag tests, and demo smoke scripts exist.
- Problem: Full `ruff check app/` still has a legacy backlog, and broad unit
  coverage is uneven across older modules.
- Customer impact: Large refactors and enterprise hardening changes carry more
  regression risk.
- Recommended fix: Keep new tests focused, add CI gates for pilot-critical
  paths, and burn down lint by module instead of mixing lint cleanup with
  feature work.
- Files likely affected: `app/tests/*`, `scripts/route_smoke.py`,
  `scripts/validate_pilot.py`, `pyproject.toml`, CI config if added.
- Priority: P0 for pilot-critical smoke; P2 for full lint cleanup.
- Effort: L
- Blocks first pilot customer: Yes if pilot smoke fails; no for existing
  non-pilot lint backlog if documented.

## 13. Release Packaging Gaps

- Current state: Helm chart, image references, Artifact Hub metadata, and
  release checklist exist.
- Problem: Release readiness still needs a reproducible build/publish path,
  signed artifacts if required, SBOM handling, and exact version alignment.
- Customer impact: External buyers may require provenance before installing in
  controlled environments.
- Recommended fix: Add a release dry-run checklist covering image build, Helm
  package, chart lint/template, SBOM, vulnerability scan, and rollback notes.
- Files likely affected: `docs/release-checklist.md`, `scripts/*release*`,
  `chart/k8s-ai-sre/Chart.yaml`, `artifacthub-repo.yml`, CI config.
- Priority: P1
- Effort: M
- Blocks first pilot customer: No for internal pilot; possible for external
  enterprise pilot.

## 14. Demo/Pilot Readiness

- Current state: The intended pilot story is defined: install with Helm, open
  UI/API, create a broken workload, generate RCA, show evidence/timeline,
  recommend safe fix, audit action, uninstall cleanly.
- Problem: The repository is close to internal pilot readiness, but external
  readiness depends on a clean cluster rehearsal and customer environment
  validation.
- Customer impact: A failed first demo can make the product feel immature even
  if the core engineering is strong.
- Recommended fix: Run the exact go/no-go checklist below before scheduling an
  external pilot.
- Files likely affected: `docs/pilot-quickstart.md`, `demo/crashloop-app/*`,
  `scripts/demo_rca_smoke.py`, `scripts/validate_pilot.py`, `Makefile`.
- Priority: P0
- Effort: M
- Blocks first pilot customer: Yes until rehearsed successfully.

## Top 10 Changes To Do First

1. Run a clean kind rehearsal from cluster create through RCA demo and cleanup.
2. Make `scripts/validate_pilot.py` the pre-demo gate and document any skipped
   checks.
3. Keep production Helm values as the only supported external pilot profile.
4. Verify `/api/analyze` and optional chat RCA metadata against the
   CrashLoopBackOff scenario.
5. Validate Helm lint and template for default, kind, production, and
   OpenShift profiles.
6. Reconcile README, chart README, and pilot quickstart version/install
   snippets before release.
7. Confirm audit events for RCA, timeline view, remediation attempt, and auth
   denials.
8. Add a release dry run with SBOM/vulnerability scan outputs if the customer
   requires provenance.
9. Capture OpenShift-specific validation if the first customer uses OpenShift.
10. Create a small lint burn-down backlog instead of attempting full-repo lint
    cleanup during pilot hardening.

## 30-Day Execution Plan

Week 1:

- Rehearse kind install, image load, Helm install, RCA demo, smoke validation,
  and cleanup on a clean workstation.
- Fix any P0 drift in docs, Makefile targets, Helm values, or demo scripts.
- Record expected RCA demo output and audit events.

Week 2:

- Harden production Helm profile validation.
- Run OpenShift template validation and one target-cluster install rehearsal if
  OpenShift is in scope.
- Add focused regression tests for RCA metadata, feature visibility, audit
  redaction, and demo smoke paths.

Week 3:

- Package a pilot release candidate: image, chart, release notes, known
  limitations, rollback notes, and validation output.
- Review security defaults with the customer champion.
- Decide whether PostgreSQL is required for the pilot or explicitly out of
  scope.

Week 4:

- Run the customer-like pilot rehearsal end to end.
- Freeze feature scope.
- Prepare support bundle commands and triage runbook.
- Hold go/no-go review and schedule the pilot only if all P0 checks pass.

## Go/No-Go Checklist For First Pilot

Go only if:

- Helm install succeeds for the selected profile.
- Local kind demo succeeds from a clean cluster if used for the pilot.
- `ruff check app/` status is known and any remaining failures are documented.
- `python -m py_compile app/api.py` passes.
- `python scripts/route_smoke.py` passes against a running app, or offline mode
  passes when no app is running.
- `helm lint chart/k8s-ai-sre` passes.
- `python scripts/helm_profile_tests.py` passes for key profiles.
- `python scripts/demo_rca_smoke.py` passes for the selected demo scenario.
- `/api/analyze` returns summary, severity, root cause, confidence, evidence,
  timeline, blast radius, recommended fix, validation commands, rollback plan,
  and prevention recommendation.
- Remediation is disabled or dry-run by default.
- Audit logging captures RCA and remediation attempts without secrets.
- Production profile does not place credentials in ConfigMaps.
- Known limitations are shared with the pilot customer.
- A rollback/uninstall path is tested.

No-go if:

- The Helm profile for the customer environment does not render or install.
- The deterministic RCA demo cannot produce evidence-backed output.
- Auth, audit, or remediation safety defaults are unclear.
- The customer requires HA/PostgreSQL/Redis and those are not implemented.
- OpenShift is mandatory and has not been validated in the target cluster.
