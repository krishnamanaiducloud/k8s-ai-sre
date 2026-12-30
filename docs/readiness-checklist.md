# Product Readiness Checklist (Tracked)

Single, prioritized, tracked checklist for making K8s AI SRE sellable to enterprise
customers. Reconciles the assistant's independent code assessment (2026-07-17) with
the existing prose analysis in `docs/product-readiness-gap-analysis.md` and the
already-built gate `scripts/production_gate.py`.

Legend: `[ ]` open, `[x]` done. Priorities: **P0** (blocks sale/first pilot),
**P1** (blocks serious production/enterprise), **P2** (maturity/scale).

> Reconciliation note: several items I initially suspected as "missing" already
> exist. Corrections are called out under **Already implemented** so we do not
> re-build them or overclaim/underclaim to customers.

---

## Already implemented (verified 2026-07-17 — do NOT re-build)

- **Hardened production profiles** — `chart/k8s-ai-sre/values-prod.yaml` and
  `values-production.yaml` enable auth, disable secret reads, enable NetworkPolicy,
  keep remediation dry-run, and pin image tags. Machine-verified by
  `scripts/production_gate.py::_check_prod_values`.
- **Production gate** — `scripts/production_gate.py` (repo checks + `--strict`
  external-evidence gates for auth smoke, target-cluster, security review,
  backup/restore, SBOM, cosign signing, OpenShift).
- **Audit logging** — `app/audit_log.py` + `app/audit_policy.py`, `GET /api/audit`,
  SQLite default / PostgreSQL option; tests `test_audit_log.py`, `test_audit_policy.py`.
- **Auth** — `app/auth.py` (OIDC/JWT + token modes), `require_write` scoping.
- **OpenShift** — `routers/openshift.py`, `values-openshift*.yaml`, `docs/openshift.md`,
  `test_openshift_diagnostics.py` (documented as preview until target-cluster validated).
- **Commercial packaging** — `app/commercial_agent.py` + `routers/commercial.py`
  (catalog, quote, onboarding). Note: this is **sales metadata**, not license enforcement.
- **SBOM tooling** — `scripts/release_prepare.py` generates SBOM via syft/trivy locally.
- **Release automation** — `.github/workflows/release.yml` (multi-arch amd64/arm64 build,
  chart OCI push, Artifact Hub metadata).
- **Test suite** - Generic routing and RCA metadata regressions are fixed as of 2026-07-18. Run `python -m pytest app/tests -q` for the current full-suite count.
- **Pre-commit** — ruff + gitleaks + detect-private-key (`.pre-commit-config.yaml`).
- **Docs breadth** — 34 files under `docs/` incl. `production-readiness.md`,
  `persistence-ha-roadmap.md`, `known-limitations.md`, `product-readiness-gap-analysis.md`.

---

## P0 — Blocks sale / first pilot

### Commercial / licensing
- [ ] **Decide license model.** Current `LICENSE` is MIT and `commercial_agent.py`
      states "MIT core"; MIT permits resale/sublicensing, so there is **no IP protection**
      against redistribution. Choose: (a) proprietary EULA / dual-license, or
      (b) explicit open-core split (OSS modules vs. commercial modules).
      _Owner: Founder/Legal. Evidence: `LICENSE:5-9`, `commercial_agent.py:22`._
- [ ] **License enforcement (if proprietary).** Implement license-key validation +
      wire `feature_flags.py` to actually gate paid capabilities. Today
      `feature_flags.py` is UI visibility only ("does not remove routes or disable
      backend capabilities" — `feature_flags.py:1-6`).
- [ ] **EULA / commercial terms doc** beyond MIT (order form, MSA, support SLA).

### Quality gates (CI) — being fixed in this change
- [ ] Run the local release checks on `main`. Repository Actions are disabled.
      Fixed: `ci.yml` now triggers on `main`, `master`, `prod*`.
- [x] **CI runs the pytest suite.** Was compile/import only. Fixed: new `unit-tests`
      job runs `pytest` on Python 3.12.
- [x] **`routers/` covered by compile smoke.** Was `app/*.py` only. Fixed: smoke now
      compiles `app/**/*.py` (routers + subpackages).
- [x] **Generic routing/RCA metadata regressions fixed.** The Brillio/company generic path now uses deterministic local profiles before any LLM call, long generic prompts fall back gracefully, and `test_generic_routing.py` plus `test_rca_metadata.py` pass locally.
- [ ] **Flip Trivy scans to blocking** (`exit-code: 1`) after triaging current
      CRITICAL/HIGH. Today non-blocking with TODO (`ci.yml` trivy-fs/-image).
- [ ] **Wire `scripts/production_gate.py` (non-strict) into CI** as a job so prod-values
      safety + HA-truthfulness + support-asset checks run on every PR.

### Product correctness (discovered via pytest)
- [x] **Generic-answer contract finalized.** `GENERIC_LLM_ENABLED=false` now means "do not call a generic LLM"; deterministic local profiles and definitions may still answer known questions instantly. Unknown generic questions receive a clear disabled/fallback response.
- [x] **RCA metadata contract verified.** `test_rca_metadata.py` passes locally; generic non-incident answers keep an empty RCA contract while incident answers expose structured RCA metadata.


### Pilot readiness (from existing gap analysis, still open)
- [ ] **Clean-machine kind rehearsal** (create -> install -> RCA demo -> cleanup)
      via `make kind-*` + `scripts/validate_pilot.py`. (gap-analysis #2, #14)
- [ ] **Helm profile render/lint** for default, kind, prod, OpenShift
      (`scripts/helm_profile_tests.py`). (gap-analysis #4)
- [ ] **Deterministic RCA demo** passes `scripts/demo_rca_smoke.py`. (gap-analysis #10)
- [ ] **Production profile is the only supported external-pilot profile.** (gap-analysis #5)

---

## P1 — Blocks serious production / enterprise

- [ ] **PostgreSQL persistence** for incidents, RCA sessions, timelines, hypotheses,
      chat history, remediation history, audit events. Today SQLite/local default.
      (gap-analysis #7; `docs/persistence-ha-roadmap.md`)
- [ ] **Audit export + retention + tamper-resistance** (SIEM/PostgreSQL). (gap-analysis #6)
- [ ] **Supply-chain trust in the release pipeline.** `release.yml` has no image
      **signing (Cosign)**, no **SBOM**, no provenance. Tooling exists in
      `release_prepare.py`; wire it into `release.yml` and satisfy
      `production_gate --strict` evidence gates.
- [ ] **Release dry-run checklist** (build, package, lint, SBOM, scan, rollback) —
      formalize with `scripts/release_prepare.py` + `docs/release-checklist.md`. (gap-analysis #13)
- [ ] **OpenShift target-cluster validation** (SCC, Route, registry, NetworkPolicy)
      before any OpenShift-only pilot. (gap-analysis #3)
- [ ] **UI/UX focus** — keep Main features prominent, Labs hidden by default;
      plan frontend source split. (gap-analysis #9)
- [ ] **Docs anti-drift** — add doc checks to release checklist; keep README short.
      Reconcile `prod8` references (`ci.yml`, `SECURITY.md`) to current branch/main.
      (gap-analysis #11)
- [ ] **SLA + DPA/privacy** artifacts for regulated buyers.
- [ ] **Backup/restore drill** documented and rehearsed (`docs/backup-restore.md`).
- [ ] **Raise unit-test coverage** on core modules (`agent`, `correlation_v2`,
      `signal_bus`, `response_envelope`, `unified_timeline`); add coverage floor to CI.
- [ ] **Fix the `lint` job's `ruff format --check` failure.** ~292 files are
      unformatted and `agent.py`/`api.py` are stored **CRLF in the git index**
      (`git ls-files --eol`). This makes the pre-existing `lint` job red on CI.
      Do a dedicated `ruff format app/` + LF-normalization commit (add a
      `.gitattributes` with `*.py text eol=lf`), reviewed in isolation. The new
      `unit-tests` job is intentionally decoupled from `lint` until this is done.
      _Note: `ruff check app/` (lint rules) already passes._

---

## P2 — Maturity / scale

- [ ] **HA / multi-replica** — leader election, PDB, `replicaCount>1`. Today
      `replicaCount: 1`, `autoscaling.enabled: false` (`values.yaml`). (gap-analysis #8)
- [ ] **Redis-backed distributed state** — idempotency cache, rate limits,
      `signal_bus`, background job status (in-process today). Optional adapter with
      in-memory fallback. (gap-analysis #8; `requirements.txt:42` redis commented)
- [ ] **PVC persistence by default in prod** (today `persistence.type: emptyDir` →
      history lost on restart). (`values.yaml:366-369`)
- [ ] **Full `ruff` backlog burn-down** by module. (gap-analysis #12)
- [ ] **Kubernetes Operator + marketplace listings** (AWS/Azure/GCP/Red Hat). (roadmap)
- [ ] **Multi-arch parity** for all image variants; air-gapped install kit polish.

---

## Known failing tests

No generic-routing or RCA-metadata tests are currently quarantined in CI. As of 2026-07-18, these focused checks pass locally:

```bash
python app/tests/test_generic_routing.py
python app/tests/test_rca_metadata.py
python app/tests/test_api_critical_paths.py
```


---

## Verify commands

```bash
# Real test status
python -m pytest app/tests -q

# Generic/RCA metadata regression checks
python -m pytest app/tests/test_generic_routing.py app/tests/test_rca_metadata.py -q

# Production readiness (repo checks; add --strict in release with evidence)
python scripts/production_gate.py
python scripts/production_gate.py --strict --include-openshift   # release gate

# Helm profiles + lint
helm lint chart/k8s-ai-sre
python scripts/helm_profile_tests.py

# Confirm prod values are hardened (auth on, no wildcard CORS, pinned tag)
python -c "import scripts.production_gate as g; print(g._check_prod_values())"
```
