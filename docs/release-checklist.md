# Release Checklist

Use this checklist before publishing a pilot build.

## Version

- `chart/k8s-ai-sre/Chart.yaml` version is correct.
- `appVersion` matches the application image tag.
- README, chart README, public install guide, and values profiles mention the
  same version.
- Artifact Hub annotations point to the same image tag.

## Validation

```bash
ruff check app/
python -m py_compile app/api.py
python scripts/route_smoke.py --static-only
helm lint chart/k8s-ai-sre
python scripts/helm_profile_tests.py
python scripts/demo_lab_validate.py
python scripts/demo_rca_smoke.py --static-only
python scripts/validate_pilot.py --static-only
python scripts/production_gate.py
```

For a production-grade release, collect external evidence under
`.deploy/evidence/` and run:

```bash
python scripts/production_gate.py --strict
```

For OpenShift production pilots:

```bash
python scripts/production_gate.py --strict --include-openshift
```

## Package

- Prepare a local release candidate:

```bash
python scripts/release_prepare.py --skip-image
```

- Build and push image only from a release host with Docker credentials.
- Package Helm chart and Artifact Hub metadata.
- Record release notes and known limitations.
- Generate SBOM with `syft` or `trivy` when available.
- Sign image/chart with Cosign when registry credentials and keyless signing
  policy are approved.
- Publish only after reviewing `.deploy/release/publish-commands.sh`.
