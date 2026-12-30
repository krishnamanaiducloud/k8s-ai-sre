# Release Packaging

Use `scripts/release_prepare.py` to prepare a local release candidate without
publishing.

```bash
python scripts/release_prepare.py --skip-image
```

On a release host with Docker:

```bash
python scripts/release_prepare.py
```

Outputs are written to `.deploy/release/`:

- Helm chart package.
- Artifact Hub bundle.
- Release notes draft.
- Publish command draft.
- SBOM output when `syft` or `trivy` is available.

## Supply Chain Tools

Release hosts should have both tools available:

```bash
trivy --version
syft version
```

The application image now includes Trivy by default for the in-product image
scan and SBOM workflows. Build with `--build-arg INSTALL_TRIVY=0` only for
restricted environments that do not allow embedded scanner tooling.

## Publish Guard

The script does not publish by default. Publishing requires:

```bash
export RELEASE_PUBLISH=true
python scripts/release_prepare.py --publish
```

Review `.deploy/release/publish-commands.sh` first.

## Cosign Plan

Cosign signing should be enabled after the release registry and keyless signing
policy are approved:

```bash
cosign sign <image>
cosign attest --predicate sbom.spdx.json <image>
```

Do not block first internal pilot on signing unless the customer requires it.
