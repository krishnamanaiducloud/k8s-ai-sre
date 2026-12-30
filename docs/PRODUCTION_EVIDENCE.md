# Production evidence for a release

Use a trusted builder with the reviewed Helm archive, all four local Docker images and current Trivy and Grype databases. Keep a separate evidence directory for each release and target. Preserve previous attempts in an archive outside that directory. Keep credentials and raw secrets out of reports.

## Identify and check the release

From the repository root, set `CHART_PACKAGE` to the prepared release `.tgz`, `REPORTS` to the production record directory and `SCANS` to the directory for complete scanner results.

```bash
python scripts/production_gate.py --release-identity --chart-package "$CHART_PACKAGE"
python scripts/production_gate.py --scans-only --capture-scans --scan-dir "$SCANS"
python scripts/production_gate.py --strict --chart-package "$CHART_PACKAGE" \
  --evidence-dir "$REPORTS" --scan-dir "$SCANS"
```

The first command checks the archive contents against the local chart, checks configured image pins and prints `release_id`, `chart_sha256` and a mapping of four image tags to Docker IDs. It does not grant approval. Compare the actual target deployment and the signature subjects to those artifacts. Record the mapping from registry manifests to local Docker IDs when they differ.

The default archive is `.deploy/release/k8s-ai-sre-<chart version>.tgz`. The default record and scanner directories are `.deploy/evidence` and `.deploy/evidence/scans`. The two directory overrides are independent. Include `--include-openshift` in the strict gate and the release preparation command when OpenShift is in scope.

## Production records

Use exactly one UTF-8 `.md` or `.txt` file for each required category. Start the filename with its category, for example `auth-smoke-YYYYMMDD.md`. The signing record can also use the prefix `cosign`. Keep local drills and incomplete attempts separate. An undated text note, conflicting records or a report from a different build blocks the gate.

Each report needs the following fields on separate lines. Replace all brackets with observed or approved values. Use ISO 8601 timestamps with time zones. The approving organization sets the expiry for each record. All records must identify the same production target.

```text
Category: <category from the table>
Scope: production
Release: <release_id from the reviewed artifacts>
Target: <stable deployment identifier>
Observed: <time the check ran>
Expires: <end of the approved validity period>
Reviewer: <accountable reviewer or review reference>
Result: <overall outcome>
```

Include a separate `field: PASS observation` line for each check below, together with the sanitized output or links to controlled records. A passing report needs an overall `Result: PASS`. Record failures accurately and withhold the release until the failed checks have been repeated successfully. Each key appears once.

| Category | Required fields and observations |
| --- | --- |
| `auth-smoke` | `admin-read` starts with `PASS HTTP 200` or another 2xx response and identifies the protected route. `anonymous-denied` starts with `PASS HTTP 401` or `PASS HTTP 403` and identifies the denied request. `cors-denied` records the disallowed origin check. |
| `target-cluster` | `install` records the Helm rollout. `health` starts with `PASS HTTP 200` or another 2xx response and identifies the probe. `routes` and `rca` record route coverage and the diagnosis of a known incident. |
| `security-review` | `approval` references the security decision. `residual-risks` describes the assessment. `controls` identifies the accepted safeguards. |
| `backup-restore` | `persistence` identifies the deployed storage mode. `backup`, `restore` and `integrity` describe the copy, restoration and comparison of recovered data. |
| `signing` | `image-signatures` includes all four verified Docker IDs on the same line. `chart-signature` includes the reviewed archive's full SHA-256. Preserve the actual verification output and reference the trusted signer and policy. |
| `openshift` | When required, `restricted-v2`, `scc` and `route` record the actual target's workload admission, security context constraints and routing checks. |

## Scope of assurance

The tool validates recorded outcomes, identity, consistency and time windows. It cannot authenticate a reviewer, establish report provenance, verify a signature against the customer's trust root or prove that a test happened. The reviewer must verify the evidence and protect it against replacement. A passing local rehearsal alone cannot meet those requirements.

The release helper reuses the prepared chart when publication is explicitly authorized. Repackaging can change its digest. If the chart or an image changes, identify the new build, refresh its records and rerun the checks. Keep the trusted builder and its Docker tags isolated throughout review and release. No automatic publication occurs from the commands above.
