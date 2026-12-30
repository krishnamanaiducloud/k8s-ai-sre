# Contributing to K8s AI SRE

Start from a current branch of this repository. Explain the operational problem, intended behavior, risks, and test evidence in each pull request. Keep the change focused and include a regression test for a bug fix. Ask the code owner to review changes to Kubernetes access or release logic.

## Local checks

Use a disposable environment and synthetic data. Run the Python tests from the repository root with `python -m pytest app/tests scripts`. Run `helm lint chart/k8s-ai-sre` and inspect `helm template sre chart/k8s-ai-sre`. Test installation and removal in a throwaway cluster before publishing. Validate examples against the packaged chart.

Keep browser profiles, credentials, reports and private inventory outside the checkout. Review every staged file and run both Gitleaks and Trivy secret scans before pushing. Follow [SECURITY.md](SECURITY.md) for disclosures. Actions and scheduled dependency updates are paused. Review advisories manually and record the disposition of each finding in the [security notes](SECURITY-SCAN-NOTES.md).
