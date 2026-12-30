# Security Policy

## Supported versions

| Branch   | Status     |
|----------|------------|
| `main`   | Supported  |
| older    | Best-effort |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security bugs.

Use [private vulnerability reporting](https://github.com/krishnamanaiducloud/k8s-ai-sre/security/advisories/new). Remove credentials, logs with private data and account identifiers. Include the following details.

- A description of the issue and impact.
- Steps to reproduce, or a proof-of-concept.
- Your disclosure timeline expectations.

We'll try to acknowledge within a few business days and triage within a week.

## Threat model

This project runs inside Kubernetes clusters with broad read access (see
`app/rbac.yaml`). Key sensitivities:

- **`kubectl` via ServiceAccount** — the agent reads cluster state across
  namespaces. Compromise of the agent pod equals read access to everything
  the ServiceAccount can see. Auto-remediation is **disabled** and **dry-run**
  by default (`REMEDIATION_ENABLED=false`, `REMEDIATION_DRY_RUN=true`); do
  not enable it without a namespace whitelist (`REMEDIATION_NS_WHITELIST`).
- **LLM endpoint** — calls out to Ollama at `OLLAMA_URL`. Prompts may include
  cluster metadata (pod names, labels, events). Keep Ollama on-cluster or
  on a trusted network; do **not** point it at untrusted third-party APIs
  without reviewing what data is shipped.
- **Credential handling** — private-registry credentials passed via
  `/api/security/registry` live **in-memory only** and are never written to
  disk (see `trivy_scanner._REGISTRY_CREDS`). They are lost on pod restart.
- **Token auth** — `ADMIN_TOKEN` / `VIEWER_TOKEN` are shared secrets. When
  `AUTH_ENABLED=true`, rotate them periodically and inject via a Kubernetes
  `Secret` (not the ConfigMap).
- **CVE / SBOM scanning** — the `/api/security/scan` endpoint invokes Trivy
  against arbitrary image references. Restrict who can call write-scoped
  endpoints via `require_write` (see `app/auth.py`).

## Hardening checklist

(Not all of these are done yet in the default manifests — treat as goals.)

- [ ] Set `AUTH_ENABLED=true` and load tokens from a `Secret`, not the
      `k8s-ai-agent-config` ConfigMap.
- [ ] Enable a `NetworkPolicy` that restricts egress to known endpoints
      (Ollama, Prometheus, Loki, ArgoCD, registries).
- [ ] Keep `REMEDIATION_DRY_RUN=true` until you have an audit trail.
- [ ] Pin `prometheus.io/scrape` annotations only on namespaces you trust
      to scrape.
- [ ] Rotate `ARGOCD_TOKEN` and any Slack/Teams/PagerDuty webhooks as
      secrets, not ConfigMap values.
- [ ] Review `rbac.yaml` — grant only the verbs/resources you actually use.

## Scope

In scope:
- The Python code under `app/`.
- The container images built from `app/Dockerfile` / `app/Dockerfile.remote-agent`.
- The Kubernetes manifests in this repo.

Out of scope:
- Third-party images (`ollama/ollama`, `openwebui/open-webui`) — report those upstream.
- CVEs in the `python:3.12-slim` base image.
