# FAQ

## Does K8s AI SRE replace Datadog, Dynatrace, or Prometheus?

No. It complements observability tools by turning Kubernetes evidence into RCA
and safe remediation guidance.

## Does it require internet access?

No for core operation when images and models are mirrored/preloaded. Air-gapped
pilots should use `values-airgapped.yaml`.

## Does it require Ollama?

No. Deterministic RCA still works. Ollama improves the natural-language
explanation.

## Is auto-remediation enabled by default?

No. Production/pilot posture should keep remediation disabled or dry-run.

## Is PostgreSQL required?

No for kind/local pilots. PostgreSQL is recommended before serious production
usage and HA claims.

## Is Redis required?

No for single-pod pilots. Redis is a future dependency for horizontal scaling,
distributed rate limits, cache/state, and signal bus work.

## Is OpenShift supported?

OpenShift values and diagnostics exist. Treat OpenShift as pilot/preview until
validated in the customer's target cluster.
