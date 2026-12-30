# UI Product Navigation

Status: implemented in `app/static/index.html`.

The UI source is currently an inline React/Babel application in
`app/static/index.html`. There is no separate frontend build tree, so the
navigation source of truth is the `NAV_GROUPS` constant in that file.

## Implemented Navigation

- Dashboard
  - Dashboard
- Incidents
  - Incidents
- Observe
  - Kubernetes Health
  - Resources
  - Topology
  - Logs
  - Traces
  - Events
  - Synthetic
  - Istio / Mesh
- Analyze
  - AI Assistant
  - RCA & Correlation
  - Insights
  - Anomalies
  - Reactive Mode
  - Predictive Forecast
- Act
  - Recommendations
  - GitOps Patches
  - Drift
  - Maintenance
  - Helm
- Secure
  - CVE & Image Security
  - RBAC
  - Compliance
  - Network Policy
  - Supply Chain
  - Cluster Audit
- Optimize
  - FinOps
  - Right-Sizing
  - Capacity
- Configure
  - OpenShift Diagnostics
  - Clusters
  - Backstage
  - Models & MCP
  - RAG Knowledge
  - Maturity & Readiness
  - Enterprise Agent
- Labs
  - Terraform Factory
  - Pipeline Factory
  - Blueprint Studio
  - Chaos
  - Visualization Studio
  - Dockerfile Gen

## Compatibility

Existing route IDs and hash links are preserved. For example:

- `#chat`
- `#correlation`
- `#terraform_factory`
- `#pipeline_factory`
- `#blueprint`
- `#visualizations`

Legacy hash aliases continue to resolve through the existing `pages` map and
normalization logic.

## Feature Flags

Navigation uses `GET /api/features` through `FEATURE_ROUTE_IDS` and
`filterNavGroupsByFeatures`.

- Main workflow entries stay visible in normal pilot mode.
- Advanced entries such as FinOps, capacity, RAG, multi-cluster, Backstage,
  security, and compliance follow existing feature visibility metadata.
- Labs entries remain hidden in production profiles unless Labs are explicitly
  enabled. Kind/demo values show Labs so Terraform Factory, Pipeline Factory,
  Blueprint Studio, visualization builders, and Dockerfile generation are
  discoverable during demos.

Feature visibility changes the UI surface only. Backend routes remain
registered unless explicitly disabled by backend configuration.

## Backstage Data

`Configure -> Backstage` shows a local Backstage-style catalog even when no
external Backstage URL is configured. The page reads
`GET /api/backstage/catalog` for Kubernetes workloads, services, ingress/route
APIs, namespace groups, catalog-quality checks, and AI SRE Operations Prompt
Pack templates.

## Validation

```bash
npm run jsx:check
python scripts/route_smoke.py --static-only
python scripts/validate_pilot.py --static-only
```

`scripts/route_smoke.py` includes static tokens for the product navigation
groups and key Labs entries.
