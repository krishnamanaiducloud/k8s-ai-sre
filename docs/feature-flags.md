# Feature Flags

Feature flags organize the product surface without deleting routes or removing
backend capabilities.

## Groups

- Main: Dashboard, Incidents, RCA, Timeline, Kubernetes health, signal
  correlation, GitOps status, remediation recommendations, and Kubernetes or
  OpenShift diagnostics.
- Advanced: Security scanning, Compliance, FinOps, Capacity, RAG,
  Multi-cluster, Backstage, and Synthetic monitoring.
- Labs: Terraform factory, Pipeline factory, Platform blueprint studio, Chaos
  engineering, experimental AI engines, and experimental visualizations.

## API

Use `GET /api/features` to fetch visibility metadata:

```json
{
  "schema": "feature-visibility.v1",
  "profile": "production",
  "route_enforcement": "none",
  "routes_removed": false,
  "groups": [],
  "features": []
}
```

Existing endpoints such as `/api/features/catalog` and
`/api/features/maturity` remain available.

## Environment Variables

- `FEATURE_PROFILE`: `local`, `demo`, `kind`, `production`, or another install
  profile name.
- `FEATURE_MAIN_ENABLED`: show or hide Main features.
- `FEATURE_ADVANCED_ENABLED`: show or hide Advanced features.
- `FEATURE_LABS_ENABLED`: show or hide Labs features.
- `FEATURE_FLAGS_JSON`: JSON object for group or feature overrides, for example
  `{"labs": true, "terraform_factory": true}`.
- `FEATURE_<FEATURE_ID>_VISIBLE`: per-feature visibility override, for example
  `FEATURE_SECURITY_SCANNING_VISIBLE=true`.

Local/kind demo values show Main, Advanced, and Labs so pilot demos can access
Terraform Factory, Pipeline Factory, Platform Blueprint Studio, and
visualization builders from the UI. Production profiles show Main by default
and hide Advanced/Labs unless an operator explicitly enables them.

## Helm Values

The chart exposes the same settings under `config.features`:

```yaml
config:
  features:
    profile: production
    mainEnabled: true
    advancedEnabled: false
    labsEnabled: false
    overridesJson: "{}"
```

These flags are visibility metadata only. They do not disable backend routes,
so existing automation and API consumers keep working.

## UI Behavior

The static UI reads `GET /api/features` on load and uses the visibility metadata
to filter the sidebar and command palette. Direct hash routes still render when
opened explicitly, which keeps bookmarks, tests, and API-driven workflows
backward compatible while giving pilot users a cleaner default product surface.
