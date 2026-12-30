# Performance Review

Status: low-risk fixes applied; larger refactors remain backlog items.

## Findings

| Area | Finding | Risk | Action |
| --- | --- | --- | --- |
| Slow startup | `api.py` still eagerly imports many optional feature modules. | Medium | Defer broad lazy-import refactor until route split stabilizes. |
| Large imports | RAG, visualization, scanners, and integrations increase import cost. | Medium | Keep optional modules behind routers where possible in a later sprint. |
| Repeated kubectl calls | `cluster_state` centralizes many reads, but some endpoints still call kubectl directly. | Medium | Continue migrating endpoint-local kubectl calls to `cluster_state`. |
| Blocking HTTP requests | Integrations use blocking `requests` in several modules. | Medium | Reuse sessions and add bounded timeouts module by module. |
| LLM concurrency | Thread executor and Ollama limits exist. | Low | Keep current settings; tune with pilot data. |
| Repeated Prometheus/log queries | Some endpoint paths fetch fresh data every request. | Medium | Add short TTL caches to status endpoints only after measuring. |
| Memory usage | Static UI and many imports increase RSS. | Medium | Measure in container during clean kind pilot. |
| Response latency | Request latency metrics exist. | Low | Keep Prometheus histograms enabled where `prometheus_client` is installed. |
| High-cardinality metrics | Path normalization handled numeric/UUID-like segments but not common named resource paths. | Low | Applied improved normalization for known dynamic API paths. |
| Static bundle serving | UI is one large static HTML artifact. | Low | Restore frontend source and build pipeline before UI changes. |

## Applied Low-Risk Fix

The request metric path normalizer now collapses known dynamic API path segments
such as node names, trace IDs, scanner IDs, runbook IDs, and incident timeline
IDs. This protects Prometheus from avoidable high-cardinality labels without
changing API behavior.

## Backlog

1. Profile clean import time with `python -X importtime -c "import api"`.
2. Move optional integrations and advanced features to lazy imports inside routers.
3. Convert direct kubectl calls in hot endpoints to `cluster_state` where safe.
4. Add request-scoped diagnostics timing around cluster scan, correlation, RCA,
   LLM, and remediation phases.
5. Add short TTL caches to read-only status endpoints with explicit refresh controls.
6. Measure memory and latency in a clean kind cluster before external pilot.
