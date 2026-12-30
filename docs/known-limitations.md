# Known Limitations

- SQLite is the default local persistence layer.
- Run one app replica unless PostgreSQL and Redis are introduced.
- Helm HA values are renderable, but full HA is roadmap work.
- Redis-backed rate limiting, idempotency, signal bus, and session state are not
  implemented yet.
- PostgreSQL-backed incidents, audit events, RCA sessions, remediation history,
  chat history, timelines, and hypotheses are roadmap work.
- Bundled Ollama can require large downloads and several GB of memory.
- OpenShift support should be validated in the target cluster before a regulated
  customer pilot.
- Raw Kubernetes manifests are development/debug assets, not the primary pilot
  install path.
- The repo can pass internal kind pilot validation, but production-grade status
  requires `python scripts/production_gate.py --strict` with real external
  evidence under `.deploy/evidence/`.
