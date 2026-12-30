# Architecture

K8s AI SRE is a FastAPI application deployed by Helm.

## Main Components

- FastAPI API server and static UI.
- Deterministic RCA modules for Kubernetes status, events, logs, resources, and
  correlation.
- Optional local/on-prem LLM through Ollama.
- SQLite local persistence by default.
- Optional audit PostgreSQL backend when configured.
- Helm chart with kind, production, OpenShift, air-gapped, and platform profiles.

## Request Flow

1. User calls `/api/analyze`, `/api/chat`, or incident APIs.
2. Intent routing identifies the diagnostic path.
3. Kubernetes evidence is collected through kubectl helpers and shared caches.
4. Deterministic RCA and correlation build root-cause evidence.
5. Optional LLM polish turns evidence into readable SRE guidance.
6. Response envelope normalizes summary, severity, root cause, confidence,
   evidence, timeline, fix, validation, rollback, and prevention.
7. Important actions are written to audit logging.

## Persistence

SQLite is the default for local/kind. See `persistence-ha-roadmap.md` before
claiming HA or multi-replica production readiness.
