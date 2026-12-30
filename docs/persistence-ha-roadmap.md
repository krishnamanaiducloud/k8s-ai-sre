# Persistence and HA Roadmap

## Current State

The platform uses SQLite files under `/data` for local operational state. This
keeps kind, air-gapped, and single-node pilots simple.

## Why PostgreSQL Is Required

PostgreSQL is needed for durable multi-replica production use, backups,
migrations, reporting, and consistent audit retention.

Migrate first:

- Incidents.
- Audit events.
- RCA sessions.
- Remediation history.
- Chat history.
- Timelines and hypotheses.

Proposed env vars:

- `DATABASE_URL`
- `POSTGRES_SSLMODE`
- `POSTGRES_POOL_SIZE`
- `POSTGRES_MIGRATIONS_ENABLED`

## Why Redis Is Required

Redis is needed for distributed:

- Rate limits.
- Idempotency keys.
- Signal bus.
- Cache.
- Session state.

Proposed env vars:

- `REDIS_URL`
- `REDIS_TLS_ENABLED`
- `REDIS_KEY_PREFIX`

## Migration Phases

1. Add repository interfaces while keeping SQLite default.
2. Move audit events and remediation history first.
3. Move incidents and RCA sessions.
4. Add Redis for rate limiting/idempotency/signal bus.
5. Enable multi-replica production profile.

Backward compatibility: SQLite remains the default for local and single-replica
installs.
