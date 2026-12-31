# ADR-0042: Out-of-process background workers

- **Status:** accepted, 2026-12-30
- **Feature:** PLT-09 — Background workers

## Context

In single-process mode (`TRUSTGRID_WORKER_MODE=inline`), log ingestion, scheduled collectors, and
detection run inside the API process. Large uploads (100,000+ events) compete with user requests
for CPU and database connections, risking slow API responses.

We want an out-of-process worker that requires no extra infrastructure beyond the database already
in use (PostgreSQL in production, SQLite in development/tests), guarantees at-most-once concurrent
execution per job, and safely retries jobs when a worker crashes partway through.

## Decision

1. **Database-backed job queue (`background_jobs`, migration `0033_background_jobs`)**
   - Every row belongs to an organization (`organization_id`), is registered in
     `trustgrid.db.tenancy._DIRECT`, and has PostgreSQL Row-Level Security enabled (`FND-20`).
   - Supports optional per-organization `idempotency_key` (`UniqueConstraint(organization_id,
     idempotency_key)`) so callers can safely retry enqueue calls without creating duplicate jobs.
   - Tracks `status` (`queued`, `running`, `done`, `failed`), `worker_id`, `lease_until`,
     `attempts`, `max_attempts`, `payload`, `result`, and `error`.

2. **Exclusive claiming without double execution**
   - On PostgreSQL, `JobRepository.claim_next` executes `SELECT ... FOR UPDATE SKIP LOCKED LIMIT 1`
     inside a short claim transaction so concurrent workers never claim the same row.
   - On SQLite, `JobRepository.claim_next` performs an atomic conditional `UPDATE ... WHERE id = ?
     AND (status = 'queued' OR (status = 'running' AND lease_until <= ? AND attempts < max_attempts))`
     and checks `rowcount == 1`.

3. **Crash recovery & idempotent execution**
   - Workers renew leases (`renew_lease`) between batches; if a worker dies mid-job, another worker
     reclaims the row once `lease_until` expires (up to `max_attempts`).
   - `event_ingest` stages the uploaded log file atomically under `data_dir/jobs` (mode `0600`),
     processes events in bounded chunks (default 2,000) via `EventRepository.insert_new` (which
     deduplicates by deterministic content-derived event IDs), and deletes the staged file only after
     the job reaches a terminal state.
   - `collector_run` delegates to `CollectorEngine.run` (checkpointed per batch); `detect`
     delegates to `detect_and_store` (idempotent alert merging).

4. **API & runtime wiring**
   - New routes under `/api/v1/jobs`: `GET /jobs`, `GET /jobs/{job_id}`, `POST /jobs/events-ingest`
     (`202 Accepted`), and `POST /jobs/detect` (`202 Accepted`), all permission-protected and audited
     (`job.enqueued`).
   - Standalone worker CLI: `python -m trustgrid.worker` (`--once`, `--poll-seconds`,
     `--lease-seconds`, `--worker-id`, `--no-schedule`).
   - `TRUSTGRID_WORKER_MODE=external` disables the in-process collector scheduler in `create_app`,
     handing scheduled sweeps and queued jobs to the worker process; `inline` remains the default.

## Consequences

- No Redis or external broker is needed for Phase 1 deployments.
- Large uploads return `202 Accepted` immediately and run in a separate process, keeping API p95
  latency well below 500 ms even during 100,000-event ingestion.
- Because `background_jobs` has PostgreSQL RLS enabled, workers use an unscoped session
  (`__all__`) only for claiming/status updates and scope every handler session to
  `job.organization_id`.
