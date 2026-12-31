# ADR-0054: HTTPS Log Push for External Log Shippers (TEL-19)

- **Status:** Accepted
- **Date:** 2026-12-31
- **Feature:** `TEL-19` (builds on `FND-27`, `TEL-02`, `PLT-09`)

## Context

Enterprise deployments stream telemetry continuously from log shippers (Vector, Fluent Bit, Filebeat, Cribl) over HTTPS rather than manually uploading files through the UI or running pull collectors inside the firewall.

## Decision

1. **Dedicated push endpoint (`POST /api/v1/ingest/push`, `api/routes/log_push.py`):**
   - Authenticates strictly with a scoped, expiring API key (`FND-27`) holding the `logs:push` scope (via `X-API-Key` or `Authorization: Bearer tgk_live_...`), enforcing `allowed_sources` and both per-key and org-level IP allowlists (`FND-24`).
   - Always binds ingestion to the API key's `organization_id`, ignoring any `X-Organization` header supplied by the caller.
   - Enforces HTTPS (`request.url.scheme == "https"` or `X-Forwarded-Proto: https`) whenever `TRUSTGRID_ENV=prod`.
2. **Gzip compression with zip-bomb defense:**
   - Accepts `Content-Encoding: gzip` (or `application/gzip`) and decompresses via `zlib.decompressobj` with a hard `import_max_bytes` output ceiling, returning `413 Payload Too Large` immediately on expansion bombs and `422` on malformed gzip streams.
3. **Sync & async worker modes with idempotency:**
   - `mode=sync` (default): parses, normalizes, deduplicates, quarantines malformed lines, and commits immediately.
   - `mode=async`: stages the batch on disk (`0600`) and enqueues an `event_ingest` background job (`PLT-09`) honoring the `Idempotency-Key` header so shipper retries never double-queue.
   - Records `logs.pushed` audit entries with counts only (never raw log content).

## Consequences

- Shippers can retry failed HTTP deliveries safely: sync deduplicates by deterministic event IDs (`TEL-02`), and async deduplicates by `Idempotency-Key`.
- Ready to archive pushed raw batches into object storage (`PLT-15`) whenever `TRUSTGRID_RAW_LOG_ARCHIVE_ENABLED=true`.
