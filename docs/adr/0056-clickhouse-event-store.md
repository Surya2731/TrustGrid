# ADR-0056: ClickHouse Event Store with Database-Enforced Tenant Isolation (TEL-18)

- **Status:** Accepted
- **Date:** 2026-12-31
- **Feature:** `TEL-18` (complements `FND-20` PostgreSQL RLS & `FND-26` retention)

## Context

PostgreSQL works well for tens of millions of events, but multi-hundred-million-event telemetry workloads benefit from a columnar event store (ClickHouse). Crucially, PostgreSQL Row-Level Security (`FND-20`) does not reach ClickHouse, so ClickHouse must enforce per-organization isolation inside the database engine itself.

## Decision

1. **Three-wall tenant isolation in ClickHouse (`db/clickhouse.py`, `deploy/clickhouse-init.sql`):**
   - **Wall 1 (Database `ROW POLICY`):** `CREATE ROW POLICY OR REPLACE trustgrid_tenant_isolation ON trustgrid.events FOR SELECT USING (getSetting('SQL_trustgrid_org') = '__all__' OR organization_id = getSetting('SQL_trustgrid_org')) TO trustgrid_app`. Unset or empty `SQL_trustgrid_org` fails closed (0 rows visible).
   - **Wall 2 (Per-request ClickHouse setting):** Every HTTP call passes `SQL_trustgrid_org=<organization_id>` so ClickHouse enforces the row policy on every query.
   - **Wall 3 (Fail-closed typed query builder):** Every tenant read/count/insert/delete requires an explicit single `organization_id` (refusing blank or `'__all__'`, refusing mixed-organization insert batches), binds all filter values via ClickHouse HTTP typed parameters (`param_*`), and asserts returned rows match `organization_id`.
2. **Columnar schema (`ReplacingMergeTree`):**
   - Partitioned monthly (`PARTITION BY toYYYYMM(ts)`), ordered by `(organization_id, ts, id)`, with bloom-filter indexes on `actor_id` and `src_ip`.
   - `ReplacingMergeTree(ingested_at)` preserves idempotent resend deduplication at scale.
3. **Configuration, retention, and Compose scale profile:**
   - Selected via `TRUSTGRID_EVENT_STORE=clickhouse` + `TRUSTGRID_CLICKHOUSE_URL` (gated by `TRUSTGRID_ALLOW_EXTERNAL_CALLS=true`).
   - Wired into `POST /api/v1/ingest/push` (`TEL-19`), `enforce_retention()` (`FND-26`), `GET /api/v1/events/store-status`, and `compose.yaml` (`--profile scale` with ClickHouse + MinIO).

## Consequences

- Even if an application query bug omitted `WHERE organization_id = ...`, ClickHouse's `ROW POLICY` still restricts the `trustgrid_app` role to the single `SQL_trustgrid_org` tenant.
- Single-host deployments continue running on PostgreSQL/SQLite (`event_store="sql"`) with zero extra infrastructure required.
