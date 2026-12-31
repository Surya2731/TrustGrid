# ADR-0049: Per-Organization Data Retention and Deletion (FND-26)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `FND-26`

## Context

Enterprise compliance programs (GDPR, SOC 2, HIPAA, contractual retention limits) require each organization to control how long operational telemetry, alerts, closed incidents, quarantined lines, and finished job records are retained before automatic deletion, while strictly preserving tenant isolation and the immutable compliance audit trail.

## Decision

1. **Tenant-scoped retention policies (`retention_policies`, migration `0039_data_retention`):**
   - Stores optional per-category retention windows in days (`7..3650`, `None` = indefinite) for `events`, `alerts`, `incidents`, `quarantine`, and `jobs`, plus `enabled`, `last_run_at`, and `last_deleted` (counts only).
   - Registered in `db/tenancy.py` (`_DIRECT`) and enforced by PostgreSQL Row-Level Security (`FND-20`).
2. **Safe expiration engine (`db/retention.py`):**
   - Every `DELETE` filters explicitly by `organization_id` and timestamp cutoff.
   - **Audit log immutability:** `audit_log` is NEVER touched by retention enforcement (`FND-06`).
   - **Active-incident protection:** Only `closed` / `resolved` incidents age out; `open` / `investigating` / `contained` incidents are preserved.
   - **Finished-job protection:** Only `done` / `failed` jobs age out; `queued` / `running` jobs are preserved.
   - Triggers `scrub_again()` on SQLite after API-initiated purges so deleted pages are scrubbed (`FND-11`).
3. **API & background worker:**
   - `GET/PUT /api/v1/organizations/{organization_id}/retention` (`ORGANIZATIONS_READ` / `ORGANIZATIONS_MANAGE`, audited `retention.updated`).
   - `POST /api/v1/organizations/{organization_id}/retention/run` (`ORGANIZATIONS_MANAGE`, audited `retention.purged` with counts only).
   - Worker registers `retention_enforce` jobs (`enforce_all_enabled` for scheduled sweeps).

## Consequences

- Deleting expired events does not destroy preserved incident evidence copies (`incident_evidence`), which remain attached until the closed incident itself ages out.
- No deleted values ever appear in `audit_log` or `retention_policies.last_deleted`.
