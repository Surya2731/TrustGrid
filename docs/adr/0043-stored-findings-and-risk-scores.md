# ADR-0043: Stored findings and risk scores

- **Status:** accepted, 2026-12-30
- **Feature:** PLT-10 — Stored findings and risk scores

## Context

Previously, `GET /api/v1/identities/risk`, `GET /api/v1/identities/risk-summary`, and
`GET /api/v1/identities/{id}/risk` recomputed every identity check (`stale`, `permissions`,
`roles`, `credentials`, `mfa`, `shared`, `orphaned`) on every HTTP request. As estates grow to
thousands of identities, recalculating on every page load adds unnecessary database load and
latency.

## Decision

1. **Snapshot tables (`0034_stored_findings`)**
   - `identity_risk_snapshots`: stores per-identity `score`, `level`, `top_category`, `top_reason`,
     full `contributions` (every finding with rule, severity, reason, weight, points, count),
     `no_data`, `weights_hash`, `computed_at`, and `stale`.
   - `organization_risk_snapshots`: stores per-organization `identities`, `score`, `by_level`,
     `at_risk`, `at_risk_percent`, `by_category`, `weights_hash`, `computed_at`, and `stale`.
   - Both tables are registered in `trustgrid.db.tenancy._DIRECT` and protected by PostgreSQL
     Row-Level Security (`FND-20`).

2. **Exact parity with live calculation**
   - `recompute_organization_risk` calls `RiskService.assess(..., bulk=True)` directly and stores
     its exact outputs, guaranteeing stored findings and scores are identical to a fresh calculation.
   - `config_fingerprint(settings)` hashes all risk weights and scoring thresholds so any settings
     change is detectable immediately.

3. **Automatic invalidation and background recalculation**
   - Data-changing paths (`POST /imports`, `DELETE /datasets`, `PUT /settings`) call
     `invalidate_organization_risk`, which marks affected snapshots `stale = True` and enqueues a
     coalesced `recompute_findings` job in `background_jobs` (`PLT-09`).
   - `POST /api/v1/jobs/recompute-risk` lets operators explicitly enqueue a recomputation.
   - The `recompute_findings` worker handler recalculates and atomically replaces the organization's
     snapshots with `stale = False` and a fresh `computed_at`.

4. **Transparent age & staleness reporting on read**
   - `RiskPage`, `RiskSummaryResponse`, and `RiskReport` include `computed_at`, `age_seconds`, and
     `stale`.
   - When a snapshot exists for the scoped organization (or single-org estate), risk endpoints read
     directly from the snapshot tables without invoking `RiskService`, showing `stale=True` and the
     snapshot's `age_seconds` while recalculation is pending. When no snapshot exists yet, endpoints
     fall back transparently to live `RiskService` calculation.

## Consequences

- Risk rankings, summaries, and identity risk reports serve in a single indexed SQL query instead
  of scanning grants, roles, credentials, MFA, HR, and sign-in events on every page load.
- Callers always know how old a stored score is (`computed_at`, `age_seconds`) and whether newer
  data is waiting for recalculation (`stale`).
- Existing single-process and test setups without a running worker remain 100% backwards-compatible.
