# ADR-0053: Scoped, Expiring API Keys (FND-27)

- **Status:** Accepted
- **Date:** 2026-12-31
- **Feature:** `FND-27`

## Context

Automated log shippers (`TEL-19`) and machine-to-machine integrations need non-interactive credentials without sharing human user passwords or broad administrator JWTs. Those credentials must be narrowly scoped, time-bounded, revocable, rotatable, and strictly locked to a single organization.

## Decision

1. **Tenant-scoped storage (`api_keys`, migration `0042_api_keys`):**
   - Stores only a SHA-256 hex digest (`key_hash`) and a short display prefix (`tgk_live_...`), never the raw secret.
   - Mandatory `expires_at` (`1..365` days), explicit narrow `scopes` (`logs:push`, `events:read`, `identities:read`, `alerts:read`, `incidents:read`, `audit:export`, `raw_logs:read`, `raw_logs:write`), optional `allowed_sources` allowlist, and optional per-key CIDR `ip_allowlist`.
   - Registered in `db/tenancy.py` (`_DIRECT`) and protected with PostgreSQL Row-Level Security (`FND-20`).
2. **Fail-closed verification (`auth/api_keys.py`):**
   - Reads key from `X-API-Key` or `Authorization: Bearer tgk_live_...`.
   - Verifies hash in constant time, rejects revoked/expired keys and inactive organizations (`401`), enforces both per-key and organization-level IP allowlists (`403 ip_not_allowed`), verifies `required_scope` and `allowed_sources` (`403`), and binds the DB session strictly to the key's `organization_id`.
3. **Lifecycle API (`api/routes/api_keys.py`):**
   - `GET/POST /api/v1/api-keys`, `POST /api/v1/api-keys/{key_id}/rotate` (atomic revoke + replacement with `Cache-Control: no-store`), `DELETE /api/v1/api-keys/{key_id}`, and `GET /api/v1/api-keys/verify`.
   - All mutations emit `api_key.created`, `api_key.rotated`, or `api_key.revoked` audit entries containing only metadata and prefix.

## Consequences

- Compromising a log-shipper key limited to `scopes=["logs:push"], allowed_sources=["okta-prod"]` cannot read tenant data, push to other sources, or cross organization boundaries.
- Keys cannot be created without an expiration date.
