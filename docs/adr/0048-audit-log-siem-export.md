# ADR-0048: Audit Log Export to Customer SIEM (FND-25)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `FND-25`

## Context

Enterprise customers must forward TRUSTGRID's tamper-evident audit trail (`FND-06`) into their central SIEM (Splunk, Microsoft Sentinel, QRadar, Elastic, etc.) without losing entries, duplicating batches, leaking signing keys, or exposing another tenant's records.

## Decision

1. **Tenant-scoped export targets (`audit_export_targets`, migration `0038_audit_exports`):**
   - Stores per-organization destinations (`webhook` or `jsonl_file`), format (`json` or ArcSight `cef`), encrypted HMAC signing secret (`secret_sealed` via `box_for_session`), and durable sequence checkpoint (`last_seq`).
   - Protected by `db/tenancy.py` (`_DIRECT`) and PostgreSQL Row-Level Security (`FND-20`).
2. **At-least-once cursor checkpointing & tamper-evident signatures (`audit/export.py`):**
   - Queries strictly `AuditRecord.organization_id == target.organization_id` and `seq > target.last_seq` in ascending sequence order, preserving each entry's SHA-256 chain `hash`.
   - Webhook delivery requires `TRUSTGRID_ALLOW_EXTERNAL_CALLS=true`, enforces HTTPS in production, signs payloads with `X-TrustGrid-Signature: sha256=<HMAC-SHA256>`, and advances `last_seq` ONLY after a 2xx response. Non-2xx or network errors preserve `last_seq` for lossless retry.
   - `jsonl_file` writes strictly inside `data_dir/audit-exports/<org_id>/` (mode `0600`, path-traversal guarded).
3. **Pull streaming & background worker:**
   - `GET /api/v1/audit/exports/stream?since_seq=...&format=json|cef` serves NDJSON or CEF streams with `X-TrustGrid-Last-Seq` for pull-based SIEM collectors.
   - Background worker registers `audit_export` jobs for scheduled or queued delivery.

## Consequences

- Signing secrets are encrypted at rest with the active `FND-21` DEK and never returned by any API endpoint (`has_signing_key: bool` only).
- Customer SIEMs never receive platform-wide unscoped entries or another tenant's audit rows.
