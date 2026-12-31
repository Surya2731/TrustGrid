# ADR-0055: S3-Compatible Object Storage for Raw Logs (PLT-15)

- **Status:** Accepted
- **Date:** 2026-12-31
- **Feature:** `PLT-15` (integrates with `TEL-19`, `FND-21`, `FND-26`)

## Context

High-volume security deployments keep raw incoming log batches for forensic re-parsing and compliance audits without bloating relational database storage. Raw archives must support S3-compatible object stores (AWS S3, MinIO, Cloudflare R2, Ceph), protect tenant data at rest, isolate tenants strictly, and honor each organization's data retention policy (`FND-26`).

## Decision

1. **Dual-backend object store (`storage/object_store.py`):**
   - `S3ObjectStore`: zero-boto3 AWS Signature Version 4 (`AWS4-HMAC-SHA256`) S3 REST client (`PUT`, `GET`, `HEAD`, `DELETE`, `ListObjectsV2`), gated behind `TRUSTGRID_ALLOW_EXTERNAL_CALLS=true` and configured via `TRUSTGRID_S3_*`.
   - `LocalObjectStore`: atomic, path-traversal-proof filesystem backend (`0600` files, `0700` directories) under `data_dir/raw-logs` for single-host and local deployments.
2. **Encrypted, compressed archival (`storage/raw_logs.py`, migration `0043_raw_log_objects`):**
   - `raw_log_objects` (tenant-scoped + PostgreSQL RLS) tracks every archived batch with `organization_id`, `source_id`, `object_key`, `sha256`, `raw_bytes`, `stored_bytes`, and `key_version`.
   - Batches are gzip-compressed and encrypted with AES-256-GCM (`FND-21` `"backups"` DEK + per-org/per-object AAD) before hitting storage. Downloads decrypt, decompress, and verify SHA-256 integrity.
   - `POST /api/v1/ingest/push` (`TEL-19`) automatically archives batches when `TRUSTGRID_RAW_LOG_ARCHIVE_ENABLED=true`.
3. **Retention parity (`FND-26`):**
   - `enforce_retention()` deletes expired `raw_log_objects` older than `events_days` from BOTH the S3/local object store and the database strictly per organization.

## Consequences

- Raw log batches never sit unencrypted on object storage when `raw_log_encrypt=true` (the default).
- Deleting expired telemetry under a customer's retention policy automatically reclaims their object storage too.
