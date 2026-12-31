# ADR-0046: Encrypted Managed Backups and Automated Restore Verification (PLT-08)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `PLT-08` (builds on `PLT-14`, `FND-21`, `PLT-09`)

## Context

`PLT-14` gave operators a consistent, checksummed `.tgbackup` CLI for PostgreSQL and SQLite. For enterprise deployments, backups must also be:
1. Encrypted at rest before hitting backup storage so stolen backup files reveal zero tenant data;
2. Automatically created on a schedule by the background worker with bounded retention on disk;
3. Automatically restore-tested into a throwaway database so a silent schema, key, or corruption defect is caught before an outage.

## Decision

1. **Authenticated envelope encryption (`TGENC1`):**
   - `create_backup(..., encryption_key=(version, dek))` encrypts the `.tar.gz` backup archive with AES-256-GCM using the active `"backups"` Data Encryption Key managed by `KeyManager` (`FND-21`) and bound AAD `b"trustgrid-backup-v1"`.
   - `verify_backup` and `restore_backup` detect `TGENC1` headers automatically and unwrap all `"backups"` key versions from `encryption_keys`, so older backups remain restorable after DEK rotation.
   - Plaintext `.tgbackup` archives from `PLT-14` remain supported for backward compatibility.
2. **Automated restore verification (`verify_restore`):**
   - Restores SQLite backups into a private `0700` temporary file and checks `PRAGMA integrity_check`, Alembic revision, and per-table row counts.
   - Restores PostgreSQL backups into a throwaway `tg_restore_test_<hex>` database on the PostgreSQL server, checks Alembic revision and per-table row counts, and unconditionally drops the throwaway database in `finally`.
3. **Managed history, scheduling, retention, and API:**
   - `backup_runs` (`0036_backup_runs`) records every managed backup, its archive SHA-256, encryption key version, and restore-test outcome.
   - `prune_old_backups` retains the latest `TRUSTGRID_BACKUP_KEEP_COUNT` archives on disk (default 14) while keeping audit and `backup_runs` history intact.
   - Background worker supports both on-demand `backup_run` jobs and automatic periodic sweeps (`TRUSTGRID_BACKUP_SCHEDULE_HOURS`, default 24).
   - Admin endpoints (`GET /api/v1/backups`, `POST /api/v1/backups/run`, `POST /api/v1/backups/{backup_id}/test-restore`) require `SETTINGS_MANAGE` and emit `backup.created` and `backup.restore_tested` audit entries without exposing internal filesystem paths.

## Consequences

- Operators must back up their KMS KEK (or Vault/AWS KMS access) separately from database backup files; without the KEK, encrypted backups cannot be decrypted.
- Automated PostgreSQL restore checks require the database role to hold `CREATEDB` privilege on the target server (or a dedicated restore-test server).
