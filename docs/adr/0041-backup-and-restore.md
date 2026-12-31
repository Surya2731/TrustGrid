# ADR 0041: Basic backup and verified restore (PLT-14)

Status: accepted, 2026-12-30

## Context

Before holding real customer data, TRUSTGRID needs one command that makes a consistent database backup and one that restores it into an empty database, refusing damaged or truncated archives without altering the target.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Bundle the database dump and a signed-shape `manifest.json` (dialect, alembic revision, byte size, SHA-256 digest, per-table row counts) inside a mode `0600` `.tgbackup` tar.gz archive, written atomically via temp file + `os.replace` | Prevents half-written archives and detects truncation, bit rot, or tampering before any restore starts |
| 2 | For PostgreSQL, stream every table in foreign-key order inside a single `REPEATABLE READ READ ONLY` transaction to `snapshot.jsonl`, and restore inside a single atomic transaction after migrating to the manifest's revision (advancing sequences) | Point-in-time consistent across all tables, needs no external `pg_dump`/`pg_restore` binary (works in slim containers and PostgreSQL-compatible distributions), respects `audit_log` append-only triggers (INSERT only) and RLS, and rolls back atomically on any failure |
| 3 | Use Python's online `sqlite3.Connection.backup` API + `PRAGMA integrity_check` for SQLite | Safe against live WAL-mode databases without stopping the server |
| 4 | Refuse restoring into a non-empty database and verify every table's restored row count against `manifest.json` | Prevents accidental data loss and proves restore completeness |

## Known limits

- Archives are unencrypted at rest (protected by `0600` file permissions); automatic scheduling and encryption are planned in `PLT-08` (Phase 2).
- Restoring PostgreSQL requires `pg_dump` and `pg_restore` on `PATH` and a target database that exists and is empty.
