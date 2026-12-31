# ADR 0039: PostgreSQL support (FND-28)

Status: accepted, 2026-12-30

## Context

Sprints S0–S7 ran on one SQLite file so the demonstration needed nothing installed. Before serving real customers, TRUSTGRID needs PostgreSQL for concurrent writers and database-level row security (FND-20), while keeping SQLite for fast local tests and offline demos.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Use `psycopg` v3 (`psycopg[binary]`) and normalize bare `postgresql://` / `postgres://` URLs to `postgresql+psycopg://` | Modern SQLAlchemy 2.x driver; standard URLs work without driver boilerplate |
| 2 | Add a nullable `events.seq` (`BigInteger`) column populated on PostgreSQL by `events_seq_seq` + a `BEFORE INSERT` trigger, while SQLite keeps using `events.rowid` via `db/dialect.py` | Preserves SQLite's 5,000+ events/s ingest throughput (no SQLite trigger overhead), gives PostgreSQL lock-free monotonic arrival ordering, and keeps `alembic.autogenerate.compare_metadata` drift-free on both dialects |
| 3 | Centralize all dialect-specific SQL in `db/dialect.py` (`event_arrival_column`, `contains_folded`, `json_array_contains_folded`, `evidence_has_people`) | Repositories stay readable and never call SQLite-only functions (`json_extract`, `json_each`, `instr`, `rowid`) on PostgreSQL |
| 4 | Enforce append-only `audit_log` on PostgreSQL via `trustgrid_audit_log_append_only()` + `BEFORE UPDATE` and `BEFORE DELETE` triggers, installed in both migrations (`0021` / `0031`) and `Base.metadata.create_all` | Guarantees the same immutability wall on PostgreSQL as on SQLite |
| 5 | `real_data_mode` accepts local PostgreSQL (`localhost`, `127.0.0.1`, `::1`, or a Unix socket path) alongside a local SQLite file inside `data_dir`, while continuing to refuse remote hosts and in-memory databases | Real data stays on the machine without blocking PostgreSQL deployments |
| 6 | `api/locks.py` adds `write_lock(target)` which acquires `bulk_write_lock` on SQLite and returns `nullcontext()` on PostgreSQL | PostgreSQL MVCC supports concurrent writers without process-wide serialization |
| 7 | `python -m trustgrid.db.copy --from URL --to URL` copies every table in foreign-key order into an empty migrated target, preserves `audit_log.seq` and `events.seq`, resets PostgreSQL sequences, and verifies exact row counts | Gives existing SQLite estates a repeatable, verified path onto PostgreSQL |

## Known limits

- `db/copy.py` refuses a target database that already holds user data (other than the single Default organization seeded by migration `0013`).
- `db/scrub.py` is a no-op on PostgreSQL; PostgreSQL manages WAL recycling and vacuuming independently.
