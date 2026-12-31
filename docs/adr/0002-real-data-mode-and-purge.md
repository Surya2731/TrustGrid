# ADR 0002: Real-data mode, log masking and dataset purge (FND-11)

Status: accepted, 2026-11-17

## Context

The owner will import real identity data. It must stay on this machine, stay out of logs, and be removable. FND-06 (the audit log) does not exist yet, so purges cannot be written to it.

## Decisions

| Decision | Why |
|---|---|
| `TRUSTGRID_REAL_DATA_MODE` is a start-up check, not a toggle in the UI. The app refuses to start unless the database is a local SQLite file inside `TRUSTGRID_DATA_DIR` and external calls are off. | A misconfiguration is found at start, before any data is imported. A runtime switch could be flipped by mistake while data is loaded. |
| In real-data mode demo data cannot be loaded (`make seed` refuses). `/health` reports `data_mode`. | Real and generated data are never mixed in one database; the UI can show a banner. |
| All log output passes a masking step: emails keep the first letter and the domain, IPv4 keeps two octets, IPv6 keeps the first group. No setting turns it off. | Useful for support and still not identifying. A switch that disables it would be used. |
| The web server's own access log is filtered too: query strings are removed and addresses masked. | A live run showed uvicorn writing a typed email address into its access log. |
| Outbound calls go through `core.network.require_external_calls`. | There is no outbound code today; the guard gives later features one place that keeps the default offline. |
| A dataset is a real source tag, or all generated data. Purge is Admin only, needs the dataset name repeated, and is one transaction. | Matches how data is imported; hard to do by accident. |
| Every purge writes a row to `dataset_purges` (who, when, counts, never values). | A stand-in until FND-06; the audit log can read this table or take over. |
| SQLite `secure_delete` is on for file databases, and after a purge the WAL is checkpointed and truncated. | Deleted values would otherwise stay readable in free pages and in the WAL. A storage test checks both files for planted markers. |

## Known limits (carried forward)

- Import records of generic-layout files carry no source tag, so a purge leaves them (filename, SHA-256, counts, row errors without values). The importer should record the sources a file touched.
- Events cannot be attributed to a real source yet; a real purge does not remove them. TEL-01 must tag its datasets.
- Purged data stays in backups made earlier (`make snapshot`), in exported files, and in anything the owner copied.
- Masking recognises emails and IP addresses only. Names, user IDs and other identifiers are protected by not being logged at all.
- The purge lock covers one server process (same as imports).
