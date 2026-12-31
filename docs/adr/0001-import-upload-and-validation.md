# ADR 0001: How files are uploaded, validated and stored (FND-09)

Date: 2026-11-17. Status: accepted.

## Context

TRUSTGRID reads real exports from the owner, so the importer is the first place untrusted input enters. It must be safe against hostile files, tolerate messy real ones, and give the same result when the same file is imported twice.

## Decisions

| Decision | Why |
|---|---|
| The file is the raw request body (`text/csv` or `application/json`); the type is a query parameter. No multipart form. | No new dependency (multipart parsers spool files to disk and add attack surface); the size limit is enforced while the body streams in. Sign-in and the analyst role are checked before any byte is read. |
| One limit set, all configurable: 25 MB, 200,000 rows, 100 columns, 4,096 characters per cell. | Keeps memory and time bounded. A file over a limit is refused whole with a clear reason. |
| Compressed and binary files are refused, never decompressed. | Removes decompression bombs and zip path tricks entirely. |
| Accepted encodings: UTF-8 (with or without BOM) and UTF-16 with BOM. | Covers spreadsheet exports; anything else is refused instead of guessed. |
| Bad rows are skipped and listed; good rows are saved. `strict=true` rejects the whole file instead. All changes are in one transaction. | An export with a few bad rows should still be usable, while a crash or database error leaves nothing half-saved (tested with `kill -9`). |
| Cells that start with `=`, `+`, `-` or `@` (or tab or carriage return) are stored with a leading apostrophe. Plain numbers are left alone. | The standard defence against spreadsheet formula injection when data is exported later. |
| Control characters and bidirectional override characters in any cell make the row invalid. Right-to-left text itself is accepted. | Overrides can make a name look like something else on screen. |
| Times must carry a timezone. A date without one is an error. | Matches the event schema; a guessed timezone would silently shift security-relevant times. |
| Identity key is (source, external_id). A re-import reports each row as created, updated or unchanged. A column missing from the file leaves stored values alone; an empty cell clears the value. | Makes imports idempotent and lets a later export correct earlier data. |
| Error messages name the row, field and reason, never the submitted value. Logs hold counts only. | Cell values can be personal data. |
| The raw file is not kept. The import record keeps its SHA-256, size, counts and the (capped) error list. | Less personal data at rest. |
| Imports run one at a time (a lock in the process). | SQLite has one writer; queuing is better than a second large import failing on the busy timeout. |
| The call is synchronous and answers 202 with the final counts. | Matches the API table in the spec. A 200,000-row file takes about 25 seconds today. |

## Consequences and follow-ups

- Very large imports should become background jobs with progress before the import wizard (UI-10) is built; the 202 status already allows it.
- The lock covers one server process. A multi-process deployment needs a database-level lock.
- IDN-01 extends the identity importer through the same checks (done 2026-11-17, see below).

## Addendum: source formats (IDN-01)

`POST /imports` takes `source_format` (generic, active_directory, entra_id, aws_iam) and an optional `source` tag. A format maps its own columns to the common ones before the normal row checks run, so every rule above still applies.

- The source tag defaults to ad, entra or aws. A custom tag keeps two domains apart. The generic format refuses a `source` option because its file already names the source on each row.
- A format never guesses a value. AD `userAccountControl` gives enabled only when no explicit Enabled column exists; AD FILETIME 0 and the "never" value mean no last login; AWS placeholders (N/A, no_information, not_supported) mean no activity. An entry that is neither a user nor an application gets no class, so IDN-02 decides later.
- Anything the mapping does not use is kept unchanged in raw_attributes. A source column that clashes with a standard name is kept as `src_<name>`.
- Values a format cannot read are passed through, so the row check reports them with a row number instead of losing them.
- A format needing the wrong file type is refused with `invalid_request` (422) before the body is read.
