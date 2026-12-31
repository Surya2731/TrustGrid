# Manual test report: S1, FND-09 data import (2026-11-17)

**Build:** FND-01 to 05, 07 to 10, PLT-01, PLT-03 and FND-09 (11 of 84 features). `make ci` green: 381 tests, 98.4% coverage.
**Plan rows covered:** MT-S1-03 to MT-S1-07 (API level only; there is no UI yet), X-SEC-04, 05, 09, X-RES-01, X-PERF (import).
**Method:** real `uvicorn` on a scratch database, `httpx` client as an analyst, 28 generated hostile and edge-case files (`scripts/make_hostile_files.py`), server memory read from `/proc`, `kill -9` during an import, direct `sqlite3` inspection. Nothing real was imported.
**Not covered:** UI, owner-run real data, air-gapped egress check (MT-S0-22 still Not run), 1 GB sparse file, cancel during import.

## Result: no crash, no hang, no partial import, no value leaked

| File (what it tests) | Result |
|---|---|
| good csv, good json, BOM, UTF-16, mixed line endings | Imported (repeat files reported as unchanged) |
| formulas (`=cmd`, `@SUM`) | Imported, 2 cells neutralized; stored value starts with an apostrophe |
| SQL, script, template, `../../etc/passwd`, `%n`, emoji, Arabic, Chinese | Stored as plain text (10 of 11 imported) |
| name with a right-to-left override character | Row rejected (`control_character`), as designed |
| duplicates, ragged rows, mixed date formats | Row errors with row numbers; good rows kept |
| empty, header only, bad header (`=cmd()` as a column name), 100,000 columns | 422 with a reason, nothing saved |
| Latin-1, UTF-32, null byte, EXE or ELF renamed .csv | 422 or 415, nothing saved |
| gzip bomb (1 GB when unpacked), zip with `../` path | 415, never decompressed |
| 20 MB single cell | 422 `cell_too_large`, memory peak 118 MB |
| 30 MB file | 413 in 0.02 s |
| 200,001 rows | 422 `too_many_rows` |
| JSON: 5,000 deep, 100,000 deep, NaN, not an array | 422 with a reason |
| `kill -9` at 5 s and 14 s into a 200,000-row import | 0 rows saved, integrity check ok, restart healthy |
| 4 imports at once | All succeeded (queued behind a lock) |
| files and folders created | database `0600`, folder `0700`, WAL files `0600` |

## Found during this run and fixed

| ID | Finding | Fix |
|---|---|---|
| F1 | A file over the row limit took 3.3 s to refuse (every row was validated first) | Rows are counted in a quick pass first: now 0.36 s |
| F2 | A 20 MB cell was reported as "malformed CSV" | Now `cell_too_large` |
| F3 | The editor tooling wrote the bidi-control regex as literal characters (a "Trojan Source" pattern that bandit flagged) | Written with escape sequences; tests and source checked for literal bidi characters |
| F4 | Imports used ORM objects: 200,000 rows took 39 s (re-import 19 s) and 370 MB | Bulk inserts and updates, light rows for comparison: 24 s and 13 s, 220 to 316 MB |
| F5 | Two large imports at once would wait on the single SQLite writer and could fail on the 5 s busy timeout | Imports queue behind a lock |
| F6 | Two of my own generated files were wrong (stray comma, unescaped quotes); the importer correctly rejected them | Generator fixed |

## Defects and observations still open

| ID | Severity | Item | Plan |
|---|---|---|---|
| D-S1-01 | Medium | Imports are synchronous: a 200,000-row file holds the HTTP request about 25 s (re-import 13 s). Health and login stayed fast during an import (login 0.4 s), but a browser or proxy with a short timeout would give up | Background job with progress before UI-10 (see ADR 0001) |
| D-S1-02 | Low | The lock covers one server process only | Document; database lock if run with several workers |
| D-S1-03 | Info | A renamed EXE gets 422 `unsupported_encoding`, not 415 | Accepted |
| D-S1-04 | Info | Still open from S0: W3 (now partly addressed for imports only), W4 to W8 | Per the plan |
