# Manual test report: FND-11 real-data mode and privacy (2026-11-17)

Build: `make ci` green. Run on a live uvicorn server with `TRUSTGRID_REAL_DATA_MODE=true`, a throwaway data directory and planted marker values (a name, an email address, an IP address).

## What was run

| Check | Result |
|---|---|
| Start in real-data mode; `/health` | `data_mode: real` |
| `make seed` style load in real-data mode | Refused, exit 1, nothing loaded |
| Import 2 rows with personal data | Completed, 2 created |
| `GET /datasets` | one real dataset, source hr, 2 identities |
| Purge without confirmation | 422, nothing deleted |
| Purge with confirmation | 200, 2 identities deleted, purge id returned |
| Search database file, WAL and logs for the planted name | Not found (only my own input file holds it) |
| Data directory contents and modes | One file, `real.db`, mode 0600; folder 0700 |
| Mutation check on the storage test (remove `secure_delete` and the WAL scrub) | Test fails: the WAL still holds the purged data. So the test really detects a bad purge |

## Findings

| ID | Finding | Status |
|---|---|---|
| F1 | uvicorn's own access log wrote `GET /api/v1/identities?search=<email>` and the client IP in clear. Our own log masking did not cover it. | Fixed: a filter on `uvicorn.access` removes query strings and masks addresses; installed by the app so it holds however the server is started. Re-run live: clean |
| F2 | Test setup: building the app resets logging, so a test that captured logs before building the app captured nothing and passed by accident. | Tests corrected to capture afterwards, and to assert the stream is not empty |
| F3 | The import record of a generic-layout file has no source tag, so a purge does not remove it (it holds filename, SHA-256 and counts, no row values). | Open, documented in ADR 0002; fix is to record the sources a file touched |
| F4 | Events cannot be attributed to a real source, so a real purge cannot remove them. No importer writes real events yet. | Open until TEL-01 |
| F5 | The existing health contract test pinned the exact response; `data_mode` is an additive field. | Test updated |

## Not done / carried forward

- MT-S1-08 needs the UI banner and a real export (owner-run). MT-S1-09b: backups and exports are outside the app.
- No audit log yet (FND-06): purge records are in `dataset_purges`.
- There is no `make run` target; the server is started by hand with uvicorn. If you add one, keep the default host 127.0.0.1.
- D-S1-01, D-S1-02 and W3 to W8 are unchanged.
