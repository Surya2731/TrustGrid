# Test report: sign-in portals, platform console, collector packs and engine (2026-12-25)

Build: every `make ci` gate green, run as parallel parts instead of one after another. Backend: ruff, ruff format, mypy strict, 2,284 tests with 97.97% coverage (gate 85%), bandit, the two speed tests on their own. Frontend: eslint, prettier and tsc clean, 144 component tests with 87.59% line coverage (gate 80%), 32 browser tests against a real backend.

Features: FND-17, FND-18, FND-19, TEL-12, TEL-15, TEL-16, TEL-17, UI-17, UI-18.

Not done: **no live connector has read a real tenant** (MT-S3-19). MT-S3-18 and MT-S3-20 pass as automated tests but were not repeated by hand.

## Looked at in the browser (demo data, small profile)

| Screen | Seen |
|---|---|
| Enterprise sign-in | The four doors, the enterprise one marked |
| Platform console | Three organizations, 36 collectors on, 6 failing or blocked |
| Collectors | 13 per organization: healthy, silent, late, failing, blocked and paused each appear with a reason |
| Packs, connect dialog, source health | Nine packs; the Okta dialog warns that outbound calls are off; no kind of log is missing in the demo |

## Found and fixed on the way

| # | Finding | Fix |
|---|---|---|
| F1 | Collector files would have gone to `backend/data` | The Makefile sets the data folder |
| F2 | The demo's silent collector claimed its last run was three days ago, above a history of runs from today | Its last and next run now match |
| F3 | Health read "1 hours ago" | Singular |
| F4 | Creating the app resolved every route four times | Once |
| F6 | An uploaded file could be skipped as "still being written" if the clock was a second behind | A minute of margin, with a test |
| F7 | A locked account could be told to wait 901 seconds for a 900-second lock | Never more than the lock |
| F5 | ADR 0019 and this plan's tracker said audit hashes are chained; the code gives each row its own hash and one digest over all | The documents now say what the code does |

## To confirm

| # | Decision |
|---|---|
| 1 | Enterprise administrators must use MFA in production |
| 2 | They cannot read the audit log, change detection rules or purge data |
| 3 | Analysts may run collectors and upload files, but not configure them |
| 4 | Raw log files are kept 7 days |
