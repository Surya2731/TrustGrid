# TRUSTGRID Manual Test Plan (production readiness)

Version 1.0, 2026-11-17. Owner: the project owner. Companion files: `PROJECT.md` (specification), `TRUSTGRID-Feature-and-Test-Plan.xlsx` (automated test tracker), `reports/` (dated result reports).

Automated tests (the workbook) prove that code does what the author expected. Manual testing finds what nobody expected: confusing screens, unsafe combinations, real-world messy data, and failures between components. **A sprint is not finished until its manual gate in this plan has been run and its report saved in `docs/reports/`.** A feature in the workbook can be Done while the sprint is still open.

## Contents

1. How to use this plan
2. Environments, tools and test data
3. Cross-cutting tracks (run in every sprint)
4. Sprint plans S0 to S7
5. Release readiness (production gate)
6. Defect handling and result log

---

## 1. How to use this plan

**When each part runs**

| Moment | What to run | Time |
|---|---|---|
| End of every feature | The feature's rows in the sprint table, plus its exploratory charter | 30 to 90 min |
| End of every sprint | The whole sprint table, the cross-cutting tracks marked for that sprint, the sprint exit gate | 0.5 to 1.5 days |
| Before any release candidate | Section 5 in full, plus all sprint tables again as regression | 3 to 5 days |

**Conventions**

- Test IDs look like `MT-S1-07`: manual test, sprint, number. Cross-cutting checks look like `X-SEC-03`.
- **Result values:** Pass, Fail, Blocked (could not run, say why), Known issue (a recorded defect that is accepted for now, with an ID), Not run, N/A (feature not built yet).
- **Severity:** Critical (data loss, security bypass, wrong containment action, secrets leaked), High (a core flow broken, a false negative on a P0 detection, no workaround), Medium (a workaround exists, wrong or misleading output), Low (cosmetic, wording), Info (observation).
- **Evidence:** for every Fail, save the exact request or click path, the build or date, the log lines (with request ID) and a screenshot or recording. No evidence, no defect.
- **Real data rule:** testing uses synthetic data (`make seed`, fixtures) and hand-made hostile files. Real company data is only ever used by the owner, locally, in the real-data tests marked **[owner-run]**, and never pasted into an AI chat or committed.
- **Defects** go in the "Defects" table of that sprint's report using section 6. Weaknesses already known from earlier reports keep their IDs (W1 to W8).
- A test that finds a defect should become an automated test when practical (the TDD rule in `PROJECT.md` section 10).
- Rows are written so a person who did not build the feature can run them. If a step is unclear, fix the plan.

**Status of the plan itself:** S0 rows are runnable now. S1 rows for FND-04 and FND-05 are runnable now; the others become runnable when their feature is Done (the "Needs" column says what). Later sprints are written ahead so the acceptance bar is known before building starts.

---

## 2. Environments, tools and test data

**Environment matrix**

| Env | Purpose | Setup |
|---|---|---|
| E1 Dev machine | Daily feature checks | `make setup && make migrate && make seed`, database in `data/` |
| E2 Clean machine | Install and one-command-run checks, no leftovers | A fresh VM or a fresh user account with nothing preinstalled except what the README lists |
| E3 Production-like | Hardened run: `TRUSTGRID_ENV=production`, real secret, TLS in front (a local reverse proxy such as Caddy), `0600` data files | Used for security, performance and soak tests |
| E4 Air-gapped | Network blocked (`unshare -n`, a firewall deny rule, or unplugged) | Proves "nothing leaves the machine unless a connector is enabled" |

**Browsers and devices (when the UI exists):** Chromium (latest), Firefox (latest), WebKit through Playwright; one real Safari on macOS or iOS spot-check; one real Android Chrome spot-check; viewport widths 320, 375, 768, 1024, 1440, 2560 px; pointer, keyboard-only and touch.

**Tools (all free, all can run offline against localhost)**

| Area | Tool |
|---|---|
| HTTP and API | curl, httpie, Bruno or Postman, the built-in `/docs` page |
| API contract and fuzz | schemathesis (spec-driven fuzzing), openapi-spec-validator or Spectral |
| Security scanning | OWASP ZAP (baseline and full scan on localhost), bandit, pip-audit, npm audit, gitleaks or trufflehog (secrets), semgrep (optional) |
| Supply chain | CycloneDX or Syft (SBOM), OpenSSF Scorecard (if a repository exists), pip-licenses, `pip hash` checks on lockfiles |
| Browser | Playwright (traces, screenshots), browser DevTools (Network, Application, Security, Lighthouse), axe DevTools |
| Accessibility | axe-core, Lighthouse, a screen reader (NVDA with Firefox, VoiceOver with Safari, Orca on Linux), a contrast checker, browser zoom to 400% |
| Performance | k6 or Locust (load), Lighthouse and Web Vitals (UI), `py-spy` and `memray` (CPU and memory), `time`, `/usr/bin/time -v` |
| Resilience | `kill -9`, `stress-ng`, `tc` or `toxiproxy` (latency and loss), a full-disk test on a small tmpfs, `faketime` or `date` changes for clock tests |
| Data inspection | `sqlite3`, `strings`, `grep -r` over `data/`, `logs` and `backups/` |
| Network observation | `ss -tp`, `tcpdump` or `strace -f -e trace=network` (egress checks) |
| Detection quality | The PLT-04 harness once built (precision and recall), a hand-made ground-truth sheet before that |
| Mutation and property companions | hypothesis (already used), mutmut or cosmic-ray on detection and guardrail code (run by the developer; results reviewed here) |

**Test data sets**

| Set | How to make it | Use |
|---|---|---|
| D1 Baseline | `make seed SCENARIO=SC-12` | Benign week; any high alert is a false positive |
| D2 SC-01 | `make seed` (default) | OAuth abuse: 13 attack events, 5 tenants |
| D3 Scenarios SC-02 to SC-11 | Fixtures from S4 | Detection checks |
| D4 Hostile files | Generated by `uv run scripts/make_hostile_files.py <empty folder>` (needs Python 3.12) (28 files; the big ones are generated, not stored; never real data). Covers: CSV with formulas (`=cmd|' /C calc'!A0`), BOM and UTF-16 files, 1 GB sparse file, gzip bomb, zip with `../` paths, null bytes, 100k-column CSV, 50 MB single field, mixed line endings, duplicate rows, invalid UTF-8, right-to-left and emoji names, SQL and HTML payloads in every text field, `{{7*7}}` and `${7*7}` template strings | Import, parser and rendering checks |
| D5 Scale | `make seed PROFILE=large`, then repeated loads under a different seed into a scratch DB | Performance |
| D6 Boundary dates | Records at exactly 89, 90, 91 days; 23:59:59 and 00:00:00 UTC; DST change days in three zones; leap day | Time logic |
| D7 Real data **[owner-run]** | The owner's own export, in a private copy of the app | Final realism check; findings are reported without pasting the data |

**Entry criteria for a sprint gate:** all the sprint's features are Done in the workbook, `make ci` is green, the build is tagged or archived with `make snapshot`, and the database is migrated from the previous sprint's state (not only from scratch).

---

## 3. Cross-cutting tracks

These checks apply to the whole product. Run the rows marked for the sprint. Each row is a short checklist; any failed item is a defect.

### X-SEC Security (OWASP ASVS, Top 10, API Top 10)

Use the current OWASP Top 10, the OWASP API Security Top 10 (2023) and ASVS (current version, target Level 2) as the checklist source, not memory.

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-SEC-01 | Authentication abuse: wrong, empty, huge and unicode passwords; user enumeration by message, status and timing (use 200 samples, compare medians); parallel guessing (W1 re-test: 12 parallel wrong passwords give at most the threshold of checks) | Same answer for unknown and known users; limit holds under concurrency | S0 on, every sprint |
| X-SEC-02 | Token handling: tampered payload and signature, `alg=none`, expired, wrong audience, token in URL, replay after logout, replay after password change or user disable | All 401; revoked sessions stop working at once | S0 on |
| X-SEC-03 | Authorization matrix: every endpoint and every UI action for viewer, analyst, admin and no login; horizontal access (user A reading user B's objects by ID); forced browsing to admin URLs; HTTP method swaps | Matches the RBAC table; 403 vs 404 chosen consistently; no data in error bodies | S1 on |
| X-SEC-04 | Injection: SQL, NoSQL-style, command, YAML (`!!python/object`), template (`{{7*7}}`, `${7*7}`), header and log injection (CR/LF), CSV formula injection on every export, HTML and script in every stored text field | Nothing executes; data stored and shown as text | S1 on |
| X-SEC-05 | Input limits: body size (W3), JSON depth, field length, file size, number of parts, slow-body and slow-header requests (slowloris style on localhost) | Clean 413 or 400 within a bounded time; server stays responsive | S1, S7 |
| X-SEC-06 | Browser security: CSP without `unsafe-inline`, `X-Content-Type-Options`, frame protection (`frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, HSTS when served over TLS, cross-origin isolation headers where useful, CORS only for the configured origin, no `server:` banner (W4) | All present in production mode; scanned with ZAP baseline | S1, S7 |
| X-SEC-07 | Session and token storage in the browser: where tokens live (prefer in-memory access token plus `HttpOnly`, `Secure`, `SameSite` cookie for refresh), CSRF protection if cookies are used, logout in one tab ends other tabs, no tokens in `localStorage` if XSS risk is not mitigated, no secrets in URL, source maps or bundles | Documented decision in an ADR; tested | S1 |
| X-SEC-08 | SSRF and egress: any feature that fetches a URL (connectors, vendor lookups) refuses internal ranges and redirects to them; outbound calls are off by default (E4 test: run everything with the network blocked) | No connection attempts without an enabled connector | S0 on, S7 |
| X-SEC-09 | Secrets and data at rest: grep `data/`, `backups/`, logs, error pages, bundles and crash dumps for passwords, tokens, keys, emails; file modes 0600 and folders 0700 (W2 re-test with umask 022 and 077); backup archives private | No secrets or personal data in clear; modes correct | every sprint |
| X-SEC-10 | Deserialization and parsing safety: `yaml.safe_load` only; XML with external entities disabled if any XML is accepted; regular expressions from rules cannot hang the engine (ReDoS test with `(a+)+$` on a 50 KB string, must time out or be rejected); zip and gzip bombs | Bounded time and memory | S3 on |
| X-SEC-11 | Authentication modernisation review: lockout vs per-IP throttling (W6), password policy against current NIST 800-63B guidance (length over composition, breached-password check), MFA or passkeys (WebAuthn) for admins as a recorded decision, session lifetime and rotation, unlock procedure | Decisions written down; gaps recorded as defects or ADRs | S1, S7 |
| X-SEC-12 | Dependency and image risk: `make audit`, `npm audit`, review of any new dependency (maintainer, age, install scripts, licence); lockfiles pinned with hashes where supported | No known High or Critical without an accepted exception | every sprint |
| X-SEC-13 | Threat model refresh: STRIDE on each new trust boundary (importer, parser, connector, adapter, approval console); LINDDUN pass on personal data flows | Model updated in `docs/`; new risks have a test or a decision | S1, S3, S5, S7 |

### X-API API quality and contract

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-API-01 | Spec validity: `/openapi.json` passes a validator; every endpoint in the workbook "API Endpoints" sheet exists, and none exist that are not in it | Both lists match | every sprint |
| X-API-02 | Spec-driven fuzzing with schemathesis (stateful mode, with a test user): no 500s, no response that breaks its own schema | Zero 5xx, zero schema violations | S1 on |
| X-API-03 | Error envelope: 400, 401, 403, 404, 405, 409, 413, 415, 422, 429, 500, 503 all use the standard shape with a request ID and no internals | Uniform | every sprint |
| X-API-04 | Pagination, filtering and sorting edge cases: page 0, negative, huge, non-numeric, unknown filter keys, stable ordering, total counts | Clear 422 or safe defaults; no timeouts | S1 on |
| X-API-05 | Idempotency and concurrency: double submit of create, import, approve, revoke; two users editing the same object; retries after a timeout | No duplicates, no lost updates, a clear 409 where needed | S1 on |
| X-API-06 | Versioning and compatibility: a client built against the previous release still works after upgrade, or the break is documented | No silent breaks | S5 on |

### X-A11Y Accessibility and usability (WCAG 2.2 AA)

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-A11Y-01 | Automated: axe and Lighthouse on every page in light and dark | No critical or serious issues | UI sprints |
| X-A11Y-02 | Keyboard only: reach and use every control, visible focus that is not hidden by sticky headers (2.4.11), no keyboard traps, skip link, logical tab order, Escape closes dialogs and returns focus | Whole product usable without a mouse | UI sprints |
| X-A11Y-03 | Screen reader: NVDA with Firefox or VoiceOver with Safari on login, import, identity table, alerts, approval dialog, graphs; names, roles, states, live-region announcements for loading and errors | Meaningful, no "button button" or unlabeled controls | S1, S2, S5, S6 |
| X-A11Y-04 | Graphs and charts have a text or table alternative; colour is never the only signal; colour-blind safe palette (check protanopia and deuteranopia simulations) | Information available without colour or sight of the canvas | S2, S4, S6 |
| X-A11Y-05 | Zoom and reflow: 200% and 400% zoom with no horizontal scroll or lost content, text spacing override, reduced motion respected, forced colours and high contrast modes | Usable | S6 |
| X-A11Y-06 | Pointer rules new in WCAG 2.2: targets at least 24 px, drag actions have a non-drag alternative (graph node moves, reordering), consistent help, no cognitive-test-only login (paste into password fields allowed, password managers work) | Pass | S1, S2, S6 |
| X-A11Y-07 | Plain language and error quality: every error says what happened and what to do; no jargon without a tooltip; destructive actions say what will change | A new user can recover from every error | UI sprints |

### X-PERF Performance and web vitals

| ID | Check | Expected (initial targets, adjust with evidence) | Sprints |
|---|---|---|---|
| X-PERF-01 | API latency under 50 concurrent users with k6 or Locust on the large profile | p95 under 500 ms for reads, under 2 s for writes; no errors | S3, S7 |
| X-PERF-02 | Ingest throughput: 1,000,000 events through the pipeline | Completes without memory growth beyond a set cap (record the cap); progress visible | S3, S7 |
| X-PERF-03 | UI: Lighthouse and Web Vitals on dashboard, identity table (10,000 rows), timeline (100,000 events), graph (5,000 nodes) | LCP under 2.5 s, INP under 200 ms, CLS under 0.1 on a mid laptop; tables and timeline virtualised | UI sprints |
| X-PERF-04 | Soak: 8 hours of mixed load and periodic imports | No memory or file-handle growth, no log blow-up, WAL file stays bounded, no slowdown | S7 |
| X-PERF-05 | Cold start and one-command run time on a clean machine | Documented; under 10 minutes after downloads | S7 |

### X-RES Resilience and recovery

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-RES-01 | `kill -9` the server during login, import, migration, containment run; restart | Data consistent, no half-applied import or half-run playbook left looking successful | S1, S5, S7 |
| X-RES-02 | Disk full (small tmpfs), read-only database file, database locked by another process, corrupt file, missing migration | Clear error, no data corruption, health shows the problem (503), no secrets or paths in responses | S0 on |
| X-RES-03 | Clock changes: jump forward and back 1 hour and 1 day, timezone changes, DST, a wrong clock on imported logs | Tokens, locks, windows and timelines behave sensibly; skew is flagged | S0, S3, S4 |
| X-RES-04 | Backup and restore drill: `make snapshot`, move to the clean machine, restore, run, compare counts and a login | Works from the documented steps alone | S0, S7 |
| X-RES-05 | Upgrade drill: install the previous release with data, upgrade, migrate, verify (and test downgrade refusal without confirmation, W7) | No data loss; downgrade is guarded | every sprint end |
| X-RES-06 | Dependency failure: slow or failing connector, adapter timeouts, partial responses, malformed responses, rate limits (429) | Timeouts, retries with backoff, no hung requests, visible status | S7 |

### X-PRIV Privacy and data lifecycle

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-PRIV-01 | Personal data inventory: list every field that can hold personal data and where it appears (DB, logs, exports, reports, backups, error messages) | List kept current in `docs/` | S1 on |
| X-PRIV-02 | Masking: logs and audit trails hold IDs or hashes, not emails or names; AI prompt monitoring stores hashes or redacted snippets only | None found by search | S1, S5 |
| X-PRIV-03 | Purge: delete a dataset, then search the database, WAL, logs, exports and (documented) backups for its marker values | Gone, except backups, which are documented and have their own purge step | S1, S7 |
| X-PRIV-04 | Subject access and export: produce everything held about one identity | Complete, redacted per role | S1, S6 |
| X-PRIV-05 | Retention and minimisation: configured retention is honoured; no data collected that no feature uses | Evidence in a test run | S3, S7 |
| X-PRIV-06 | Fairness check for people-related scoring (IDN-13 and any user risk score): scores use no protected attributes, always list reasons, never act alone | Human review is mandatory in the UI and API | S4 |

### X-SUP Software supply chain and build integrity

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-SUP-01 | SBOM for backend and frontend generated (CycloneDX or SPDX), stored with the release, and importable by the product's own TRM-07 | Valid, complete, matches lockfiles | S3, S7 |
| X-SUP-02 | Lockfiles committed, exact versions, install from lockfile only (`uv sync --frozen`, `npm ci`); a rebuild gives the same dependency set | Reproducible | every sprint |
| X-SUP-03 | Dependency intake review for every new package: need, maintainer health, last release, install scripts, typosquat check, licence compatible | Recorded in an ADR or the PR note | every sprint |
| X-SUP-04 | Secret scanning across the whole tree and archives (`backups/`, `.tools/` excluded by policy) | None | every sprint |
| X-SUP-05 | Release artifact integrity: checksum file, optional signature (Sigstore or GPG), provenance note of how it was built | Verifiable on the clean machine | S7 |
| X-SUP-06 | Licence check of all dependencies against the project's licence | No conflicts | S7 |

### X-OBS Observability and operability

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-OBS-01 | Every request has a request ID in the response header and in every log line; an incoming W3C `traceparent` is kept or recorded so the product can sit behind a tracing proxy | Present | S0 on |
| X-OBS-02 | Log quality: JSON, levels used sensibly, no log flood on a failing dependency, no secrets or personal data, one line per security event (login failure, lock, permission denied, approval, containment) | Reviewable after an incident | every sprint |
| X-OBS-03 | Health and readiness: `/health` shows database state; a readiness view for connectors and the rule engine; metrics endpoint (Prometheus format) protected, if offered | Accurate when parts fail | S3, S7 |
| X-OBS-04 | Runbook walk: follow `docs` runbooks for "locked admin", "restore backup", "rotate JWT secret", "disable a connector", "kill switch for containment" as a person who did not write them | Each works as written | S5, S7 |

### X-DET Detection engineering quality (from S3)

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-DET-01 | Scenario replay: every scenario SC-01 to SC-12, expected rules fire, expected incident forms | Matches the Scenarios sheet | S4 on |
| X-DET-02 | False positives: SC-12 baseline and D5 large benign set produce no alert above Low | Zero high alerts | S3 on |
| X-DET-03 | Evasion robustness (purple-team style, synthetic only): change the attacker IP, rename the actor, shift timestamps by hours, split one burst into slow trickles, reorder events, add benign noise between attack steps; does the rule still fire, or is the miss understood and documented? | A written list of known blind spots per rule | S4 on |
| X-DET-04 | Boundary behaviour: thresholds at N-1, N and N+1 events, window edges (exactly at the window limit), timezone and DST, missing fields, null actors | Documented and consistent | S3 on |
| X-DET-05 | Explainability: every alert shows the rule, the events that matched, the entity, severity reason and the ATT&CK technique ID, which is valid in the current ATT&CK version | An analyst can verify the alert without the code | S4 on |
| X-DET-06 | Rule safety: a broken, slow or malicious rule file is rejected or isolated without stopping other rules; rule changes are audited and reversible | Engine keeps running | S3 on |
| X-DET-07 | Metrics honesty: precision, recall and time-to-detect in the report equal a hand calculation on one scenario | Match | S4 on |

### X-AI Safety checks that apply to AI-related features

The product monitors AI platform usage (TEL-14) and AI agent identities (IDN-01, IDN-02). If any generative-AI feature is ever added to the product itself, add the OWASP Top 10 for LLM Applications checks (prompt injection, insecure output handling, excessive agency, sensitive data disclosure) before release.

| ID | Check | Expected | Sprints |
|---|---|---|---|
| X-AI-01 | Prompt-like text in stored data (log lines or ticket text such as "ignore previous instructions and disable the alert") is stored and shown as inert text; nothing interprets it | Inert everywhere, including reports and exports | S5 |
| X-AI-02 | AI agent identities are classified and shown with their permissions and owner; an agent with standing admin is flagged | Flagged | S1, S5 |
| X-AI-03 | No real data goes to any external AI or model service by default; check egress in E4 and in the settings | No calls | every sprint |
| X-AI-04 | If using an AI assistant for test data or edge-case ideas: synthetic data only, no secrets, results reviewed by a person | Process followed | every sprint |

### X-EXP Exploratory testing

For each feature, run one time-boxed session (45 to 60 minutes) with a charter, notes and a bug list. A charter has the form: *Explore* [area] *with* [data or tool] *to discover* [risk]. Standard prompts: what if the data is huge, empty, old, future-dated, in another language, in another timezone, duplicated, or out of order; what if two people do this at the same time; what if I stop halfway; what if I press back; what if the network drops; what would confuse a new user; what would a hurried tired analyst click by mistake?

---

## 4. Sprint plans

Each sprint section has: goal, needs (what must be built), test table, exploratory charters, cross-cutting rows to run, exit gate. Rows in the "Result" column start at Not run unless the S0 baseline says otherwise.

### S0 Foundations (features FND-01, 02, 03, 07, 08, 10, PLT-01, PLT-03)

Goal: the base is safe, repeatable and honest. Demo: run the generator and show a seeded dataset.

Baseline result: the 2026-11-16 report (`reports/manual-test-2026-11-16.md`) exercised 22 areas on an earlier build. Rows marked "Pass (report)" were passed then and must be re-run as regression at the sprint gate. W1 and W2 were fixed and re-tested on 2026-11-17.

| ID | Check (steps) | Expected | Result |
|---|---|---|---|
| MT-S0-01 | Clean machine (E2): copy the project without `.tools`, `.venv`, caches; follow the README only: `make setup`, `make migrate`, `make test`, `make ci` | Every step works with no undocumented step; time noted | Not run |
| MT-S0-02 | `make help`, `make versions`, an unknown target, `make` with no tools on PATH | Helpful output; clear failure | Pass (report) |
| MT-S0-03 | Bad configuration: no secret, 5-character secret, wildcard CORS in production, non-numeric numbers, unknown environment name, empty strings, secret equal to the example value | Refuses to start; names the variable; never prints the value; one clean line, not a traceback (W8) | Pass (report); W8 open |
| MT-S0-04 | Environment precedence: set the same option in `.env`, in the shell and by `--db-url`; check which wins and that it is documented | Matches the docs | Not run |
| MT-S0-05 | Migrations: up, down one, down to base, up twice, unknown revision, run on a database that already holds data, kill the process mid-migration then re-run | No data corruption; guarded downgrade (W7); friendly error for a bad revision | Pass (report) for basics; W7 open; kill case Not run |
| MT-S0-06 | File permissions (W2): create the database under umask 022 and 077; list `data/`, `-wal`, `-shm`, `backups/` and archives | Files 0600, new folders 0700; existing shared folders untouched | Pass (2026-11-17) |
| MT-S0-07 | Health and request ID: `GET /api/v1/health`; send your own `X-Request-ID`; send a 10 KB and a hostile one (CR/LF, quotes, unicode) | ID echoed when safe, replaced when not; health shows database state | Pass (report) |
| MT-S0-08 | Error envelope: trigger 404, 405, 422, 413, 500 (stop the DB), 503 | Uniform shape; no stack trace, path or driver text | Pass (report); 413 depends on W3 |
| MT-S0-09 | OpenAPI: open `/docs`, `/redoc`, `/openapi.json`; run a spec validator; production mode turns the three pages off | Valid; off in production | Pass (report) |
| MT-S0-10 | CORS: allowed origin, other origin, preflight with unusual headers and methods, `null` origin | Only the configured origin is allowed | Pass (report) |
| MT-S0-11 | Logging review: read 200 lines produced by a mixed session | JSON; request ID in every line; no password, token or email; log injection attempts show as data | Pass (report) |
| MT-S0-12 | Event schema by hand: build one valid event and these invalid ones: naive timestamp, bad IP, unknown field, empty actor, 10 MB attribute, invalid action name, future date year 9999, timestamp with offset, microsecond precision, unicode names | Valid accepted and stored in UTC; invalid rejected with a field-level message | Not run |
| MT-S0-13 | Generator: run `python -m trustgrid.datagen --seed 42 --scenario SC-01 --out a.json` twice, in two shells with different `PYTHONHASHSEED`; compare checksums; change the seed; run all three profiles; read the SC-01 attack events in time order | Identical output for the same seed; different for a different seed; story matches the scenario text | Pass (2026-11-17) for determinism; story review Not run |
| MT-S0-14 | `make seed` twice into one database; then into a new one; `SCENARIO=SC-12`; missing database; unknown scenario | Second load refused with a clear message; unknown scenario exits 2; nothing half-loaded | Partly run (2026-11-17): the double load was refused cleanly; the other cases Not run |
| MT-S0-15 | Quality gate honesty: add in turn a lint error, a type error, a failing test, a coverage drop and a bandit finding, run `make ci`, then undo each | Each one fails the gate with a readable message; nothing is skipped silently | Not run |
| MT-S0-16 | Authentication baseline (FND-04): login for viewer, analyst and admin; refresh rotation; replay of an old refresh token; logout; double logout; lockout; unlock after the period; 40 parallel good logins; password change effects | As specified; replay kills the session; no 500s | Pass (report) |
| MT-S0-17 | Lockout under parallel guessing (W1): 12 parallel wrong passwords over HTTP, then the right password; repeat right after the lock expires | Exactly the threshold of checks, then 429; correct password refused while locked | Pass (2026-11-17) |
| MT-S0-18 | RBAC guard (FND-05): start the app with an open route; hit `/users/me` with each role; remove a role claim from a token | Startup refuses an unprotected route; roles enforced | Pass (report) |
| MT-S0-19 | Stored data inspection: `strings` and `sqlite3 .dump` on the database; search logs and backups for passwords, tokens, emails | Argon2id hashes only; refresh tokens only as digests | Pass (report) |
| MT-S0-20 | Hostile input set: 19 payloads (SQL, null bytes, unicode, wrong types, 5000-deep JSON, 10k-character email, 20 KB header, 50 KB token) | No 500s; no hang | Pass (report); body size W3 open |
| MT-S0-21 | Browser hardening headers and server banner (W4) | Headers present, banner hidden | Known issue W4 (open) |
| MT-S0-22 | Air-gapped run (E4): start the API, run the CLI, the generator and the migrations with the network blocked; watch with `ss` or `strace` | Works; no outbound attempts | Not run |
| MT-S0-23 | Resilience: `kill -9` during a login burst and during `make seed`; disk full; read-only database; corrupt file | Recovers; no half-written data; health 503 with no path text | Pass (report) for corrupt file; others Not run |
| MT-S0-24 | Backup and restore: `make snapshot`, check mode 0600 and what is excluded, restore on E2, log in | Works from the documented steps | Not run |
| MT-S0-25 | Dependency and supply chain baseline: `make audit`, secret scan, SBOM, licence list, check lockfile is committed and used | No unaccepted High or Critical; SBOM saved | Not run |
| MT-S0-26 | Documentation walk: a person who did not build it reads `README.md` and `PROJECT.md` sections 1 to 10 and lists anything unclear or wrong | A list of fixes, possibly empty | Not run |

Exploratory charters: (1) *Explore* configuration *with* odd environment values *to discover* unsafe defaults. (2) *Explore* the generator *with* unusual seeds (0, negative, huge) and profiles *to discover* crashes or non-determinism. (3) *Explore* login *with* two browsers and a script at once *to discover* session or lockout races.

Cross-cutting rows to run: X-SEC-01, 02, 08, 09, 12; X-API-01, 03; X-RES-02, 03, 04; X-OBS-01, 02; X-SUP-02, 04.

Exit gate S0: no open Critical or High; all Medium defects have an owner and a target sprint (W3 and W4 are planned under PLT-05 and are accepted Medium until S1 ends); the clean-machine run (MT-S0-01) and restore (MT-S0-24) pass; the report is saved as `reports/manual-test-S0-<date>.md`.

### S1 Identity core and first UI (FND-04, 05, 06, 09, 11, IDN-01 to 07, UI-01, UI-03, UI-10)

Goal: import identities and see the risky ones with reasons. This sprint introduces the first untrusted file input and the first UI, so security and accessibility checks start here.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S1-01 | Audit log (FND-06): perform login, failed login, role change, import, purge; read the audit trail | One entry each with who, what, when, request ID, no secrets | FND-06 | Not run |
| MT-S1-02 | Audit tamper: try to edit or delete an audit row by API, then directly in SQLite; verify the chain or checksum if offered | API cannot; direct edit is detected | FND-06 | Not run |
| MT-S1-03 | Import happy path: upload a clean CSV and a clean JSON of 50 identities; open the import status | Counts match; every record flagged `synthetic=false` for real data and `true` for generated | FND-09 | Pass (2026-11-17, API) |
| MT-S1-04 | Import hostile files (D4): formula cells, BOM, UTF-16, invalid UTF-8, null bytes, 100k columns, 50 MB field, gzip bomb, zip path traversal, wrong extension (an `.exe` renamed `.csv`), a file with only headers, an empty file, duplicate rows, mixed date formats and time zones, mixed line endings | Each file-level problem is refused whole with a reason and nothing saved; row-level problems skip only that row and are listed with row numbers (ADR 0001); no crash, no hang, no memory spike | FND-09 | Pass (2026-11-17, API; 28 files) |
| MT-S1-05 | Import size and speed: 10 MB, 100 MB, 1 GB sparse file; 200,000 rows | Size limit with a clear 413; large valid files finish with progress; memory stays bounded | FND-09 | Partly run (2026-11-17): 25 MB limit and 200,000 rows tested; 200,000 rows takes about 25 s (D-S1-01) |
| MT-S1-06 | Import atomicity and retry: kill the server halfway; upload the same file twice; upload two files at once; cancel during import | One transaction per import, so a crash leaves nothing; re-import reports unchanged rows; no double counting | FND-09 | Partly run (2026-11-17): kill -9, same file twice and parallel imports pass; cancel Not run |
| MT-S1-07 | Import error report: a file with 20 bad rows of 5 kinds | One downloadable report with row number, column, reason; the CSV-injection check also applies to that report | FND-09 | Partly run (2026-11-17): error list in the API passes; downloadable report needs the UI |
| MT-S1-08 | Real-data mode (FND-11) **[owner-run]**: switch on; check the banner; import a real export; check logs, errors and audit for personal data | Mode is obvious on every screen; nothing personal in logs; no outbound calls (E4) | FND-11 | Partly run (2026-11-17, synthetic markers, live server): mode, startup refusals, logs and no-network pass; banner needs the UI; real export Not run |
| MT-S1-09 | Purge (FND-11): purge one dataset; then search the database, WAL, logs and exports for marker values you planted | Gone everywhere except documented backups | FND-11 | Pass (2026-11-17, API, planted markers in db, WAL and logs) |
| MT-S1-09a | Log leak sweep (FND-11): run the server the way you really run it; search for a typed email address, perform an import with personal data, trigger an error; then grep every log line and the terminal output for the email, the IP, and fragments of names | None found in clear; query strings never appear; addresses show as `a***@domain` and `203.0.*.*` | FND-11 | Pass (2026-11-17); found and fixed uvicorn access-log leak |
| MT-S1-09b | Purge limits: purge a source, then check what remains: import records of generic-layout files (name, hash, counts), earlier backups, exported reports, the browser's own cache and history | Each leftover is known and documented; nothing contains values from the purged rows | FND-11 | Partly run (2026-11-17): generic-layout import records remain (F3) |
| MT-S1-09c | Real-data mode refusals: start with real-data mode and each of: in-memory database, database outside the data directory, a remote database, external calls on; run `make seed` | Each start fails with a message naming the setting; seeding refuses | FND-11 | Pass (2026-11-17, unit tests and CLI) |
| MT-S1-10 | Inventory (IDN-01): import a mixed file of humans, service accounts, AI agents, shadow accounts, disabled and deleted users | Counts by class and source correct against a hand count | IDN-01 | Partly run (2026-11-17): AD and Entra exports through a live server pass; the mixed-class hand count needs IDN-02 |
| MT-S1-10a | Real export formats (IDN-01): export from a real or lab Active Directory (`Get-ADUser -Filter * -Properties * \| Export-Csv`), Microsoft Graph (`/users` and `/servicePrincipals`, saved as JSON) and AWS (`aws iam get-credential-report`); import each with its `source_format`; compare counts and ten sampled rows against the source console | Counts match; enabled, last sign-in and owner match the console; extra fields are in the detail view; two AD domains stay apart with `source=` | IDN-01 | Not run **[owner-run]** |
| MT-S1-10b | Inventory API abuse (IDN-01): search with `%`, `_`, quotes, SQL fragments, a NUL byte and 100 characters; page 1,000,000; page_size 201; as viewer, analyst and with no login | No error pages or hangs; wildcards act as plain text; control characters give 422; viewer can read; no login gives 401 | IDN-01 | Pass (2026-11-17, API) |
| MT-S1-11 | Classification (IDN-02): label 100 records by hand first, then compare with the product | Agreement matches the target in the spec; every disagreement is explained by a visible reason | IDN-02 | Partly run (2026-11-17): 30 hand-labelled records, 27 agree, 1 confident disagreement (an adversarial row), 2 left unclassified; the 100-record run on real data is owner-run |
| MT-S1-11a | Shadow with a sanctioned list (IDN-02): set `TRUSTGRID_SANCTIONED_SOURCES=ad,hr`; import a cloud export that has some accounts also in AD and some not; then import the AD export after the cloud one, and again before it | Accounts with no match are shadow, matched ones are not; the result is the same in either import order; each shadow row shows which source it is in | IDN-02 | Pass (2026-11-17, API) |
| MT-S1-11b | Classifier attack (IDN-02): service accounts with person-like display names (`Jenkins CI`, `Backup Exec`), people with service-like names (`Sa Lee`, `Agent Smith`), `Last, First` names, a name of 255 characters, right-to-left characters, formula text, Unicode look-alikes | No crash or hang; no service account called human with high confidence; wrong or unknown answers are low or medium confidence and have a visible reason | IDN-02 | Partly run (2026-11-17) |
| MT-S1-11c | Reasons are readable (IDN-02): open ten classified identities of each class and read the reason | The reason names the evidence (a marker, an attribute, a source), never quotes the account, and a reviewer can say whether it is right | IDN-02 | Not run (the UI exists now, UI-03; read ten reasons by hand) |
| MT-S1-12 | Stale and dormant (IDN-03): records at 59 days 23:59:59, exactly 60 days and 60 days 1 second (and 89, 90, 91 with `TRUSTGRID_STALE_DAYS=90`), across a DST change; disabled accounts; never-logged-in accounts with and without a creation date | Boundary behaviour matches the documented rule; each row says why | IDN-03 | Pass (2026-11-17, live API; DST is moot because all times are UTC) |
| MT-S1-12a | Privileged first (IDN-03): a stale list with accounts in Domain Admins, `admin` logins and ordinary users | Privileged accounts come first and say what evidence made them so; a group named `Administrators-Helpdesk` or a person called `Admin Assistant` is not privileged | IDN-03 | Pass (2026-11-17, API) |
| MT-S1-12b | Real exports (IDN-03): import your own AD export with `whenCreated`, an Entra export with `createdDateTime` and an AWS credential report | Creation dates arrive; accounts you know are unused are flagged and ones you use daily are not (count the mismatches) | IDN-03 | Not run (owner-run) |
| MT-S1-12c | Stale list at size (IDN-03): 100,000 identities, 15% stale, `stale=true` | Page loads in a few seconds | IDN-03 | Pass for the API: about 1.5 s (2026-11-17); the UI at this size has not been run by hand (UI-03 exists) |
| MT-S1-13 | Excess permissions (IDN-04): an identity with 20 granted and 3 used, a `*:*` grant, a least-privilege one, boundary grants at 89 and 90 days, a file with no usage column, a row for an unknown identity, the same file imported twice | Counts and findings match a hand count; 89 d used, 90 d unused; no usage data is `unknown`, never unused; the bad row is reported; the re-import changes nothing | IDN-04 | Pass (2026-11-17, live API) |
| MT-S1-13a | Standing admin (IDN-05): admin roles with no expiry, 2 hours left, 365 days left, already expired; a disabled account; a break-glass account listed by email; a role used 400 days ago; a file for an unknown identity; the same file twice | Permanent and long-dated roles are listed high, disabled low, break-glass info; time-bound and expired are not listed; the recommendation is stronger for the unused role; the bad row is reported; the re-import changes nothing | IDN-05 | Pass (2026-11-17, live API) |
| MT-S1-13d | Role sources (IDN-05): export your own admin role assignments (Entra PIM, AWS IAM role attachments, AD group membership) into the roles layout and import them | Roles you know are permanent are standing; PIM-style time-limited ones are not; nested groups are NOT expanded (the source must list effective roles) | IDN-05 | Not run (owner-run) |
| MT-S1-13e | Roles at size (IDN-05): 100,000 identities, 250,000 roles, then the standing-admins list | Answers in several seconds | IDN-05 | Pass for the API: about 7.4 s (1.4 s at 20,000 identities); the UI at this size has not been run by hand (UI-03 exists) |
| MT-S1-13b | Real permission data (IDN-04): export your own IAM policies or role assignments with last-used dates into the permissions layout and import them | The findings you expect (an old wildcard, a never-used role) appear; permissions you use daily are not called unused (count the mismatches) | IDN-04 | Not run (owner-run) |
| MT-S1-13c | Permissions at size (IDN-04): 20,000 identities with about 170,000 grants, then the summary | The summary answers in a few seconds | IDN-04 | Pass for the API: about 3.8 s (2026-11-17); the UI at this size has not been run by hand (UI-03 exists) |
| MT-S1-14 | Credential age and rotation (IDN-06): AWS credential report with keys at 89, 90, 91 and 181 days, a privileged login, a never-used key, a deactivated old key, a key with no date, a password; the same file twice; a file whose credential_id is a secret access key | A privileged key at 91 days and an ordinary one at 181 are listed (high, medium); 89 and 179 are not; the deactivated key is not flagged; the key with no date is unknown, not ok; the password is not judged; the never-used key says delete; the repeat changes nothing; the secret-shaped value is refused and not echoed | IDN-06 | Pass (2026-11-17, live API) |
| MT-S1-14b | Credential source (IDN-06): download your own AWS credential report (IAM, Credential report) and import it with source_format=aws_iam, after importing the same report as identities | Every key you know is old shows its true age; keys in AWS marked inactive are not flagged; N/A dates are unknown | IDN-06 | Not run (owner-run) |
| MT-S1-14c | Credentials at size (IDN-06): 100,000 identities, 250,000 credentials, then the overdue list | Answers in about ten seconds with a third of keys overdue | IDN-06 | Pass for the API: about 12.9 s (2.9 s at 20,000 identities); the UI at this size has not been run by hand (UI-03 exists) |
| MT-S1-15 | MFA coverage and strength (IDN-07): an Entra registration report with a security key, an authenticator app, SMS only, no methods, an admin with an app only, an admin with a key, an admin with a temporary access pass only, a disabled user, a service principal and a user with no data; the same file twice | Gaps listed worst first (admin without MFA high; admin with an app only and a user without MFA medium; SMS-only and the disabled user low); the key holder and the user with no data are not listed; coverage matches a hand count; the service principal is ignored; a row for an unknown identity is reported; the repeat changes nothing | IDN-07 | Pass (2026-11-18, live API) |
| MT-S1-15b | MFA source (IDN-07): export your own Entra authentication methods registration report (userRegistrationDetails) or the AWS credential report and import it with source_format entra_id or aws_iam, after importing the same source as identities | Your own counts of users without MFA and with SMS only match; AWS users with MFA show as strength not reported | IDN-07 | Not run (owner-run) |
| MT-S1-15c | MFA at size (IDN-07): 100,000 identities, 112,000 MFA rows, then the gap list and the summary | The gap list answers in several seconds, the summary in about two | IDN-07 | Pass for the API: gaps about 5.5 s (1.0 s at 20,000), summary about 2.1 s (0.4 s at 20,000); the UI at this size has not been run by hand (UI-03 exists) |
| MT-S1-15d | Application users and roles (FND-12 to FND-15): an admin, an analyst, a viewer, an auditor and a customer of each of two organizations sign in and try every page and endpoint; log in with and without MFA | Exactly the permitted actions work; a customer never sees the other organization's data or counts; a wrong code is refused with no detail | FND-12 to FND-15 | API: Pass (reports 2026-11-18, including MFA); UI parts: automated Pass 2026-11-23 (browser tests per role), by-hand run not done |
| MT-S1-15g | User management (FND-12): create a user, a duplicate in another letter case, a weak password, then demote, disable and re-enable them while they are signed in; try to demote or disable the only admin | The new user signs in; the duplicate is refused; a role change applies to the open session at once; a disabled user's session ends and login fails; the only admin cannot be removed | FND-12 | Pass on the API (report 2026-11-18); UI: automated Pass 2026-11-23, by-hand run not done |
| MT-S1-15h | Authenticator app (FND-13): set up MFA with a real authenticator app (scan or type the key), confirm, sign out, sign in with the code, try the same code twice, use a recovery code, then try five wrong codes | The app's code is accepted; the same code the second time is not; a recovery code works once; five wrong codes lock the account for 15 minutes with the same message as a wrong password | FND-13 | Pass on the API with a generated code (report 2026-11-18); a real authenticator app: Not run (owner-run) |
| MT-S1-15i | Passwords and sessions (FND-13): change your password with a wrong and a right current password; reset someone's password as admin and sign in with the temporary one; list your sessions from two browsers and end one | Wrong current password refused; the temporary password forces a change before anything else works; the ended session stops at once and the other stays | FND-13 | Pass on the API (report 2026-11-18); UI: automated Pass 2026-11-23, by-hand run not done |
| MT-S1-15j | Production MFA (FND-13): start the app with TRUSTGRID_ENV=prod and no TRUSTGRID_MFA_ENCRYPTION_KEY, then with a generated key; sign in as an admin without MFA | The first refuses to start and names the variable; with the key an admin can only enrol until MFA is on | FND-13 | Start-up refusal: Pass (tests); a real production-mode run: Not run |
| MT-S1-16 | Shared and generic accounts (IDN-08): identities named admin, shared-ops, a person with 7 devices in a day, one with 3, a login in two sources, a machine with 30 devices and a person with no events; then the list, summary and one-identity reports | admin (high, privileged by name), shared-ops and the 7-device person are listed; the 3-device person, the machine and the no-event person are not; the two-source login is not judged and says so; the no-event person shows host_data false | IDN-08 | Pass (2026-11-18, live API) |
| MT-S1-16b | Shared-account data (IDN-08): once real sign-in events are imported, check the many-hosts list against accounts you know are shared | The accounts you know are shared appear; people with a laptop and a phone do not; host_data_percent matches how much of the estate has sign-in data | IDN-08 | Not run (owner-run; waits for an event importer) |
| MT-S1-16c | Shared accounts at size (IDN-08): 100,000 identities, 1,000,000 sign-in events, then the list and summary | Answers in under half a minute | IDN-08 | Pass for the API: about 26 s (5 s at 20,000 identities); the UI at this size has not been run by hand (UI-03 exists) |
| MT-S1-15e | Organizations (FND-15): create two organizations, import the same file into each with the X-Organization header, create a customer for each, then check lists, ids from the other organization, summaries, purge and deactivation | Each customer sees only their own rows and counts; the other organization's id is a 404 identical to a missing one; a change with no organization named is refused when there are several; a purge touches only the named organization | FND-15 | Pass on the API (report 2026-11-18); real-data and UI checks: Not run |
| MT-S1-15f | Migrate an existing database (FND-15): copy your real `trustgrid.db`, run the migration, check every identity, import and purge record is in the Default organization and counts are unchanged | Same counts as before; rollback restores the old schema with the data | FND-15 | Not run (owner-run on a copy of real data) |
| MT-S1-16 | RBAC matrix: with viewer, analyst, admin and no login, try every API endpoint and every UI control that exists; also try another user's objects by ID | Exactly the permitted actions work; hidden UI is also blocked in the API | FND-05 | Pass (report, stand-in routes); full matrix Not run |
| MT-S1-17 | Login screen (UI-01): correct and wrong password, empty fields, paste into the password field, password manager fill, show-password, Enter to submit, lockout message, caps-lock hint | Clear messages; same message for unknown and known users; no layout shift | UI-01 | Automated: Pass (2026-11-23: component tests and browser tests, report manual-test-S1-UI-2026-11-23); the by-hand run is not done |
| MT-S1-18 | Session handling (UI-01): inspect storage in DevTools; let the access token expire during use; log out in tab A and use tab B; press Back after logout; open a deep link while logged out; refresh the page | Silent refresh works; logout ends all tabs; after logout the back button shows no data; deep link returns after login; storage choice matches the ADR (X-SEC-07) | UI-01 | Automated: Pass (2026-11-23: component tests and browser tests, report manual-test-S1-UI-2026-11-23); the by-hand run is not done |
| MT-S1-19 | Identity explorer (UI-03): 10,000 identities; sort, filter, search, combine filters, paginate or scroll; open details; export | Smooth; filters are in the URL and survive refresh; counts reconcile with the API | UI-03 | Automated: Pass (2026-11-23: component tests and browser tests, report manual-test-S1-UI-2026-11-23); the by-hand run is not done |
| MT-S1-20 | Rendering safety (UI-03): identities named `<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `{{7*7}}`, a 5,000-character name, right-to-left text, emoji, a name with a newline | Shown as plain text, nothing executes, layout holds, no overflow | UI-03 | Not run: the pages render text as text (React escaping) but a by-hand check with hostile names has not been done |
| MT-S1-21 | "Why is this risky?" (UI-03): open five risky identities and read the reasons | A non-expert can say what the problem is and what to do | UI-03 | Not run: the pages render text as text (React escaping) but a by-hand check with hostile names has not been done |
| MT-S1-22 | Import wizard (UI-10): wrong file type, drag and drop, cancel, back and forward, refresh mid-way, double click on Submit, slow network (throttle), error file download | Never loses work silently; progress and errors are clear; no double import | UI-10 | Automated: Pass (2026-11-23: component tests and browser tests, report manual-test-S1-UI-2026-11-23); the by-hand run is not done |
| MT-S1-23 | Accessibility pass (X-A11Y-01 to 03, 06): login, import wizard, identity table | Keyboard-only and screen reader complete the main flow | UI-01, 03, 10 | Automated: Pass (2026-11-23: component tests and browser tests, report manual-test-S1-UI-2026-11-23); the by-hand run is not done |
| MT-S1-24 | Cross-browser smoke: Chromium, Firefox, WebKit, plus 375 px width | Main flow works in each | UI-01, 03, 10 | Automated: Pass (2026-11-23: component tests and browser tests, report manual-test-S1-UI-2026-11-23); the by-hand run is not done |
| MT-S1-25 | Demo rehearsal: seed, import, find the risky identities, explain three of them | Under 10 minutes without a workaround | all | Not run |

Exploratory charters: (1) *Explore* the importer *with* real-looking but malformed exports from three different directory systems *to discover* silent data loss. (2) *Explore* the identity table *with* two analysts at once *to discover* stale or mixed views. (3) *Explore* session handling *with* an expiring token and a sleeping laptop *to discover* confusing logouts.

Cross-cutting rows: X-SEC-01 to 07, 09, 11, 13; X-API-02, 04, 05; X-A11Y-01 to 03, 06, 07; X-PRIV-01 to 04; X-RES-01; X-AI-02; X-SUP-03.

Exit gate S1: no open Critical or High; the importer survives every file in D4; W3 and W4 closed (pulled forward from PLT-05) or explicitly accepted by the owner; accessibility smoke passes on the three screens; the demo rehearsal passes; report saved.

### S2 Identity depth and Trust Map (IDN-08, 09, 10, 11, 12, 15, TRM-01 to 05, UI-04, UI-05)

Goal: show the privilege path and the vendor blast radius, with scores people can trust.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S2-01 | Risk score (IDN-11): rank 20 identities by the score, then rank them by hand; change one input (add MFA, remove admin) | Order roughly agrees; score moves in the right direction; every score lists its factors with weights | IDN-11 | Automated: Pass (2026-11-23, report manual-test-S2-IDN-11-2026-11-23); the by-hand ranking against your own judgement is not done |
| MT-S2-02 | Score stability: re-run twice, change input order, add an unrelated identity | Same scores; no hidden randomness; unrelated data does not change a score | IDN-11 | Pass (2026-11-23): same inputs and a different order give the same score; an unrelated identity changes no one else's score |
| MT-S2-02b | Risk score at size (IDN-11): 20,000 identities with 50,000 roles, 50,000 keys, 22,000 MFA rows and 170,000 permissions; open the overview, the findings page and the explorer sorted by risk | Page of 50: under a second. Whole estate (overview, ranking, sort by risk): about ten seconds at 20,000, longer beyond | IDN-11 | Pass for the API at 20,000: 11.7 s whole estate, 0.4 s a page of 50 (2026-11-23); 100,000 not run (expect about a minute); after IDN-12: 13.6 s and 0.98 s with an 18,000-person roster |
| MT-S2-03 | Correlation (IDN-09): same person in three directories with email variants, nicknames and name collisions (two people with one name) | Correct merges; two real people are not merged; confidence and method shown; manual unlink survives re-run | IDN-09 | Not run |
| MT-S2-04 | Privilege path finder (IDN-10): hand-draw a small graph with 4 paths, a cycle, a deny rule and a 12-step path | The product finds the same shortest and riskiest paths; cycles do not hang; long paths are capped with a notice | IDN-10 | Automated for IDN-10: Pass (2026-11-24, report manual-test-S2-IDN-10-2026-11-24); the by-hand comparison is not done. Shortest paths only: there is no riskiest-path ranking and no deny rules, so this plan's "riskiest" and "deny rule" steps do not apply yet |
| MT-S2-05 | Orphaned, shared and reused credentials (IDN-08, 12, 15): accounts with no owner, owner who left, generic names (`admin`, `svc`, `test`), the same key fingerprint in two environments | Each found with a reason; no false hit on ordinary names such as a person called Admin | IDN-08, 12, 15 | Automated for IDN-12: Pass (2026-11-23, report manual-test-S2-IDN-12-2026-11-23); IDN-08 by hand and IDN-15 not done; the by-hand comparison against a real roster is not done |
| MT-S2-06 | Integration inventory (TRM-01): import OAuth app lists from two SaaS sources, duplicates and renamed apps | One entry per app with sources listed; counts match | TRM-01 | Not run |
| MT-S2-07 | Ownership, dormant and scope (TRM-02, 03, 04): an app with no owner, an app unused for 200 days, an app with read-only scope, one with full mailbox and file write | Right findings, scope risk explained in words, sorted by risk | TRM-02 to 04 | Not run |
| MT-S2-08 | Blast radius (TRM-05) with D2 (SC-01): select the compromised integration | Lists the 5 tenants, the data scopes and a revocation order; matches the scenario's expected list; changing one scope changes the result | TRM-05 | Not run |
| MT-S2-09 | Privilege graph UI (UI-04): 50, 500 and 5,000 nodes; zoom, pan, select, search a node, highlight a path, export PNG and SVG | Responsive; layout stays the same on reload (deterministic); selection is clear | UI-04 | Partly done (2026-11-24): the graph is deterministic, selectable by mouse and keyboard, highlights a path and exports SVG and PNG; no zoom, pan or node search; sizes of 50, 500 and 5,000 nodes not tried by hand; PNG export is not covered by an automated test |
| MT-S2-10 | Trust map UI (UI-05): same sizes; filter by vendor, scope and risk | Same | UI-05 | Not run |
| MT-S2-11 | Graph accessibility: use only the keyboard; use a screen reader; read the table alternative | Everything in the graph is reachable as a list or table; no colour-only meaning (X-A11Y-04) | UI-04, 05 | Automated: keyboard selection, a table with the same paths, a legend with a different shape per kind of node, axe finds no violations; no screen reader tried by hand |
| MT-S2-12 | Graph safety: node labels containing HTML and very long text; a graph of 100,000 nodes | Safe text; the app refuses or samples with a notice instead of freezing | UI-04, 05 | Automated: a name with HTML is drawn as text, 200-character names are cut with the full name as a tooltip, 5,000 nodes are limited with a notice; 100,000 nodes not tried by hand |
| MT-S2-13 | Upgrade drill: load the S1 database (with S1 data) and migrate to S2 | Data intact; new tables filled where needed | all | Not run |

Exploratory charters: (1) *Explore* correlation *with* common names and shared mailboxes *to discover* wrong merges. (2) *Explore* the graph *with* a cyclic and a disconnected environment *to discover* hangs or misleading paths.

Cross-cutting rows: X-SEC-03, 04; X-A11Y-03, 04, 06; X-PERF-03; X-RES-05; X-API-02; X-DET-04 (score thresholds).

Exit gate S2: privilege path and blast radius match hand-drawn truth on three fixtures; graph UI passes keyboard and screen reader checks; no Critical or High open.

### S3 Telemetry core (TRM-06, 07, 08, 10, TEL-01, 02, 03, 05, UI-02)

Goal: ingest mixed logs and see one timeline. This sprint adds parsers and a rule engine, the main attack surface for malformed and malicious input.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S3-01 | Parsers (TEL-01): one real-format sample per source type (IdP, cloud audit, SaaS audit, endpoint, proxy, hypervisor, AI platform, build, HR, help desk); then truncated, multi-line, binary, 1 MB single line, mixed encodings | Good lines parse; bad lines are counted and reported with line numbers; the run continues | TEL-01 | Automated for the nine parsers built: Pass (2026-12-25, report manual-test-S3-TEL-2026-12-25); AI platform, build, HR and help-desk parsers are not built; a 1 MB line and mixed encodings are not tried by hand |
| MT-S3-02 | Normalisation (TEL-02): the same logical event from two sources, with timestamps in local time, with an offset, in epoch seconds and milliseconds, with a wrong clock | One schema; UTC; skew flagged; no events silently dropped (input count equals stored plus rejected) | TEL-02 | Automated: Pass (2026-12-25, report manual-test-S3-TEL-2026-12-25): one schema, UTC from every time form, the input count equals accepted plus quarantined; clock skew is not flagged beyond rejecting a time more than a day ahead |
| MT-S3-03 | Duplicates and ordering: replay the same file twice, shuffle lines, overlap two files | No duplicates; order is by time, ties are stable | TEL-02, 03 | Automated: Pass (2026-12-25, report manual-test-S3-TEL-2026-12-25): the same file twice and the same line twice add nothing; ties are ordered by id; overlapping files not tried by hand |
| MT-S3-04 | Timeline (TEL-03): choose an entity in D2; read the sequence; compare with the scripted scenario; look across midnight and a DST change | Same order and times as the script; times shown in UTC with a local view option | TEL-03 | Partly automated (2026-12-25, report manual-test-S3-TEL-2026-12-25): order, source tags, aliases and paging pass; the comparison with a scripted scenario, midnight and DST are not done |
| MT-S3-05 | Rule engine basics (TEL-05): enable, disable, edit a rule; save invalid YAML; two rules with the same ID | Invalid rules rejected with a clear message; the other rules keep running | TEL-05 | Automated: Pass (2026-12-25, report manual-test-S3-TEL-2026-12-25): invalid YAML is rejected with its line, a broken edit keeps the last good rule, two files with one id are reported, the other rules keep running; by hand not done |
| MT-S3-06 | Rule engine hostile input: YAML with `!!python/object`, anchors that expand a lot (billion laughs), a 50 MB rule file, a regex that backtracks forever | Safe loading; bounded time and memory; the bad rule is isolated (X-SEC-10) | TEL-05 | Automated: Pass (2026-12-25, report manual-test-S3-TEL-2026-12-25): python tags, anchors and aliases and files over 64 KB are refused; the language has no regular expressions; a 50 MB file not tried |
| MT-S3-07 | Rule quality on D1 and D2 (X-DET-02, 04): run the first rules against the baseline and SC-01 | No high alerts on D1; the expected rules fire on D2 | TEL-05 | Partly (2026-12-25, report manual-test-S3-TEL-2026-12-25): every shipped rule fires on the demo scenarios with the right entity; the quiet-baseline check against D1 is not done |
| MT-S3-08 | SBOM ingestion (TRM-07): CycloneDX and SPDX files in current and older versions, JSON and XML if supported, plus malformed and huge ones; the product's own SBOM | Components, versions and package URLs (purl) read correctly; unsupported formats rejected clearly | TRM-07 | Not run |
| MT-S3-09 | Package matching (TRM-08): packages with exact, range, pre-release and epoch versions (semantic versioning and Python rules), a known-bad version, a transitive dependency | Correct hits; no hit on a fixed version; the dependency path is shown | TRM-08 | Not run |
| MT-S3-10 | "Are we affected?" (TRM-06): query for a vendor, a package and an unknown name | Clear yes, no or unknown with the evidence; "unknown" is never shown as "no" | TRM-06 | Not run |
| MT-S3-11 | Revocation plan (TRM-10): generate for the SC-01 integration; follow the plan by hand on a mock | Steps are ordered, complete, safe to read; nothing runs by itself | TRM-10 | Not run |
| MT-S3-12 | Executive dashboard (UI-02): every number against the API and a hand count; empty data; stale data (last event two days old); drill-down links | Numbers reconcile; stale and empty states are obvious; drill-down lands on the right filter | UI-02 | Not run |
| MT-S3-13 | Scale: ingest 1,000,000 events (X-PERF-02); open timeline and dashboard | Finishes; memory capped; UI stays usable | all | Not run |
| MT-S3-14 | Egress and privacy with real log formats **[owner-run]** | No outbound calls; raw log lines are not echoed into app logs | all | Not run |
| MT-S3-15 | Portals (FND-18, UI-17): each kind of account at every door; a wrong password at the wrong door; back button; a bookmarked portal after the session ends | Only its own and the shared door let it in; the right door is named only after a right password | FND-18, UI-17 | Automated: Pass (2026-12-25, report manual-test-S3-platform-2026-12-25); the back button and an expired bookmark not tried |
| MT-S3-16 | An enterprise administrator tries to leave their organization: other users' ids, another X-Organization, staff roles, moving a user | 404, 403 or their own data every time | FND-17 | Automated: Pass (2026-12-25, report manual-test-S3-platform-2026-12-25) |
| MT-S3-17 | Onboard an enterprise and sign in as its administrator; then repeat with a taken name and a taken email | One-time password, forced change; nothing left behind by a refusal | FND-19 | Automated: Pass (2026-12-25, report manual-test-S3-platform-2026-12-25) |
| MT-S3-18 | Files: drop a good, a bad, a gzip, a half-written and a repeated file in a collector's inbox while the API runs | Good ones become events once; bad ones are kept and named | TEL-17 | Automated in tests: Pass (2026-12-25, report manual-test-S3-platform-2026-12-25); not done by hand against a running server |
| MT-S3-19 | Live connectors against real Okta, Entra and GitHub tenants with read-only credentials **[owner-run]** | Events arrive; a second run adds none; a revoked credential shows as failing | TEL-15 | Not run |
| MT-S3-20 | Restart the API in the middle of a long collection | The run is closed as interrupted, the next one continues, no event is lost or doubled | TEL-17 | Automated in tests: Pass (2026-12-25, report manual-test-S3-platform-2026-12-25); not done by hand |

Exploratory charters: (1) *Explore* parsers *with* logs from a second vendor version *to discover* silent field loss. (2) *Explore* the timeline *with* events from three time zones *to discover* ordering mistakes.

Cross-cutting rows: X-SEC-04, 05, 10, 13; X-DET-02, 04, 06; X-PERF-01 to 03; X-RES-03; X-SUP-01; X-OBS-03; X-PRIV-05.

Exit gate S3: ingest counts reconcile on every source; no unbounded time or memory on hostile input; timeline for SC-01 matches the script; dashboard numbers reconcile; no Critical or High open.

### S4 Detections and correlation (IDN-13, TRM-09, 11, 12, TEL-04, 06 to 13, UI-06, PLT-04)

Goal: replay a scenario and watch one incident form, with a baseline that stays quiet.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S4-01 | Replay each scenario SC-01 to SC-11 through the harness (PLT-04) and read the incident | Expected rules fire, one incident forms per scenario, severity and surfaces match the Scenarios sheet | PLT-04 | Not run |
| MT-S4-02 | Baseline SC-12 and the large benign set | Zero alerts above Low; list every Low and Medium alert and judge each | PLT-04 | Not run |
| MT-S4-03 | Scoring honesty: calculate precision and recall for SC-04 by hand from the labels | Equals the harness output | PLT-04 | Not run |
| MT-S4-04 | Evasion set (X-DET-03) on SC-01, 02, 04, 09: vary IP, actor name, timing, order, noise | Each result recorded; misses added to a "known blind spots" table in the report | TEL-04 | Not run |
| MT-S4-05 | Correlation (TEL-04): two attacks at the same time on different entities; one attack across five surfaces; an unrelated benign burst | Two incidents, one incident, no incident; no cross-contamination | TEL-04 | Not run |
| MT-S4-06 | Alert dedupe and priority (TEL-09): 500 identical alerts; a slow trickle of the same alert over a week | One alert with a count; priority changes with context; nothing important is hidden by dedupe | TEL-09 | Not run |
| MT-S4-07 | Time to exfil (TEL-08): SC-09 variants at 71, 72 and 73 minutes; no exfil; exfil before access (bad data) | Boundary flagged correctly; bad data reported, not computed | TEL-08 | Not run |
| MT-S4-08 | ATT&CK mapping (TEL-06): check every technique ID used against the current ATT&CK release; check names and tactics | All IDs valid; no deprecated IDs without a note; version stated in the UI | TEL-06 | Not run |
| MT-S4-09 | Coverage score (TEL-07): remove one log source, add one | Score moves by the expected amount; the gap is named | TEL-07 | Not run |
| MT-S4-10 | Log source health (TEL-12): stop a feed; send a feed at a tenth of the usual rate; send a burst | Silent source alert within the set time; no alert flood | TEL-12 | Not run |
| MT-S4-11 | Extortion, browser and hypervisor indicators (TEL-10, 11, 13): backup deletion, shadow copy removal, ClickFix style command paste events, hypervisor admin logins from new places, long encrypted sessions | Each indicator fires on its scenario and stays quiet on the baseline | TEL-10, 11, 13 | Not run |
| MT-S4-12 | Remote tools and edge assets (TRM-11, 12): a known remote admin tool on one host and a surprise one on another; an asset with no patch data | The unexpected tool is flagged; unknowns shown as unknown | TRM-11, 12 | Not run |
| MT-S4-13 | New dependency and install-script review (TRM-09) with D4-style hostile package metadata | Flagged with the reason; metadata shown as plain text | TRM-09 | Not run |
| MT-S4-14 | Contractor and hiring risk (IDN-13, X-PRIV-06): synthetic personas with a shared phone, payment account, geo mismatch; a clean contractor | Flags list reasons for human review; there is no automatic decision, no reject button, no protected attributes in any score | IDN-13 | Not run |
| MT-S4-15 | Timeline viewer (UI-06): 100,000 events, zoom to seconds, filter by surface and entity, share a link, change time zone display | Smooth (virtualised); URL restores the exact view; times are unambiguous | UI-06 | Not run |
| MT-S4-16 | Alert explanation (X-DET-05): open ten alerts and verify each from the shown evidence alone | Each can be verified without reading code | all | Not run |
| MT-S4-17 | Rule changes: edit a threshold, replay the scenario, revert | Result changes as expected; change is audited; revert restores the old behaviour | all | Not run |
| MT-S4-18 | Purple-team style exercise (synthetic only): write a new, unseen attack story from the report in a spreadsheet, convert it to events, replay | Detected or the gap is written down as a new rule request | all | Not run |

Exploratory charters: (1) *Explore* correlation *with* noisy admin activity during a real-looking change window *to discover* false incidents. (2) *Explore* the timeline *with* a 100,000-event day *to discover* usability limits.

Cross-cutting rows: X-DET-01 to 07; X-PRIV-06; X-A11Y-03, 04 (timeline); X-PERF-03; X-SEC-04.

Exit gate S4: recall meets the target set in the spec for SC-01 to SC-11 (record the number; propose at least 90% as the starting bar), SC-12 has zero high alerts, blind-spot table published, no Critical or High open.

### S5 Response (IDN-14, TEL-14, RSP-01 to 08, UI-07, UI-08)

Goal: contain a scenario with approval and roll it back. This is the highest-risk sprint: a wrong action here harms real people. Every containment test uses mock adapters.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S5-01 | Playbook files (RSP-01): a valid one; missing step; unknown action; infinite loop; a huge one; YAML with tags | Valid runs; invalid rejected before any action; loops and size capped | RSP-01 | Not run |
| MT-S5-02 | Run order, conditions, timeouts and error policy: make a step fail, hang, return junk | Policy followed (stop, continue or roll back); nothing is left half-done and shown as success | RSP-01 | Not run |
| MT-S5-03 | Dry run is the default: start a run without choosing a mode | Dry run; nothing changes in any adapter; the result says what would have happened | RSP-02, 03 | Not run |
| MT-S5-04 | Manual approval (RSP-03): start a run in manual mode and wait | Nothing executes until approved; the approver sees the exact targets, the reasons and the blast radius | RSP-03 | Not run |
| MT-S5-05 | Separation of duties: requester approves their own run; an approver without the role; an expired approval; two approvers at once; approve, then the plan changes | Self-approval blocked; no role no approval; expired is refused; one execution only; a changed plan needs a new approval | RSP-03 | Not run |
| MT-S5-06 | Guardrails: target a protected account (break-glass admin, executive); exceed the blast-radius limit; exceed the rate limit; target a system account | Refused with a visible reason; cannot be bypassed from the UI or API | RSP-03 | Not run |
| MT-S5-07 | Kill switch: stop a running playbook; disable all containment from settings | Stops at the next safe point; nothing new starts; audited | RSP-03 | Not run |
| MT-S5-08 | Rollback (RSP-04): run SC-02 and SC-09 playbooks, then roll back; roll back twice; roll back after a partial failure | Previous state restored; double rollback is safe; every step in the audit | RSP-04 | Not run |
| MT-S5-09 | Response audit: read the trail for one full run | Who, what, when, mode, approver, result per step; no secrets | RSP-04 | Not run |
| MT-S5-10 | Metrics (RSP-05): MTTD and MTTR for three incidents by hand | Equal the product; open incidents are excluded or marked | RSP-05 | Not run |
| MT-S5-11 | Case management (RSP-06): create, assign, comment, change status, close, reopen; two analysts edit at once | History kept; conflicts handled with a clear message; permissions enforced | RSP-06 | Not run |
| MT-S5-12 | Exposure prioritisation (RSP-07): ten exposures with different risk and effort | Order matches a sensible hand ranking; reasons shown | RSP-07 | Not run |
| MT-S5-13 | Out-of-band verification (RSP-08) with SC-02: a reset request, then verify through a second channel; expire it; replay it | Reset is blocked until verified; one use only; expiry works; the request does not leak the code | RSP-08 | Not run |
| MT-S5-14 | JIT elevation (IDN-14): request, approve, use, expire; self-approval; request for a role you may not have | Access ends exactly at expiry; blocked cases are blocked; all audited | IDN-14 | Not run |
| MT-S5-15 | AI platform monitoring (TEL-14, X-AI-01): logs with prompts holding secrets, personal data and injection text | Only hashes or redacted snippets stored (search the database); injection text is inert in every view | TEL-14 | Not run |
| MT-S5-16 | Alerts and incidents UI (UI-07): triage 50 alerts with keyboard and mouse; filters; bulk actions with a confirm step | Fast; bulk actions are confirmed and undoable | UI-07 | Not run |
| MT-S5-17 | Approval console (UI-08): read the screen as a tired analyst at 3 am; try to approve the wrong run by mistake | Impossible to confuse runs; destructive effects in plain words; a clear final confirm; double click does nothing twice | UI-08 | Not run |
| MT-S5-18 | Failure of the adapter (timeout, 500, wrong answer) in the middle of a run | Run shows failed, not succeeded; the analyst sees what state each target is in | RSP-02 | Not run |
| MT-S5-19 | Full scenario drill: SC-09 end to end (detect, incident, plan, approve, contain, verify, roll back, report) | Completes in a rehearsed time; every step was understandable | all | Not run |
| MT-S5-20 | Runbook walk (X-OBS-04) for the kill switch and rollback | Works as written | all | Not run |

Exploratory charters: (1) *Explore* approvals *with* two browsers and a slow network *to discover* double execution. (2) *Explore* guardrails *with* protected accounts hidden inside groups *to discover* bypasses. (3) *Explore* rollback *with* partial failures *to discover* stuck states.

Cross-cutting rows: X-SEC-03, 13; X-API-05, 06; X-A11Y-03, 07; X-OBS-02, 04; X-RES-01; X-AI-01 to 03; X-DET-06.

Exit gate S5: no path from a detection to a real action without a dry run and an approval; protected accounts cannot be touched; rollback works for every shipped action; no Critical or High open; an independent reviewer repeats MT-S5-17 and MT-S5-19.

### S6 Frontend polish and reporting (RSP-09, UI-09, 11, 12, 13)

Goal: reports, settings, coverage board, accessibility and responsive design are production quality.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S6-01 | Incident report (RSP-09): generate for SC-04; compare every number and timeline entry with the incident; open the PDF in three readers; print it | Accurate; renders everywhere; fits A4 and Letter; no personal data beyond what the role may see | RSP-09 | Not run |
| MT-S6-02 | Report injection: incident titles and notes with `{{7*7}}`, `${7*7}`, HTML, formulas and very long text | Shown as plain text in PDF, Markdown and CSV; no server-side template execution | RSP-09, UI-11 | Not run |
| MT-S6-03 | Export (UI-11): CSV, JSON, PDF for each list; large export (100,000 rows); cancel; permissions | Complete, formula-safe, role-aware, bounded time | UI-11 | Not run |
| MT-S6-04 | Coverage board (UI-09): follow three report problems to the feature, the test and the result | Links work; numbers equal the workbook | UI-09 | Not run |
| MT-S6-05 | Settings and rule management (UI-12): change each setting, restart, check it persists; break a rule in the editor; roll back a change; non-admin access | Persisted; invalid input stopped before saving; changes audited and reversible; only admins | UI-12 | Not run |
| MT-S6-06 | Responsive (UI-13): every page at 320, 375, 768, 1024, 1440, 2560 px, portrait and landscape, with the on-screen keyboard open | No lost content, no horizontal scroll, touch targets at least 24 px, tables adapt | UI-13 | Not run |
| MT-S6-07 | Themes: light, dark, system setting changes while open, high contrast and forced colours, print | Readable; charts and graph keep meaning; no flash of the wrong theme | UI-13 | Not run |
| MT-S6-08 | Full WCAG 2.2 AA audit: axe on all pages, then manual keyboard, NVDA with Firefox, VoiceOver with Safari, zoom 200% and 400%, text spacing, reduced motion | No A or AA failures; remaining items logged | UI-13 | Not run |
| MT-S6-09 | Cross-browser and device matrix: Chromium, Firefox, WebKit, real Safari, real Android Chrome | Same behaviour; layout bugs logged | all | Not run |
| MT-S6-10 | Visual regression: compare screenshots of the key pages with the last release | Only intended changes | all | Not run |
| MT-S6-11 | Internationalisation readiness: long strings (pseudo-localisation), right-to-left text, non-Latin names, date and number formats | No clipping or broken layout; dates unambiguous | all | Not run |
| MT-S6-12 | Usability test: two people who did not build it complete five tasks (import, find a risky admin, read an incident, approve a dry run, export a report) while thinking aloud | At least 4 of 5 tasks done without help; confusion points logged | all | Not run |
| MT-S6-13 | Web vitals (X-PERF-03) on every main page | Targets met | all | Not run |
| MT-S6-14 | Empty, loading and error states on every page: no data, slow API (throttle), failing API (stop server), expired session | Each has a clear, helpful state | all | Not run |

Cross-cutting rows: X-A11Y-01 to 07; X-PERF-03; X-SEC-04, 06; X-PRIV-04.

Exit gate S6: no A or AA accessibility failures left open; usability test passed; reports verified by hand; no Critical or High open.

### S7 Hardening and portfolio (TEL-15, RSP-10, UI-14, PLT-02, 05, 06, 07)

Goal: a stranger can run it safely from a clean machine, and it survives attack, load and failure.

| ID | Check (steps) | Expected | Needs | Result |
|---|---|---|---|---|
| MT-S7-01 | One-command run (PLT-02) on a clean VM (E2) with only the README prerequisites, then again with a missing prerequisite | Runs; time recorded; missing prerequisite gives a helpful message | PLT-02 | Not run |
| MT-S7-02 | ASVS walk: go through the ASVS checklist (Level 2) and record Pass, Fail or N/A with evidence per item | No Fail without an accepted exception; report saved | PLT-05 | Not run |
| MT-S7-03 | ZAP baseline and full scan of the production-like run on localhost, authenticated as each role | No Medium or higher; Low and Info triaged | PLT-05 | Not run |
| MT-S7-04 | Hardening: rate limits on login and import (also per IP, W6), body limits (W3), security headers (W4), no server banner, TLS through a reverse proxy, secure cookies if used, CORS locked, debug off, docs off | All verified in E3 | PLT-05 | Not run |
| MT-S7-05 | Unlock and recovery: lock the admin, then follow the runbook (`make unlock-user`, W6); lose the JWT secret; rotate it | Procedures work; old tokens stop working after rotation | PLT-05 | Not run |
| MT-S7-06 | Self penetration test checklist: auth bypass, IDOR, injection, SSRF, path traversal, deserialisation, race conditions, business logic abuse (approving your own containment), file upload, mass assignment, JWT confusion | Every item attempted and recorded; findings fixed or accepted | PLT-05 | Not run |
| MT-S7-07 | Load and soak (PLT-06, X-PERF-01, 02, 04): 50 users, 1,000,000 events, 8 hours | Targets met; no leaks; WAL bounded | PLT-06 | Not run |
| MT-S7-08 | Database portability smoke: run on PostgreSQL if offered, or document that it is untested | Works, or the limit is documented | PLT-06 | Not run |
| MT-S7-09 | Read-only connectors (TEL-15): enable against a mock service that records every call; revoke the token; slow, failing and malformed responses; rate limits; pagination | Only read calls made; secrets never logged; backoff works; a clear status in the UI; disabling stops all traffic | TEL-15 | Not run |
| MT-S7-10 | Live containment adapters (RSP-10) against a sandbox tenant only: dry run first; approval; protected accounts; rollback; kill switch | Real action only after dry run and approval; fully reversible where possible; audited | RSP-10 | Not run |
| MT-S7-11 | Demo mode (UI-14): start it; look for any real data; reset it; run the guided tour as a stranger | Synthetic banner; nothing real; reset is clean; tour works | UI-14 | Not run |
| MT-S7-12 | Backup, restore and upgrade drills (X-RES-04, 05) with realistic data | Documented steps work; no loss | all | Not run |
| MT-S7-13 | Supply chain and release (X-SUP-01 to 06): SBOM, licence check, checksums, optional signature, reproducible install | Complete and verifiable | all | Not run |
| MT-S7-14 | Documentation (PLT-07): a stranger follows the README, runbooks and demo script; link check; ADR list; screenshots and GIF match the current UI | Nothing wrong or missing; fixes logged | PLT-07 | Not run |
| MT-S7-15 | Full regression: repeat every earlier sprint table on the release candidate | No new Critical or High | all | Not run |
| MT-S7-16 | Final owner-run test on real data [owner-run]: import, review top ten risks, check privacy, purge | Useful results; no leaks; purge complete | all | Not run |

Exit gate S7: section 5 below is fully satisfied.

---

## 5. Release readiness (production gate)

A release candidate ships only when every line is true. Record the evidence link next to each.

| # | Gate | Evidence |
|---|---|---|
| 1 | `make ci` green on the release build; workbook shows all P0 and P1 features Done and their tests Green | |
| 2 | Every sprint table in section 4 run on the release candidate; zero open Critical or High defects; every Medium has an accepted decision | |
| 3 | Clean-machine install and one-command run pass (MT-S7-01) | |
| 4 | ASVS Level 2 walk done, ZAP scans clean, self penetration checklist complete (MT-S7-02, 03, 06) | |
| 5 | No outbound traffic by default, proven in E4; all connectors and live adapters off by default | |
| 6 | Containment: dry run first, approval required, protected accounts safe, rollback proven, kill switch proven | |
| 7 | Detection: recall number published for SC-01 to SC-11, zero high alerts on SC-12, blind-spot table published | |
| 8 | Accessibility: no WCAG 2.2 A or AA failures open; usability test passed | |
| 9 | Performance and soak targets met; web vitals targets met | |
| 10 | Privacy: inventory current, masking verified, purge verified, retention honoured | |
| 11 | Supply chain: lockfiles, SBOM, licence check, dependency audit clean or excepted, checksums published | |
| 12 | Backup, restore and upgrade drills pass | |
| 13 | Runbooks verified by someone other than the author | |
| 14 | Known limitations and the "what this is not" list are in the README | |
| 15 | Owner signs off with date | |

---

## 6. Defect handling and result log

**Defect record** (one row per defect in the sprint report):

| Field | Content |
|---|---|
| ID | `D-<sprint>-<number>`, or the old W number |
| Test | The test ID that found it |
| Severity | Critical, High, Medium, Low, Info |
| Summary | One sentence |
| Steps | Exact, repeatable |
| Expected / actual | Both |
| Evidence | Request ID, log lines, screenshot |
| Status | Open, Fixed, Verified, Accepted (needs owner, reason, review date), Won't fix |
| Automated test added | Name of the test, or "not practical" and why |

**Triage rules:** a Critical or High defect stops the sprint gate. A fix is not Verified until the same manual steps pass again on a new build, plus a quick check of the area around it. Every Accepted defect gets a review date no more than one sprint away.

**Sprint report template** (save as `docs/reports/manual-test-S<n>-<date>.md`):

```
# Manual test report S<n>, <date>
Build: <archive name or tag>   Environment: E<n>   Tester: <name>
Scope: <features and tests run, and anything skipped with the reason>
Result summary: <n> run, <n> pass, <n> fail, <n> blocked, <n> known issue
Defects: <table>
Exploratory notes: <charters, time spent, findings>
Cross-cutting rows run: <list with results>
Exit gate: <met / not met, with reasons>
Follow-ups: <automated tests to add, plan changes>
```

**Items carried from the S0 report (2026-11-16):**

| ID | Status on 2026-12-26 | What is left |
|---|---|---|
| W1 lockout under concurrency | Fixed and verified (MT-S0-17) | Regression in every sprint (X-SEC-01) |
| W2 world-readable files | Fixed and verified (MT-S0-06) | Regression every sprint (X-SEC-09) |
| W3 no request size limit | Fixed: 1 MB for every request (`api/bodylimit.py`), files 25 MB (`TRUSTGRID_IMPORT_MAX_BYTES`); automated | Run X-SEC-05 by hand |
| W4 no browser security headers, server banner | Fixed: headers (PLT-05, automated); `make` and `scripts/trustgrid.py` start the server without its banner | Run X-SEC-06 by hand |
| W5 default database path depends on current folder | Open: `./data` is taken from the folder the command is started in. `make` and `scripts/trustgrid.py` always start it in the same one | Use those two, or set `TRUSTGRID_DB_URL` and `TRUSTGRID_DATA_DIR` |
| W6 lockout used against a known user; no unlock command | Partly fixed: sign-ins are limited for each address (PLT-05), and a lock ends by itself. There is no unlock command | Decide whether one is needed |
| W7 destructive `migrate downgrade` | Open: it does not ask before it removes tables | Being fixed. Copy the folder `data` first |
| W8 config error shows a traceback; login ignores unknown JSON fields; timing sample too small | Partly fixed: a wrong setting is named in the message, still below a traceback when the app is started directly | Login still ignores unknown fields, which does no harm; larger timing sample in X-SEC-01 |

**Keeping this plan current:** when a feature is added or changed in `PROJECT.md`, add or adjust its rows here in the same change. When a manual test finds a bug, add the lesson to the matching row. Review the cross-cutting tracks at the start of each sprint against current practice (OWASP and WCAG versions, ATT&CK release, tool versions) and update the text if a standard has moved.
