# TRUSTGRID manual test report, 2026-11-16

**Build tested:** FND-01, 02, 03, 04, 05, 07, 08 and PLT-01 (8 of 84 features). Automated gate at the time: `make ci` green, 181 tests, 99% coverage.
**Method:** fresh database, real `uvicorn` servers on ports 8767 to 8770, `curl` and small Python clients, the real CLI and the real `make` targets. Scratch data lived outside the project; nothing was left in `data/`.
**Not testable yet:** there is no UI, and no real role-protected endpoint exists (RBAC was exercised through the startup guard and `/users/me`; the role matrix itself is covered by automated tests on stand-in routes).

## Result: 22 areas exercised, 0 crashes, 0 secrets leaked, 8 weaknesses found

| # | Area | Result |
|---|------|--------|
| 1 | Tooling (`make help`, `versions`) | Pass |
| 2 | `make migrate`: DB created in `TrustGrid/data/`, WAL on, 6 tables | Pass |
| 3 | Bad config (no/short secret, wildcard CORS, bad numbers, bad env) refuses to start, names the variable, never shows the value | Pass (traceback noise, see W8) |
| 4 | Health, request-ID echo, unsafe ID replaced, 404/405/422 envelopes | Pass |
| 5 | OpenAPI: 5 endpoints, docs, redoc | Pass |
| 6 | CORS: allowed origin echoed, other origins get no allow header, preflight correct | Pass |
| 7 | Login for viewer/analyst/admin, `/users/me`, email case-insensitive, password case-sensitive | Pass |
| 8 | Token attacks: tampered payload/signature, `alg=none`, token in query string, Basic scheme, no header | Pass (all 401) |
| 9 | Refresh rotation, replay of old refresh token kills the session, logout ends only that session, double logout 401 | Pass |
| 10 | Lockout after 5 failures, 429 + Retry-After | Pass (race, see W1) |
| 11 | 19 hostile inputs (SQL-injection strings, null bytes, unicode, wrong types, 5000-deep JSON, 10k-char email, 20 KB header, 50 KB token) | Pass, no 500s (body size, see W3) |
| 12 | 12 parallel wrong passwords | **Weakness W1** |
| 13 | Stored data: Argon2id hashes, refresh tokens stored only as SHA-256 digests, no plaintext in the DB file | Pass |
| 14 | Logs: 256 lines, all JSON, all with request ID; no password, token or email address anywhere | Pass |
| 15 | CLI: duplicate (case-insensitive), weak/min/max passwords, bad role/email, default role viewer, password refused on the command line | Pass |
| 16 | Migrations: down 1, up, down to base, up twice, bad revision | Pass (destructive downgrade, see W7) |
| 17 | Production mode: `/docs`, `/redoc`, `/openapi.json` return 404, API works | Pass |
| 18 | Corrupt database file at runtime: health 503, login generic 500, no path/driver text in responses | Pass |
| 19 | Startup guard refuses an app with an open route | Pass |
| 20 | Time: 1-minute token expired at ~60 s, lock released after lock period, refresh outlives access token | Pass |
| 21 | 40 parallel successful logins (Argon2 64 MB each): all 200, slowest 2.4 s, memory steady, health stayed fast | Pass |
| 22 | Response headers and file permissions | **Weaknesses W2, W4** |

## Weaknesses found, most important first

| ID | Severity | Finding | Suggested fix |
|----|----------|---------|---------------|
| W1 | Medium | **FIXED 2026-11-17.** **Lockout is not strict under concurrency.** 12 parallel wrong passwords for one account all returned 401 and all were verified, instead of stopping at 5 (11 `account_locked` events logged). The account does lock afterwards. An attacker gets a burst of guesses beyond the limit. | Reserve the attempt atomically before checking the password (increment-then-verify), and reset on success. |
| W2 | Medium | **FIXED 2026-11-17.** **Database files are world-readable** (`0644`, folder `0755`) with umask 0022. This will hold real company data. | Create the data folder `0700` and database files `0600`; same for snapshot archives in `backups/`. |
| W3 | Low-Medium | **No request size limit**: a 5 MB body to `/auth/login` was read and processed. | Body-size limit middleware (planned under PLT-05); larger limit only on the import endpoint. |
| W4 | Low-Medium | **No browser security headers** (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CSP) and the `server: uvicorn` banner is shown. | Planned under PLT-05; add now since it is small. |
| W5 | Low | **Default database path depends on the current folder.** Running app code outside `make` created a stray empty `backend/data/` (removed). | Resolve the default relative to a fixed project data folder, not the cwd. |
| W6 | Low | **Lockout can be used against a known user.** Five bad guesses lock the admin for 15 minutes, repeatably, and there is no unlock command. The locked response also confirms the account exists (accepted trade-off). | Per-IP throttling (PLT-05) and a `make unlock-user` command. |
| W7 | Info | `migrate downgrade` silently drops tables including all users; a bad revision prints a raw traceback. | Require `--yes`, remind to run `make snapshot`, friendlier error. |
| W8 | Info | Config errors under `uvicorn` print a Python traceback (the message is clear and names the variable). Login accepts and ignores unknown extra JSON fields, unlike the strict models elsewhere. Wrong-password vs unknown-email timing differed by about 5 ms of ~100 ms in a small sample (not a rigorous measurement). | Clean one-line startup error; `extra="forbid"` on request models; revisit timing with a larger sample. |

## Notes on my own test run
Several early "failures" were caused by my test accounts being locked by earlier steps (admin, viewer, analyst). Those were re-run on fresh accounts and are reported above only where they reflect real behaviour. Already-issued access tokens stay valid after a lockout and after a refresh until they expire (at most 15 minutes), by design.

## Fix log

**W1 fixed (2026-11-17).** Login now reserves an attempt with one atomic SQL update (which also clears an expired lock in the same statement) and commits it *before* the password is checked. At most `lockout_threshold` guesses are ever verified. Re-run over real HTTP: 12 parallel wrong passwords gave exactly 5 x 401 and 7 x 429, and the correct password was refused while locked. Tests: `tests/integration/test_fnd_04_lockout_concurrency.py` (real database file, 12 threads, counts password checks; also covers a burst right after a lock expires).

**W2 fixed (2026-11-17).** Database files are created `0600` and a data folder the app creates is `0700`, whatever the umask (checked with umask 022); the `-wal` and `-shm` files follow. An existing world-readable database file is tightened on startup. An existing folder is not changed (it may be shared, like `/tmp`). `make migrate` makes `data/` `0700`; `make snapshot` runs under `umask 077` and keeps `backups/` `0700`. The existing `data/`, `backups/` and the archives in it were tightened by hand. Tests: `tests/unit/test_fnd_03_file_permissions.py`.

Still open: W3 to W8.
