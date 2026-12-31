# Manual test report: IDN-01 identity inventory (2026-11-17)

Scope: Active Directory, Entra ID and AWS IAM imports, and `GET /api/v1/identities` and `/{id}`.
Build: `make ci` green (463 tests, 98.4% coverage, ruff, mypy strict, bandit).

## What was run

| Check | Result |
|---|---|
| Live server (uvicorn, fresh database): import an AD CSV and an Entra JSON with `source_format`, list, filter | Pass. 5 records, sources ad and entra, Entra user human, Entra app machine, AD accounts unclassified |
| No login on the list | 401 |
| Search containing a NUL byte | 422 (see finding F1) |
| Class value outside the allowed set | 422 |
| Server started with no JWT secret | Refused with a clear configuration error (expected, fail closed) |

## Findings

| ID | Finding | Status |
|---|---|---|
| F1 | A NUL byte in `search` turned the LIKE pattern into "match everything" (SQLite stops at the NUL), so a search for `a<NUL>b` returned all 8 rows. Found by the test for special characters. | Fixed: control characters in `search` are refused with 422; tested |
| F2 | A row with no account name fails two checks (account name and display name). Correct, but the first test expected one error. | Test corrected; behaviour kept |

## Not done / carried forward

- MT-S1-10a (real exports from real systems) and the mixed-class hand count (needs IDN-02) are owner-run and not yet run.
- API-08 returns the identity and raw_attributes only. Credentials and grants arrive with IDN-04 and IDN-06 when those tables exist. API-07 has no risk, stale or mfa filters yet (IDN-03, IDN-06, IDN-07).
- Not measured: list speed with 10,000+ identities (MT-S1-19). The list is ordered by lower(name); there is no index for it yet, so check this before UI-03.
- D-S1-01 and D-S1-02 (import speed, per-process lock) and W3 to W8 are unchanged.
