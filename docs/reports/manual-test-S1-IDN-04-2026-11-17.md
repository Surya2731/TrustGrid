# Manual test report: IDN-04 excessive permissions (2026-11-17)

Build: `make ci` green (913 tests plus 3 added after, 98.7% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database: 4 identities imported, then permissions imported through `POST /imports?import_type=permissions`.

## 1. Live check (MT-S1-13)

| Identity (what it was built to be) | Result | Right? |
|---|---|---|
| alice: 20 granted, 3 used; plus a grant last used 89 days ago and one 90 days ago | 22 granted, 4 used, 18 unused; the 89-day grant is `used`, the 90-day grant `unused`; one finding, `unused`, medium: "18 of 22 permissions were not used in the last 90 days" | yes |
| deploy-bot: 5 grants, all used, one scope each | 5 used, no findings, severity none | yes (least privilege is clean) |
| root-ish: `*:*` over scope `*`, and `iam:*` | critical `wildcard_all`, high `wildcard_service` ("sensitive service"), medium `unbounded_scope`; worst severity critical | yes |
| ghost-user: `s3:*` and `ec2:Describe` from a file with no usage column | 2 `unknown`, 0 unused, `usage_reported` false; only a medium `wildcard_service` | yes (no data is not "unused") |
| A row for an identity that was never imported | reported as row 29, `unknown_identity`; the other 29 rows imported | yes |
| The same file imported again | 0 created, 0 updated, 29 unchanged | yes |

Org summary: 4 identities, 4 with grants, 3 with a finding, 75.0% excessive; by worst severity 1 critical and 2 medium; 31 grants (11 used, 18 unused, 2 unknown). The server log contains no account names and no permission names.

## 2. Other checks

| Check | Result |
|---|---|
| 1,000 seeded identities with planted grant kinds (least privilege, typical, wildcards, unbounded scope, unknown usage, none) | Summary equals the planted truth exactly: with grants, with a finding, critical count, grant total |
| 400 identities, each judged alone | Exactly the planted findings for every identity |
| Seeded data does not disturb the generator | The same seed gives the same identities and events as before; grants use their own random stream |
| Purging a dataset | Its grants go with its identities |
| Bad files | Short CSV row, a JSON item that is not an object, empty file, null bytes: row errors or refused, nothing stored |
| `source_format` or `source` on a permissions import | Refused before the file is read |
| Boundary | 89 days used, 90 days unused; 59 days and 23 hours still used; a never-used grant younger than the window is `new` |
| Speed | One identity: 15 ms. Summary for 20,000 identities and 172,000 grants: about 3.8 s (5.5 s before the fix below) |

## 3. Findings

| ID | Finding | Status |
|---|---|---|
| F1 | The product held no permission data: no table, no import, no seed data | Built (migration 0009, `import_type=permissions`, generator grants). See ADR 0005 |
| F2 | The first org summary took 5.5 s because every row was turned into a model | The analysis now reads database rows directly: 3.8 s. The rest is reading rows. Recorded as a limit; a cached or background job is the next step if it matters |
| F3 | The plan's `RoleGrant` (role, expires_at) does not fit "granted against used" | One row per permission instead; `RoleGrant` stays for IDN-05 and IDN-14 |
| F4 | "No usage column" and "never used" look the same in a CSV | `usage_known` keeps them apart; tested both through the import and the analysis |
| F5 | Demo data is dated March 2026 | Judged at today's date every demo permission is unused. Tests judge at the generator's own time. Same as the stale accounts of IDN-03 |

## 4. Not done / carried forward

- MT-S1-13b: real permission data (AWS IAM access advisor, Entra role assignments) needs its own import transforms and an owner's exports.
- Partial wildcards (`s3:Get*`) and dangerous named permissions (a sensitive-permission catalogue) are not judged.
- No UI (UI-03). No findings list yet: IDN-11 will fold these findings and IDN-03's into one risk view.
- Summary cost grows with the number of grants (about 20 s at a million).
- D-S1-01, D-S1-02 and W3 to W8 are unchanged.
