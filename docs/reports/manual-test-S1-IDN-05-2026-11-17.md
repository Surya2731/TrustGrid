# Manual test report: IDN-05 standing admin detection (2026-11-17)

Build: `make ci` green (997 tests, 98.8% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database and `TRUSTGRID_BREAK_GLASS_ACCOUNTS` set to a login and an email address. 7 identities imported as `active_directory`, then a roles file.

## 1. Live check (MT-S1-13a)

| Account (what it was built to be) | Result | Right? |
|---|---|---|
| alice.admin: Domain Admins, no expiry, held 900 days, last used 400 days ago; also Help Desk | listed **high**: "no expiry; held for 900 days; last used 400 days ago". Recommendation "Not used for 400 days: remove it, or make it just-in-time". Help Desk is `not_admin` | yes |
| bob.jit: Domain Admins that ends in 2 hours | not listed; state `time_bound` | yes |
| carol.old: Enterprise Admins, no expiry, account disabled | listed **low**: "... the account is disabled" | yes |
| bgacct: Global Administrator, no expiry, listed as break-glass by an email only in its source attributes | listed **info**, `break_glass` true: "Standing administrator role on a break-glass account (allowlisted)" | yes |
| dave.reader: Reader | not listed | yes |
| eve.longdated: Schema Admins that ends in 365 days | listed **high**: "expires in 364 days, longer than the 7-day limit for time-bound access" | yes |
| frank.expired: Domain Admins that ended 5 minutes ago | not listed; state `expired` | yes |
| A row for an identity that was never imported | reported as row 10, `unknown_identity`; the other 8 rows imported | yes |
| The same file again | 0 created, 0 updated, 8 unchanged | yes |

The server log contains no account names, role names or email addresses.

## 2. Other checks

| Check | Result |
|---|---|
| Boundaries | Exactly 7 days left is time-bound; 7 days and 1 second is standing; the expiry moment itself is expired |
| Role names | `Global Administrator`, `Domain Admins`, `AdministratorAccess`, `SuperUser`, `db_admin`, `Owner` match; `Administrative Assistant`, `Application Owner`, `Storage Blob Data Owner`, `rooted`, `admiral` do not |
| Configured admin roles and the time-bound limit | Change what is standing, through the API |
| Later files | Adding an expiry makes a role time-bound; a file without the column leaves it; a blank cell makes it permanent again |
| Purging a dataset | Its roles go with its identities |
| Permissions import (IDN-04) after the importer was shared with roles | All its tests still pass |
| Speed of the standing-admins list | 20,000 identities, 50,000 roles, 7,800 flagged: about 1.4 s. 100,000 identities, 250,000 roles: about 7.4 s (1.7 s at 20,000 before response objects were built only for the requested page) |

## 3. Findings

| ID | Finding | Status |
|---|---|---|
| F1 | No role data existed, and the plan's third test needs a break-glass list | Built: `role_grants` table (migration 0010), `import_type=roles`, three settings. See ADR 0006 |
| F2 | The importer for permissions would have been copied for roles | Made generic, with one description of what differs per file kind; IDN-04's 25 API tests still pass unchanged |
| F3 | The first list built a response object for every flagged identity before paging | Now built only for the page (1.7 s to 1.4 s at 20,000) |
| F4 | A blank `last_used` in a roles file means "reported and never used", so the live file's accounts all read "never used" | Same rule as permissions, on purpose; the report states it |
| F5 | The plan's manual row mentions nested groups and group loops | Not supported: the roles file lists effective roles. Recorded in the plan and ADR; belongs with IDN-10 |

## 4. Not done / carried forward

- MT-S1-13d: real role exports (Entra PIM, AWS role attachments, AD group membership) are owner-run. There is no transform for these formats yet.
- Nested group expansion and loop handling (see F5).
- The generator creates no roles, so demo data shows no standing admins.
- No UI (UI-03). IDN-11 will fold these findings with IDN-03 and IDN-04 into one risk view.
- The list cost grows with the number of roles (about 7.4 s at 250,000).
- D-S1-01, D-S1-02 and W3 to W8 are unchanged.
