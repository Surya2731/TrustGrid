# Manual test report: IDN-08 shared and generic accounts (2026-11-18)

Build: `make ci` green (1354 tests, 98.31% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database. 8 identities and sign-in events were seeded directly (no event importer exists yet), then read as an analyst.

## 1. Live check (MT-S1-16)

| Account (what it was built to be) | Result | Right? |
|---|---|---|
| `admin` (human), named like an administrator | listed **high** `shared.generic_name` (matched "admin"; privileged by name) | yes |
| `shared-ops` | listed **medium** `shared.generic_name` (matched "shared") | yes |
| Bob Jones: 7 successful logins from 7 devices in about 2 hours | listed **medium** `shared.many_hosts`, "7 different devices within 24 hours" | yes |
| Alice Smith: 3 devices | not listed | yes |
| `jsmith` in two sources, 9 devices | not listed; the per-identity report says `host_data_ambiguous` | yes (by design) |
| `ci-runner` (machine), 30 devices | not listed; `applicable: false` | yes |
| Quiet Person: no events | not flagged; `host_data: false` (unknown) | yes |
| Summary | applicable 7, flagged 3, by rule generic 2 / many hosts 1, by severity high 1 / medium 2, with host data 2 (28.6%), limits 5 / 24 h / 30 days | yes (hand count) |
| Signed out; `rule=x` | 401; 422 | yes |

## 2. Other checks

| Check | Result |
|---|---|
| Names | admin, Admin, Administrator, root, guest, admin01, shared-ops, Shared Mailbox, TeamAccounting flagged; john.admin, admin-john, svc-backup, Alice Smith, teamwork not |
| Window | 5 devices flagged, 4 not; spread 25 hours apart not; six across midnight within 24 hours flagged; exactly 24 hours apart counts together, one second more does not |
| Events that do not count | failed logins, api calls, events without a device, events older than the look-back, machine actors |
| Settings | `TRUSTGRID_GENERIC_NAMES`, `TRUSTGRID_SHARED_HOSTS_THRESHOLD` change the result; break-glass accounts are not flagged for their name |
| Organizations | a customer sees only their own organization's findings; a foreign identity is a 404 |
| Roles | viewer, analyst, auditor, admin and customer can read; signed out is 401 |
| Scale | 20,000 identities and 200,000 events: scan about 5 s; 100,000 and 1,000,000: about 26 s (worst case, run beside CI) |

## 3. Findings / decisions to confirm

| # | Finding | Decision |
|---|---|---|
| G1 | A name made only of generic words plus digits ("User 123") counts as generic | Kept: it says nothing about who uses it. Tell me if your estate has such names for people |
| G2 | Threshold 5 devices in 24 hours | Setting `TRUSTGRID_SHARED_HOSTS_THRESHOLD` |
| G3 | The same login in two sources is not judged on devices | Safer than blaming the wrong account |
| G4 | Real sign-in data has no importer yet | The rule is dormant on real data until TEL-01; `host_data_percent` makes that visible |

## 4. Not done / carried forward

- MT-S1-16b: real sign-in data is owner-run once an event importer exists.
- No UI (UI-03). IDN-11 will fold IDN-03 to IDN-08 into one risk view.
- D-S1-01, D-S1-02 unchanged; the scan grows linearly with events.
