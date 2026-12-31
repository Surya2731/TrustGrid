# Manual test report: IDN-03 stale and dormant accounts (2026-11-17)

Build: `make ci` green (809 tests, 98.7% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database, using an Active Directory export with dates relative to the moment of the run.

## 1. Live check (MT-S1-12, MT-S1-12a)

10 accounts imported as `active_directory` (creation dates in LDAP generalized time, as AD writes them), then `GET /identities?stale=true` and `stale=false`. Limit 60 days.

| Account (what it is) | Result | Right? |
|---|---|---|
| Last sign-in 5 days ago | active | yes |
| Last sign-in 59 days 23 hours ago | active, 59 days | yes (just inside) |
| Last sign-in 60 days 2 minutes ago | stale, 60 days, medium | yes (just over) |
| Last sign-in 200 days ago | stale, medium | yes |
| Login `admin.old`, 90 days | stale, **high**, "login contains 'admin'" | yes |
| Member of Domain Admins, 75 days | stale, **high**, "member of a built-in administrator group" | yes |
| Never signed in, created 100 days ago | never_used, medium | yes |
| Never signed in, created 10 days ago | new, not flagged | yes |
| Never signed in, no creation date | unknown, not flagged, reason says age is unknown | yes |
| Disabled, last sign-in 300 days ago | disabled, not flagged | yes (design choice, ADR 0004) |

Stale list order: the two high-severity accounts first (90 days before 75), then medium by longest idle. Re-import of the same file: 0 created, 0 updated, 10 unchanged. Server log contains none of the account names.

## 2. Other checks

| Check | Result |
|---|---|
| Stale filter (SQL) against the evaluator (Python) on 40 mixed accounts | Same accounts every time |
| Paging through the stale list (7 accounts, pages of 3) | No repeats, no skips, longest idle first |
| `TRUSTGRID_STALE_DAYS=30` | 45-day-old sign-in is flagged; reason says "limit 30" |
| Whole-word privilege matching | `admiral`, `administrative-assistant`, `Administrators-Helpdesk` (group) and display name `Admin Assistant` are not privileged |
| Odd attribute values (a dict for `memberOf`, `None` in `roles`, `adminCount` as a list) | No crash, not privileged |
| Speed of `stale=true` | 10,000 identities (1,530 flagged): 140 ms. 100,000 (15,077 flagged): about 1.5 s. Plain pages 30 to 75 ms |

## 3. Findings

| ID | Finding | Status |
|---|---|---|
| F1 | The plan's third test ("admin created 90 days ago, never logged in") needs a creation date, and the inventory had none | Added `account_created` (migration 0008) and read it from AD, Entra and AWS exports and a generic column |
| F2 | An existing IDN-01 test pinned AWS `user_creation_time` as a leftover attribute | Updated deliberately: the value is now the standard `account_created` field |
| F3 | Plan does not say how to treat disabled accounts, or never-used accounts with no creation date | Decided and recorded in ADR 0004 (disabled: not flagged; no date: `unknown`, never guessed) |
| F4 | Privilege cannot come from permissions until IDN-04 | Stand-in signals (attributes, built-in admin groups, admin roles, admin-style login word), each named in the reason; IDN-04 replaces them |
| F5 | `stale=true` judges every flagged account in Python to order by severity | Acceptable at the measured sizes; light-row judging is the fix if it matters |

## 4. Not done / carried forward

- MT-S1-12b: real AD, Entra and AWS exports (owner-run). Count accounts the tool flags that you know are in use, and the reverse.
- AD `lastLogonTimestamp` can lag by up to 14 days and Entra sign-in activity needs a licence; sources that do not export it show up as `unknown` or `never_used`.
- Rows imported before IDN-03 have no creation date until imported again.
- UI for the stale list (UI-03). D-S1-01, D-S1-02 and W3 to W8 are unchanged.
