# Test report: IDN-12 orphaned account detection (2026-11-23)

Build: `make ci` green. Backend: ruff, ruff format, mypy strict, 1493 tests, 98.47% coverage, bandit. Frontend: eslint, prettier and tsc clean, 65 component tests, 86.3% statement coverage (gate 80%), 19 browser tests. The frontend gates were run again on their own after the backend ones, because one component test waited the default 1 second for a page that makes ten requests and missed it on a busy machine; the wait in the shared test setup is now 5 seconds. Nothing in the backend changed in between.

Not done: nobody has yet compared the findings against a real HR roster by hand (MT-S2-05 by hand).

## 1. Live check (demo estate, 205 person-type identities, a running server)

| Check | Result |
|---|---|
| Summary | roster 170 people, all matched to an account; 49 accounts flagged: 17 critical (a leaver with an enabled account), 3 high (no record, privileged), 29 medium (no record). Answered in 0.02 s |
| Leavers | 17 leavers have an enabled account; 9 of them signed in after leaving, the rest are forgotten accounts |
| The planted case | Dana Whitfield: administrator, left 21 days ago, signed in 16 days after, critical and privileged |
| Not flagged | An employee who is still here (Maya Patel, Viktor Hale), a leaver whose account was switched off, machines |
| Shared logins | `admin`, `shared-ops` and `Front Desk Team` have no HR record and show as unmatched (`admin` is high, because it is privileged). This is how the live check found a flaw in the demo: shared logins were on the roster and some were picked as leavers; they are not people and are now left off it |
| Same finding everywhere | For all 49 flagged accounts the reason in the list equals the reason in the identity's own report: 0 mismatches. The explorer, the ranking and the report give the same risk score: 0 mismatches |
| Ranking | The worst identities are now Chen Novak (79), Dana Whitfield (76) and Ines Ortiz (76), all critical: a leaver with a live account outranks an administrator with no second factor. Viktor Hale is still critical |
| Browser, against a real backend | The overview tile shows the count and how many belong to people who left; it opens the Orphaned accounts tab with Dana critical, privileged and "signed in"; the drawer's HR match tab shows the finding, what to do and the roster record; the Risk score tab lists "Orphaned account" |

## 2. Automated checks

| Area | Result |
|---|---|
| IDN-12-T01 departed but active: critical, with days since leaving and whether they signed in after | Pass |
| IDN-12-T02 departed and disabled: no finding | Pass |
| IDN-12-T03 no HR match: flagged as unmatched; high when privileged | Pass |
| No roster: nothing flagged and the summary says so (unknown, not clean) | Pass |
| Machines and AI agents never judged; break-glass without a record left alone; future leaving date is not a departure; terminated without a date counts as left and says the date is unknown; two disagreeing records not judged | Pass |
| Matching: login and email-like attributes only, trimmed and case-insensitive; names are never a key | Pass |
| Import: a minimal row, three statuses, date forms, a date refused rather than guessed, formulas defused, control characters refused, other columns (a salary) not stored, re-import changes nothing, a changed row updates, strict mode, only our own layout, viewer cannot import | Pass |
| Tenancy: a roster belongs to one organization; another organization with no roster is not judged; a customer sees only their own; the SQL guard covers the new table | Pass |
| Roles: viewer, analyst, auditor, admin can read; signed out 401; deleting needs an admin, the exact confirmation, and an existing roster | Pass |
| Risk score: a leaver gets an `orphaned` contribution with the same reason as the finding; without a roster there is none; list, ranking and report agree | Pass |
| Migration 0015 creates the table; the FND-13 rollback test now pins its own revision instead of the newest | Pass |

## 3. Scale

Throwaway database, 20,000 identities and an 18,000-person roster:

| Operation | Time |
|---|---|
| The orphan scan alone | 1.6 s |
| Score every identity (overview, ranking, `sort=risk`) | 13.6 s (11.7 s before this feature) |
| One page of 50 (the explorer's list, one report) | 0.98 s (0.4 s before) |

In this data the leavers happened to be machines, so these figures measure the matching cost, not the leaver rule; the unit and API tests cover that.

## 4. Findings and decisions to confirm

| # | Finding | Decision |
|---|---|---|
| O1 | Matching is exact on email or login, never on name | A changed email shows as unmatched until the roster is updated. Tell me if you want fuzzy matching offered as a suggestion, not a verdict |
| O2 | The risk score got an `orphaned` category with the highest weight (40), so a leaver's live account now ranks above an administrator with no MFA | Visible and changeable with `TRUSTGRID_RISK_WEIGHTS` |
| O3 | A re-import never removes a person, so someone missing from a later file is not taken to have left | Use `DELETE /hr-roster` to start again |
| O4 | The roster is personal data: only eight columns are kept; the real dataset purge does not remove it; deleting it is logged but leaves no purge record | Say if you want it folded into the purge and the purge record |
| O5 | Shared logins show as unmatched | True but noisy; the break-glass setting is the only exception today |
| O6 | An end date with no time counts to the end of that day, and days are calendar days | A leaver is flagged from the day after their last day |
| O7 | The ranking order in the demo changed (Dana and a few leavers now sit above Viktor) | Two browser tests and a demo test that expected Viktor first now expect the worst to be critical |
| O8 | A page of identities is slower because the whole roster is read on each request | Fine at 18,000 people; load only the matching keys if it matters |
