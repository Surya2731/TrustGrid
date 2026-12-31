# Test report: IDN-11 identity risk score (2026-11-23)

Build: `make ci` green. Backend: ruff, ruff format, mypy strict, 1418 tests, 98.51% coverage, bandit. Frontend: eslint, prettier and tsc clean, 58 component tests, 85.74% statement coverage (gate 80%), 17 browser tests. The frontend gates were run again on their own after the backend ones, because a formatting check on a README stopped the first full run at that step; the backend code did not change in between.

This report covers automated checks and a live run on the demo estate. Nobody has yet ranked accounts by hand and compared (MT-S2-01 by hand).

## 1. Live check (demo estate, 255 identities, a running server)

| Check | Result |
|---|---|
| Summary | mean score 16; none 52, low 162, medium 25, high 16, critical 0 (before the critical demo account was added); at risk 41 (16.1%); identities with a finding per check: permissions 101, credentials 77, MFA 72, stale 34, roles 24, shared 18. Answered in 0.16 s |
| Ranking | 203 identities above zero; the top ones are administrators with a role that never expires (scores 60 to 67), each with its reason in words |
| Same score everywhere | For all 255 identities the score in the list, in the ranking and in the identity's own report is identical: 0 mismatches |
| Explorer `sort=risk` | Same order as the ranking |
| Critical level | Nobody reached it, so a demo account was added (Viktor Hale: administrator, no MFA, a 640-day-old key, a wildcard permission, 7 devices in a day). The demo now has every level; he is first and critical |
| Browser, against a real backend | The explorer opens with Viktor Hale first and "critical"; the drawer's Risk score tab lists MFA, Admin roles, Credentials, Excess permissions and Shared account; the overview shows the organization score; Risk findings opens on Highest risk with him on top |

## 2. Automated checks

| Area | Result |
|---|---|
| Deterministic, order-independent (T01) | Pass |
| Explainable: every contribution has the check, the finding in words (the same sentence the check gives), weight and points; biggest first (T02) | Pass |
| Bounds 0 to 100, including a property test over random findings and weights (T03) | Pass |
| Weights from the setting change the score; 0 switches a check off; a mistyped weight stops the app at start (T04) | Pass |
| Several findings in one check count once, at their worst | Pass |
| No data is not a finding; the report lists what was not known; machines are not "missing MFA" | Pass |
| Roles: viewer, analyst, auditor, admin can read; signed out 401; unknown id 404; a customer sees only their organization's scores | Pass |
| Regression of the API, contract and security suites after the list response gained fields | 471 passed |

## 3. Scale

Throwaway database, 20,000 identities with 50,000 roles, 50,000 keys, 22,000 MFA rows and 170,000 permissions:

| Operation | Time |
|---|---|
| Score every identity (overview, ranking, `sort=risk`) | 11.7 s |
| One page of 50 (the explorer's list, one report) | 0.4 s |

At 100,000 identities, expect about a minute for the whole-estate views. No cache on purpose.

## 4. Findings and decisions to confirm

| # | Finding | Decision |
|---|---|---|
| R1 | No account could reach "critical" with a first line of 75: five serious findings score 73 | The critical line is 70 (ADR 0016). Tell me if you want it stricter |
| R2 | The default weights (MFA 30, administrator roles 30, credentials 20, permissions 20, stale 15, shared 15) are a reasoned starting point, not calibrated | Visible and changeable with `TRUSTGRID_RISK_WEIGHTS` |
| R3 | The organization score is the mean of all identities, so a large clean estate can read low | The level counts and the ranking show the worst accounts; the overview shows both |
| R4 | The whole-estate views take about 12 s at 20,000 identities | Stored scores (also giving a trend) are the next step if it matters |
| R5 | The old explorer sort worked on one page only | Now server-side over the whole list (UI-03-T03) |
