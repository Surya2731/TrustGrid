# Test report: first screens (UI-01, UI-03, UI-10, UI-15, UI-16) and the demo data (2026-11-23)

This report covers automated checks only. Nobody has yet clicked through the app by hand; the by-hand rows in the manual test plan (MT-S1-17 to 24) stay "not run".

Build: backend `make ci` parts all green (ruff, ruff format, mypy strict, 1378 tests, 98.42% coverage, bandit). Frontend: eslint, prettier and tsc clean, 55 component tests, 85.09% statement coverage (gate 80%), 15 browser tests. The frontend gates were run after the backend ones, as `make fe-lint fe-test e2e`, because a lint rule needed one change after the full run reached it. One single `make ci` from start to finish will be run with the next feature.

## 1. Browser tests (Playwright, real backend, throwaway demo database)

| Test | What it proves | Result |
|---|---|---|
| UI-01-T01 | The demo analyst signs in and the overview shows real counts | Pass |
| UI-01-T02 | A wrong password shows one message and stays on the login page | Pass |
| UI-01-T03 | When the session cannot be refreshed the user lands on the login page with a notice | Pass |
| UI-01-T04 | No token in localStorage, sessionStorage or document.cookie; the refresh cookie is httpOnly and SameSite=Strict | Pass |
| Reload and sign out | A reload keeps the session; after sign-out a reload shows the login page | Pass |
| UI-03 | Search "admin", open the drawer, read the admin-role and sharing explanations | Pass |
| Stale tile | The overview tile opens the list with the stale filter on | Pass |
| Risk findings | Shared accounts lists Maya Patel on 6 devices; machine accounts are not listed | Pass |
| UI-16-T01 | A viewer has no Import link and a direct URL shows the not-allowed page | Pass |
| UI-16-T02 | A customer sees only Northwind Traders, no switcher and no staff pages | Pass |
| UI-16-T03 | An analyst switches to Contoso Health and the counts change | Pass |
| UI-15-T01 | An admin creates a user and sees the temporary password once; that user is forced to choose a new password before anything else, then reaches the overview | Pass |
| UI-15-T04 | The only admin's disable and role controls are disabled | Pass |
| UI-13-T02 | No sideways scroll at 375 px on all eight pages | Pass |
| UI-13-T03 | Dark theme applies and survives a reload | Pass |

## 2. Component tests (55, Vitest and Testing Library with a mocked API)

Cover login with and without MFA and a recovery code, the expired session, the explorer (search, sort of the loaded page, paging, drawer tabs), the import wizard (valid file, rejected rows, wrong type), account security (enrol an authenticator, recovery codes shown once), user management (one-time password, last admin, 409), the role-aware menu and organization switcher, and an automated accessibility scan of the Overview and Risk findings pages.

## 3. Problems found and fixed during these checks

| # | Finding | Fix |
|---|---|---|
| U1 | Tables made the whole page scroll sideways on a phone (a hidden table header sat outside its box) | The table box is now positioned so the header stays inside it |
| U2 | A user created by an admin was not forced to change the temporary password | `POST /users` takes `must_change_password`; the form sends it; the browser test covers it |
| U3 | The refresh cookie was not cleared when a refresh failed | The error response now carries the clearing header |
| U4 | `/users/me` test (FND-04-T16) pinned the exact four fields | Now lists the allowed fields (the UI needs the permission list and a few more) and still checks no password or hash text appears |
| U5 | The Overview "Excess permissions" tile opened a tab that does not exist | It now opens the explorer |
| U6 | The many-devices check found nothing on the demo (the same login existed in three organizations) | Judged per organization (IDN-08, ADR 0015) |

## 4. Decisions to confirm and limits

| # | Item | Position |
|---|---|---|
| D1 | Sorting in the explorer covers the loaded page only | A server-side order by risk arrives with IDN-11 |
| D2 | Accessibility scan covers two pages | UI-13 stays in progress |
| D3 | Nothing was tried in Firefox or WebKit, or with a screen reader | Planned in the manual plan (MT-S1-23, 24) |
| D4 | The demo is the only data these tests saw; large imports through the UI were not tried | The size checks (MT-S1-12c and similar) still need a by-hand run |
