# ADR 0015: The demo data layer (`make demo`)

Status: accepted, 2026-11-23

## Context

The owner decided that for now the product is a demonstration on synthetic data, with every feature visible and competitor-level coverage as the goal, rather than something checked against a real estate first. The existing generator made one organization of events with fixed dates, so most findings (stale, overdue, shared) never showed once those dates aged.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | `make demo` (`python -m trustgrid.datagen demo`) loads three organizations: the default one, Northwind Traders and Contoso Health | Shows organization switching and customer isolation with real differences |
| 2 | Every date is shifted so the newest event is now | Stale and overdue findings stay true on any day, and a replay looks live |
| 3 | Named personas and planted data give each check something to show: Maya Patel signing in from six devices in a day, generic and shared accounts, a machine that fans out on purpose, administrator roles that are standing, time-bound, expired or never used, MFA of every strength including none, and keys from 12 to 420 days old | Each check has something to show, and a reviewer can predict what they will see |
| 4 | Plain demo logins are created, one per role (admin, analyst, viewer, auditor) and one customer per customer organization, with one printed password | A reviewer can sign in as each role without setup |
| 5 | The command is refused in production and in real-data mode (ADR 0002) | Demo logins and invented people must never reach a real database |
| 6 | The same login may appear in all three organizations, so the many-devices check judges each organization on its own | The demo exposed this: counting the same login across organizations made it look ambiguous, and the shared-account scan found nothing. Fixed and covered by a test (IDN-08) |
| 7 | The data is deterministic for a given seed | The browser tests and the manual-test report can name exact people and counts |

## Consequences

- The demo database is meant to be thrown away and rebuilt (`make demo` after `make migrate`).
- The browser tests build their own throwaway demo database; they never touch yours.
- New features must add their personas to the demo as part of "done", so the demo stays complete.

## Known limits

- The demo has no sign-in events from a real system; the many-devices rule has data only here until an event importer (TEL-01) exists.
- Names are invented. Nothing in it comes from a real organization.
