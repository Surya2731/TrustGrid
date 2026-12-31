# ADR 0017: Orphaned account detection and the HR roster (IDN-12)

Status: accepted, 2026-11-23

## Context

An account that outlives its owner is the oldest way into a company. Two cases matter: the person left and the account is still enabled, and an enabled account that no one on the roster owns. Both need an HR roster, which is personal data. It has to be matched to accounts safely, and it must never turn "we have no roster" into "everything is fine".

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | An HR roster is imported like the other files (`import_type=hr`, our own CSV or JSON layout only, no directory-export formats) with the same row report, strict mode and "importing it again changes nothing" | One way to import everything; HR systems have no common export |
| 2 | Only eight columns are kept: `employee_id`, `name`, `email`, `login`, `status`, `start_date`, `end_date`, `department`. Any other column (pay, address, health, manager) is dropped before it reaches the database. A test proves a salary in the file is not in the table | Personal data minimised by construction, not by policy |
| 3 | A row needs an employee id, a name and an email or login (otherwise the person could never be matched, which is reported as `no_match_key`). Status is `active`, `on_leave` or `terminated`. Dates are ISO: a bare date is the whole day, and an end date without a time means the end of that last working day | A person who leaves on the 3rd was still employed on the 3rd |
| 4 | The roster is a table of its own (`hr_records`, migration 0015), per organization, unique on (organization, employee id). It is in the tenancy filter and the SQL guard test | Another organization's roster can never judge this organization's accounts |
| 5 | Matching is exact and never fuzzy: an account's login, or one of its email-like attributes (`mail`, `email`, `userPrincipalName`, `sAMAccountName`, `username`, `login`), must equal the roster's email or login after trimming and lower-casing. Names are never a key | Two people share a name; blaming the wrong person is worse than missing one. A mismatch shows as "unmatched", which is reviewable |
| 6 | "Left" means: the end date is today or earlier (a date wins over the status), or, with no date, the status is `terminated`. A future end date is not yet a departure; `on_leave` has not left | A date is a fact; a status without one is the best we have |
| 7 | `orphan.departed_active` (critical): left, and the account is enabled. The report says how many days ago (calendar days), and whether the account's last sign-in was after they left, and by how many days | The sign-in after leaving is the difference between a forgotten account and a live one |
| 8 | `orphan.no_hr_match` (medium; high for a privileged identity): an enabled person-type account no roster record names | Nobody is known to answer for it |
| 9 | Unknown is never bad. No roster, or none for that organization: no "unmatched" finding, and the report says there is no roster. Two roster records that disagree about whether the person left: not judged (reported as ambiguous). A disabled account with no HR record: left alone. A break-glass account with no HR record: expected, left alone (but one of a leaver is still flagged). Machines and AI agents are not people and are never judged | A guess would punish accounts for something we do not know |
| 10 | The risk score has a new category `orphaned` (weight 40, the highest, because a leaver's live account is the worst thing a roster can show). A critical finding counts as high. Not applicable (machines) is not listed as unknown; no roster is listed as unknown | Every point still traces to a finding (ADR 0016) |
| 11 | Endpoints (all `identities.read`): `GET /identities/orphaned-accounts`, `/identities/orphan-summary`, `/identities/{id}/orphan`; `DELETE /hr-roster?confirm=hr-roster` (admin) deletes the organization's roster | Personal data should not outlive its use. A re-import adds and updates; it never removes a person, so someone missing from a later file is not taken to have left |
| 12 | The generated demo has a roster in each organization: leavers with live accounts, a leaver switched off, accounts with no record (including shared logins such as `admin`, which are not people), and one privileged leaver who signed in after leaving. The synthetic purge removes it | The demo shows every case, and a real roster has a way out |

## Known limits

- Matching has no fuzziness on purpose. Someone whose email changed shows as unmatched until the roster has the new one.
- A leaver is judged from the account's `last_login`, not from sign-in events.
- The roster is read whole on each request: 18,000 people add about half a second to a page of identities. Scoring the whole estate at 20,000 identities took 13.6 s (11.7 s before this feature).
- Shared and generic accounts (admin, front desk) show as unmatched, which is true but expected; there is no "expected to have no owner" list except the break-glass setting.
- There is no live HR connection, only the file. The real dataset purge does not remove the roster (use `DELETE /hr-roster`), and the delete is logged but has no purge record.
- A roster row cannot yet be matched to an identity by employee id.
