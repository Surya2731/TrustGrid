# ADR 0019: The immutable audit log (FND-06)

Status: accepted, 2026-12-25

## Context

A security product has to answer "who changed what, and when" and be believed. A log that an administrator, or an attacker with database access, can quietly edit proves nothing. It also must not become a second place where passwords and secrets are kept.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | One append-only table, `audit_log` (migration 0021), with a sequence number, time, organization, actor (id, email, role), action, target, `before`, `after`, request id and a hash | One place to look |
| 2 | Each row's SHA-256 covers its own fields (with unambiguous field boundaries, so a value cannot be moved into a neighbouring field to keep the hash). The check also walks the sequence numbers and works out one digest over every row hash in order | An edited row no longer matches its hash, and a removed row leaves a gap |
| 3 | The application never updates or deletes a row, the API has no route that could, and SQLite triggers refuse `UPDATE` and `DELETE` | Three layers, so a coding mistake cannot open a hole |
| 4 | Entries are written by explicit `record()` calls in the same transaction as the change, before the commit | A failed change leaves no entry, and a change cannot succeed without one |
| 5 | Every route that changes something is on one of two lists in `audit/coverage.py`: audited (with the action names it writes) or not audited (with the reason). The app refuses to start if a changing route is on neither list, and a test calls every audited route and checks each declared action is written | A new route cannot forget to be audited |
| 6 | `before` and `after` hold only what a reader needs (for example `enabled`, role names, counts), never a password, token or secret. A test checks that none is ever written | An audit log is read by more people than the data it describes |
| 7 | `GET /audit` (admin, auditor) filters by actor, action and period and pages; `GET /audit/verify` re-computes the hashes and reports edited rows and sequence gaps, plus a head hash to keep elsewhere | Someone who can rewrite the whole table can still not match a head hash they did not see |
| 8 | The actor's email and role are stored as text, so the history survives the user being deleted | A leaver's actions stay attributable |
| 9 | `POST /auth/refresh` is not audited (every browser, every few minutes); a stolen refresh token being reused revokes the session and that is logged | Recording it would bury the entries that matter |

## Known limits

- The hashes prove the log was not changed after the fact only against a head hash kept elsewhere. The application does not ship one off the machine.
- Reads are not audited, only changes.
- Rows are kept for ever; there is no retention setting yet.
