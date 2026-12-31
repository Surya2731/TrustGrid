# ADR 0025: The entity timeline (TEL-03)

Status: accepted, 2026-12-25

## Context

An investigation starts with "what did this person, device or address do, across everything we log?". Events name the actor by whatever login the source saw, so one person appears under several names.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | `GET /timeline?entity=` takes an identity id, a login, a device id or an IP address (`entity_type` says which, or it is worked out: identity id, address, a login held by exactly one identity, a login seen in events, a device). The resolved type is returned; nothing known is a 404 | One box for every starting point |
| 2 | Events come oldest first, ties broken by id, so paging never repeats or skips (`order=desc` reverses); `from`, `to` and `sources` (source types) filter; the response also counts events per source before the source filter | A screen can show what a filter would hide |
| 3 | For an identity, the logins (external id and email-like attributes) of every account of the person it is linked to (IDN-09) are searched, unless `aliases=false`; the accounts used are listed | One person, one timeline |
| 4 | A login that an identity outside the person also holds (a shared `admin`, or an email on two unlinked accounts) is left out and listed in `excluded_logins` | An event that cannot be attributed to one person is not attributed |
| 5 | Matching is case-insensitive; the query is scoped to the caller's organization like every other | |
| 6 | Permission `timeline.read` (admin, analyst, viewer, auditor; not customer) | Events are not for customers |

## Known limits

- Matching by login scans the events table (a case-insensitive comparison cannot use the actor index); a very large estate will want a lower-cased index column.
- A device or an address is matched on `device_id` and `src_ip` only, not on targets.
- There is no screen for it yet.
