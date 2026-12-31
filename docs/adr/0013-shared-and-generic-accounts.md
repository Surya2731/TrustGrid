# ADR 0013: Shared and generic account detection (IDN-08)

Status: accepted, 2026-11-18

## Context

A shared account (admin, root, shared-ops, or a named login several people use) breaks accountability: an audit log shows the account, not the person. Two signals are available without new data sources: the account's name, and sign-in events (the `events` table already holds actor, device, action and outcome).

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Two rules, judged on request and never stored: `shared.generic_name` and `shared.many_hosts` | Same design as IDN-03 to IDN-07: a change to a setting takes effect at once and nothing goes stale |
| 2 | A name is generic when all its words are generic ("admin", "Administrator", "admin01", "test user"), or a short name (3 words or fewer) contains a group word (shared, team, pool, common...). The login is checked too, before an `@` only | "john.admin" and "admin-john" name a person; "Root Beer Co" is not an account; `anna@admin.example` is about the domain |
| 3 | Extra generic names come from `TRUSTGRID_GENERIC_NAMES` (whole name, any case) | Every organization has its own ("lobby", "frontdesk") |
| 4 | Many hosts: a successful interactive sign-in (login, logon, sign_in, console_login, ssh_login...) that names a device, by a person-type actor, counted as distinct devices in a rolling window. Default 5 devices in 24 hours, read over the last 30 days; all three are settings. The threshold is inclusive | The plan's example is 6 hosts in a day; 5 keeps a margin for a person with a laptop, a phone, a desktop and a jump host |
| 5 | The window is rolling (a sliding window over the sign-ins), not a calendar day; exactly one window apart still counts together | Six devices across midnight is still six in a day |
| 6 | Machines and AI agents are never judged (even with a generic name); the API reports `applicable: false` | Fan-out is their normal behaviour (T03) |
| 7 | Unknown is never read as bad or good. With no sign-in events there is no host finding, and the report says `host_data: false`. The summary shows `host_data_percent` so a short list from thin data is not mistaken for a clean estate | Rule carried from IDN-03 onward |
| 8 | An event is matched to an identity by login (`actor_id` = `external_id`) only when exactly one identity holds that login. Otherwise the identity is not judged on devices (`host_data_ambiguous: true`) | With the same login in two sources, guessing could blame the wrong account |
| 9 | Severity: high for a privileged identity, medium otherwise, low for a disabled one. Privilege evidence is the shared one (IDN-03 to IDN-06) | Consistent with the other checks |
| 10 | A break-glass account (the existing allowlist) is expected to have a generic name and is not flagged for it | It exists to be used by anyone in an emergency; it can still be flagged for many hosts |
| 11 | To keep it cheap, the scan first asks the database which actors have enough distinct devices over the whole look-back (necessary for any shorter window), and reads sign-ins only for those | Avoids loading every event |
| 12 | Three read endpoints with `identities.read`: `/identities/shared-accounts`, `/identities/shared-summary`, `/identities/{id}/shared`; the fixed paths are mounted before the identity routes. Organization scoping applies automatically; a foreign identity is a 404 | Same as the other identity reports |

## Known limits

- Only the synthetic generator and future event importers (TEL-01) put events in the table; until real sign-in data is imported, the many-hosts rule is dormant and the report says so.
- Ambiguous logins (same login in two sources) are not judged on devices.
- The generic-word list is English and built in; other words need `TRUSTGRID_GENERIC_NAMES`.
- Sharing by people on the same device (kiosk, terminal server) is not detected.
- Scan time grows with identities and events: about 5 s at 20,000 identities and 200,000 events, about 26 s at 100,000 and 1,000,000 in a worst-case test where most people used 5 or more devices over 30 days (run while CI was also running). Background jobs (D-S1-01) would help.
