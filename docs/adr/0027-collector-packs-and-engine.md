# ADR 0027: Collector packs, the collector engine and source health (TEL-12, TEL-15, TEL-16, TEL-17, UI-18)

Status: accepted, 2026-12-25

## Context

Logs came in only when someone called the ingest endpoint. Nothing collected them on a schedule, and nothing noticed when a source stopped.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | A pack is a folder (`pack.yaml` and a sample log), checked when the app starts: export steps, parser, schedule, and for an API the read-only scopes and hosts. It holds no code | A new pack is data to review, not a program to trust |
| 2 | Nine packs ship. Okta, Entra sign-ins, Entra audit and GitHub take files or the vendor's API; Google Workspace, AWS CloudTrail, Sysmon, Squid and vCenter take files | One for every parser |
| 3 | Vendor calls are off unless `TRUSTGRID_ALLOW_EXTERNAL_CALLS` is on; a live collector is then `blocked`, not failing | Offline stays the default |
| 4 | https only, no redirects, only the pack's hosts, 50 MB per answer; a credential that reports a write scope is refused | A credential cannot be sent elsewhere or do more than read |
| 5 | Credentials are encrypted with the MFA key, never returned, logged or audited | |
| 6 | A run is claimed with one atomic update and a 30-minute lease | Two workers never run one collector, and a crash frees it |
| 7 | Events and the checkpoint are saved in one transaction; API pulls overlap a little and duplicates are dropped | A crash loses nothing and repeats nothing |
| 8 | After failures the wait doubles, up to 6 hours; a wait the vendor asks for is obeyed | |
| 9 | Raw files are deleted 7 days after they were read, and with their collector or a purge of its source | They are personal data |
| 10 | Health is worked out on request: silent (a source busy most days, nothing for 24 hours or the pack's limit), late (over 4 hours), failing, blocked, paused, waiting, unknown, healthy | Too little history is unknown, not healthy |
| 11 | Platform and enterprise administrators configure collectors; analysts may also run them and upload files; viewers and auditors look; customers have no access | |
| 12 | The scheduler runs inside the API process | Nothing more to install |

## Known limits

- The API readers were tested against stand-in vendors and a local TLS server, **never a real tenant**. Not confirmed in the vendors' documentation: Okta's scope name `okta.logs.read` and its page limit, GitHub's `created:A..B` search range, and the time filter on Entra's directory audit log.
- An Okta token does not say what it may do, so a token that can write cannot be recognised; the pack asks for one made by a read-only administrator.
- A log shipper can drop files in the inbox folder or call the ingest endpoint; there is no syslog or push token.
- A record that cannot be parsed at all has no original to compare, so an overlapping pull can quarantine it again.
- Several API processes share the work safely, but each runs a scheduler.
