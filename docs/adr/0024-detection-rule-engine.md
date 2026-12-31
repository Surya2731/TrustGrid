# ADR 0024: The detection rule engine (TEL-05)

Status: accepted, 2026-12-25

## Context

Detections have to be readable by the people who rely on them, changeable without a release, and honest about what they did not see. They run over normalized events from every source.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Rules are YAML files of three types: threshold (count, or count of distinct values, in a window), sequence (2 to 6 steps in order inside a window, with `same`, `different`, `count` and a per-step key), and baseline (a bucket count far above that entity's own earlier buckets). The format is in PROJECT.md section 14 | Covers the 10 rules that can be built on today's data |
| 2 | Loading is strict: unknown settings are errors, anchors and aliases and files over 64 KB are refused, every problem is returned with its YAML line | A typo must not silently disable a detection |
| 3 | Unknown is never read as bad or good: an event without the grouping value is skipped, a negative condition never matches a missing value, a "different" constraint never matches an unknown value, a baseline never judges an entity with too little history | A guess would raise false alerts |
| 4 | One alert per episode (a gap longer than the window ends it), listing at most 25 events and the count; the result does not depend on the order events arrive in | Analysts get one alert, not a flood |
| 5 | Alerts are computed when asked (`GET /rules/{id}/alerts`, default the last 7 days, at most 90) and not stored; events are grouped by organization first, so two organizations never add up | A changed rule is live on the next look; tenants stay apart |
| 6 | Files live in `detect/builtin` and an optional folder of your own (`rules_dir`, default `<data_dir>/rules`); a file of your own with the same id replaces the built-in. Each call checks file times and sizes and re-reads only what changed; a file that breaks keeps its last good version and is listed with its line | Hot reload without a restart or a surprise outage |
| 7 | An admin can turn a rule off or tune `threshold`, `window`, `sigma`, `min_count`, `history`, `bucket` (`PATCH /rules/{id}`, checked by the same rules as a file, recorded in the audit log as `rule.updated` with before and after). Stored in `rule_settings` (migration 0023), globally; the file is never edited. A saved change that no longer fits the file is ignored and reported | Tuning without losing the original |
| 8 | Permissions: `rules.read` (admin, analyst, viewer, auditor), `rules.manage` (admin); `POST /rules/validate` stores nothing and is on the not-audited list with that reason | |
| 9 | Shipped: DR-001, 002, 003, 007 (and 007B, spraying), 009, 011, 013, 016, 017, 028. Not shipped for want of data: DR-004, 005, 006, 008, 010, 012 | |

## Known limits

- Rules run over events already held; there is no streaming or scheduled run, and no stored alert (TEL-09 adds deduplication and state).
- Impossible travel compares countries, not distance, so a VPN exit in another country also fires it.
- A run reads at most `detect_max_events` (500,000, newest kept) and says when it left older ones out.
- There is no screen for rules yet.
