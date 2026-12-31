# ADR 0023: Normalization pipeline and quarantine (TEL-02)

Status: accepted, 2026-12-25

## Context

Parsers (TEL-01) read each vendor's format into plain records. The pipeline turns them into the one event schema. Bad data is certain; losing it silently, or letting it into the timeline, are both wrong.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | `POST /events/ingest?parser=&source_id=` takes a file (size and record limits, `ingest_max_records`), runs one parser and the normalizer, and returns a report: received, accepted, duplicates, quarantined, and up to 100 errors | One call, one honest report |
| 2 | A record becomes an event or a `quarantined_events` row (migration 0022) with a reason (`not_json`, `bad_timestamp`, `missing_actor`, `timestamp_in_future` and others), the field, the line and the record | Nothing is dropped without a trace |
| 3 | Times become UTC. A time with no zone is read in the zone named in the request and the event says so; more than a day in the future, or before 2000, is rejected | A wrong clock must not put an event in the wrong place on a timeline |
| 4 | Every sign-in action (Okta `user.session.start`, Entra `sign_in`, AWS `ConsoleLogin`, and so on) becomes `login`; the vendor's name is kept in `attributes.source_action` | Rules written once work on every source |
| 5 | The event id is derived from the organization, source, parser, action, target and the raw record, so sending a file twice adds nothing | Safe to retry |
| 6 | Raw records over 16 KB are dropped and flagged `raw_dropped`; the quarantine holds at most `quarantine_max_rows` (50,000) and counts the overflow | Bounded storage |
| 7 | Purging a source removes its events and quarantine rows. Permissions: `events.read` (admin, analyst, auditor), `events.write` (admin, analyst); the route is audited as `events.ingested` | |
| 8 | Throughput floor of 5,000 events/s (from parsed records) is tested by `make perf`, apart from `make coverage`, because coverage tracing slows Python by about a third | A floor measured under tracing fails fast code |

## Known limits

- Measured on a development machine: about 6,200 events/s from parsed records and 4,800/s from the file.
- The whole upload is held in memory (up to the size limit).
