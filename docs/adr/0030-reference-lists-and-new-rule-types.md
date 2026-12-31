# ADR 0030: Reference lists, new kinds of rule and hostile rule files (TEL-05, TEL-10, TEL-11, TEL-13, TEL-14)

Status: accepted, 2026-12-30

## Context

Eleven rules shipped. The threat report also needs rules that compare with what an organization approves (tools, registries, domains, changes), with what is new for it, and with its own busiest hours.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Rules can use lists: some an administrator keeps (approved tools, registries, domains and changes, breached accounts), some worked out from the inventory (known integrations, accounts with old keys) | "Not approved" is a fact about an organization, not about a log line |
| 2 | An entry can hold for one host and for a period | A maintenance window must end by itself |
| 3 | New rule type `first_seen`: a value never seen before. It needs days of history and stays silent without it; the description says so | A new install would otherwise raise an alert for everything |
| 4 | A baseline can add up a number, not only count events, and needs 12 active hours of the last 72 | Records read and tokens used matter more than the number of calls |
| 5 | One file holds one pattern. A variant has its own id (DR-014B) and names the row of the detection list it belongs to | Severity and grouping differ between variants |
| 6 | An alert knows its `onset`, the first moment that is not normal, beside its first event | A baseline or an owner's own sign-in made attacks look hours longer than they were |
| 7 | Rule files are data: at most 16 KB and 20 levels deep, refused by the scanner itself; at most 50 problems are listed | 2 KB of brackets took 7 seconds of processor time |
| 8 | DR-009 leaves approved changes alone | Otherwise every planned change is an alert |
| 9 | DR-029 looks at whole incidents, so it is not a file. It is listed with the other rules and can only be on or off | See ADR 0028 |
| 10 | DR-031, many files encrypted by one process, was added to the plan. DR-031B covers file endings that are ordinary words, DR-031C the same on at least 100 files of only a few kinds, and DR-022B a tool started from a downloaded disk image | Nothing else saw encryption itself |
| 11 | A rule's window slides: it looks at any stretch of that length, not at fixed blocks | Slow prompt fatigue across two blocks stayed under the number |
| 12 | With more events than one run may read, only the kinds some rule needs are read, rare ones whole. `truncated` means that a rule missed something | On a busy estate the history was cut off without anybody being told |
| 13 | Rules about people group by account, so that `CORP\ann` and `ann@corp.example` count together | An attacker using both spellings stayed under every limit |
| 14 | Command lines are cleaned in one place before a rule looks at them (`detect/commands.py`) | Quotes, blanks and carets were enough to hide |

## Known limits

- Every rule description says what it misses. The main ones: a renamed remote-access tool, encryption that keeps the file names, prompt topics in other languages than English, and a changed address that raises DR-019 every time.
- Rules that use imported data are silent until something is imported.
- `github.com` is not a trusted domain by default, because anybody can put files there.
