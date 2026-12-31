# ADR 0031: Attack scenarios, replay and scoring (PLT-04)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Twelve scenarios, written as code. Eleven are attacks; SC-12 is a normal week full of honest look-alikes | A rule that fires on everything must not look good |
| 2 | A replay runs in memory and stores nothing. Playing a scenario puts it into one organization, as synthetic data | People can try the first without a second thought |
| 3 | A replay uses the same parsers, engine, lists and correlation as the product | A separate simulation would prove nothing |
| 4 | The score: recall over the expected rules, precision over high and critical alerts. An expected rule that fired only on ordinary events counts as missed | |
| 5 | A committed baseline. A lost rule or a new alert on SC-12 fails the build | |
| 6 | Playing a scenario twice adds nothing | |
| 7 | SC-04 happens in one night, so it forms one incident with the 120-minute window | Phases hours apart are rightly separate incidents (TEL-04-T02) |

## Known limits

- **The scores are optimistic.** Scenarios and rules were written from the same list of events. The table guards against breakage; it does not measure detection of real attacks.
- SC-05 has one accepted false alarm: DR-023 on an honest install of `sharp`.
- SC-06 stays two incidents, because no log ties the registered person to the laptop's login.
- No rule notices the first sign-in in SC-09 and SC-11, so their time to exfiltration is a little short.
