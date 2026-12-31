# ADR 0028: Alerts, incidents and time to exfiltration (TEL-04, TEL-06 to TEL-09, RSP-05, RSP-06, UI-06, UI-07)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Alerts are stored and worked out from the events, never added to. The same events give the same alerts in whatever order they arrive | Logs come late |
| 2 | The same rule and entity again within 10 minutes is one alert | |
| 3 | Alerts that share a person, device, address or session within 120 minutes are one incident. Values that mean nothing do not join: shared logins, assumed roles, built-in system accounts | Otherwise strangers end up in one incident |
| 4 | `CORP\ann`, `ann` and `ann@corp.example` are one person, unless two domains use the name | |
| 5 | An incident has the highest severity of its alerts, one step more when it covers several surfaces. One high or critical alert opens one by itself | |
| 6 | Priority is 0 to 100 and always the sum of the reasons shown | People can check it |
| 7 | Rules run without the write lock; only storing takes it | People can work meanwhile |
| 8 | New activity after containment reopens the investigation. A closed incident is never changed: late logs become a new alert that names it | |
| 9 | Allowed moves: open, investigating, contained, closed; back to investigating from contained or closed; straight to closed for a false positive | |
| 10 | MTTD counts from the first moment that was not normal, not from an owner's own earlier sign-in. MTTR counts from the first alert to contained | Nobody can detect what is normal |
| 11 | Time to exfiltration is measured against 72 minutes. No theft seen, and a theft with nothing seen before it, are both told apart from "0 minutes" | A number that nobody measured misleads |
| 12 | DR-029: identity, endpoint and cloud or SaaS in one incident, and data out within 72 minutes. It is taken back if late logs make it untrue and nobody judged it | |
| 13 | A surface without logs is shown as a blind spot, never as "nothing happened" | |
| 14 | Customers' administrators see "Platform team" and not the email addresses of staff | |

## Known limits

- Email and browser are always blind spots: no kind of log covers them yet.
- A purge does not erase people's own words in incidents that the source had no part in.
- What detection has already seen is kept in memory; after a restart it looks once more, which changes nothing.
