# ADR 0037: Settings in the app, the guided demo and hardening (UI-12, UI-14, PLT-05, PLT-06)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Only a short list of settings can be changed in the app. Secrets, outside calls, the action mode and live actions stay in the environment | Somebody who takes over an administrator's session must not be able to switch on real containment |
| 2 | A change is in force at once, is stored and is audited. The value from the environment is the default to go back to | |
| 3 | Accounts that the environment protects cannot be taken off the list in the app | |
| 4 | While the stored list of protected accounts cannot be read, no playbook runs | Without it nobody knows whom to leave alone |
| 5 | The guided demo plays in an organization of its own with a fixed id. A start is refused in real-data mode; a reset is refused only when that organization holds something the demo did not make. Checks through a second channel recorded there count as part of the demo | Made-up data must never end up among real data |
| 6 | A reset removes all of it or nothing; the audit log keeps its record. One start or reset runs at a time, and a second is refused at once | Waiting requests once held every database connection and stopped the server for 30 seconds |
| 7 | The demo's organization does not count when the server decides whether a change needs to name one | Loading the demo must not break an import that worked before |
| 8 | Requests are limited per network address, sign-ins much more strictly. The address is the one the server sees; `X-Forwarded-For` is not believed | Anybody can write that header |
| 9 | Every answer has strict security headers, errors included | |
| 10 | A request is at most 1 MB. The routes for files read in pieces and have a limit of their own (25 MB) | A body is read before anybody is asked who they are, so a stranger could fill the memory |
| 11 | The zip and the secret scan use one check. A finding stops the zip and names the file and the kind, never the value | |

## Known limits

- Requests are counted in the memory of the one server process. Behind a proxy that the server is not told about, all users share one limit.
- The secret scan looks for known forms and for values that look random. It misses passwords made of words, and some random ones.
- A scenario that is already loaded is not played again until the demo is reset.
