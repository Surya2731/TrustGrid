# ADR 0034: Temporary access, second-channel checks and what to fix first (IDN-14, RSP-07, RSP-08)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Temporary access needs a reason and an end, and somebody else must approve it. Taking back your own request is allowed | |
| 2 | Access ends by itself, at start and at least every 30 seconds, on a thread of its own: also when collectors are switched off or slow | Standing access is what the feature removes |
| 3 | A password or MFA reset needs a check through another channel than the request came in by. It works once, for one account and one action, for 60 minutes | The report's help-desk attacks |
| 4 | A reset is refused in `dry_run` mode and on protected accounts, and the check is then not used up | |
| 5 | The evidence is what was checked, never a secret; text that looks like a secret is refused | |
| 6 | What to fix first: exploited in the wild, open to the internet, how many can reach it, minus what already protects it, each with its points | An order without reasons is not followed |

## Known limits

- A call back to a number the caller gave looks the same as one to the phone on file. Only the person who calls can know.
- The requester and the person who gets the access cannot approve it. An account that TRUSTGRID cannot link to the approver is not recognised as theirs.
- A plain word given as a password is not recognised as a secret.
