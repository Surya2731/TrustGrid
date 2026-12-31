# ADR 0020: Cross-directory identity correlation (IDN-09)

Status: accepted, 2026-12-25

## Context

One person has an AD account, an IdP account and SaaS accounts. Seen separately, each looks smaller than the person: a leaver is disabled in one place only, an admin in one place is a user in another. Wrongly merging two people is worse than missing a link, because it attributes one person's access to another.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | People are worked out on each request from the accounts; nothing but the analyst's decisions is stored (`correlation_decisions`, migration 0020) | The answer is never out of date and cannot be corrupted |
| 2 | Accounts link when an email (the login, or an email-like attribute) is the same after trimming and lower-casing, in different sources. Two accounts in one source with one email are not a cross-directory link | An email is a fact; a shared mailbox inside one system is not another system |
| 3 | A name that is only similar makes a candidate with a confidence, never a link. A different department lowers it; the same name in one directory is not proposed at all. Below `correlation_candidate_threshold` nothing is shown | Candidates are for an analyst to confirm |
| 4 | Machines, AI agents and shadow accounts are never correlated; organizations are never correlated with each other | They are not people, and tenants must stay apart |
| 5 | An analyst's decision (`linked` or `unlinked`) stores the pair in a fixed order and wins over the computation every time; an unlink holds even through a third account that would link the two | "Not the same person" must stay said |
| 6 | The answer does not depend on the order of the input; every account is in exactly one person; a person enabled in one place and off in another is marked `mixed_status` | Same data, same answer |
| 7 | Endpoints: `GET /identities/correlation`, `/correlation-candidates`, `/correlation-summary`; `POST` and `DELETE /identities/correlation-decisions` (analyst; recorded in the audit log) | |

## Known limits

- Names are compared as words with accents and trailing digits removed; transliteration between scripts is not handled.
- Phone numbers, employee ids and device ownership are not used as keys.
- The whole estate is read on each request.
