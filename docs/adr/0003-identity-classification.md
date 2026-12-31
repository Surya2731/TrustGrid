# ADR 0003: How identities are classified (IDN-02)

Status: accepted, 2026-11-17

## Context

IDN-01 stores accounts from several systems. Most exports do not say whether an account is a person, a service, an AI agent or an unmanaged account (shadow), and that is the question problem P4 depends on. The answer has to be explainable: a reviewer must be able to see why, and disagree with evidence.

## Decisions

| Decision | Why |
|---|---|
| Plain rules, not a model. Each result has a rule id, a one-sentence reason and a confidence (high, medium, low). | A person can check a rule. A score cannot be argued with. |
| A class the source system states (Entra user or application, or a `identity_class` column) is kept as stated and marked `class_source = source`. The rules only decide the rest (`class_source = rule`). | The source knows more than a name pattern does. |
| Precedence: AI agent, then machine, then shadow, then human. The first match wins. If a machine or AI account is also outside the sanctioned sources, the reason says so. | The data model allows one class. Specific evidence beats the generic "unmanaged" label, and the extra finding is not lost. |
| When there is not enough evidence the answer is unclassified (`none.insufficient_evidence`, low confidence), never a default of human. | A silent default hides service accounts as people, which is the failure this feature exists to prevent. The spec says "classify each identity"; this is a deliberate exception, shown as "needs review". |
| Name markers (svc, job, bot ...) are trusted only in identifier-like strings (no spaces), plus a short list of service words in display names (server, scanner, service). Reasons quote the marker, never the account name. | A person called "Sa Lee" or "Robert Botha" is not a machine. Fewer personal values stored in a derived field. |
| A display name with an all-capitals word (`SQL`, `CI`) is not a person. `Last, First`, `(Contractor)` and `Q.` are accepted. | Found by the hand-labelled comparison: service accounts with two-word display names were being called human. |
| High confidence for human needs a person-like name plus a title, manager, employee ID or given name. A department alone gives medium. | Service accounts carry a department too. |
| Shadow needs `TRUSTGRID_SANCTIONED_SOURCES`. An account in another source, with no whole-value match (login, name or email) in a sanctioned source, is shadow. With no list set the rule is off. | The product cannot know which systems the owner trusts. Fuzzy matching is cross-directory correlation (IDN-09), not this feature. |
| Without a sanctioned list, imports classify only the rows they create or change, in memory. With a list, an import re-decides every non-stated row afterwards. `POST /identities/classify` does the same on request. | A class depends on the row alone unless shadow is in play; shadow depends on other rows, so order of imports must not matter. |
| Reclassification does not change `updated_at`. | A derived label is not a change to the record. |

## Measured

- 30 hand-labelled records (written before running): 20 agree at first; after fixes 27 agree, 1 confident disagreement (`Agent Smith`, a person whose login contains the word agent), 2 unclassified. See `docs/reports/manual-test-S1-IDN-02-2026-11-17.md`.
- Generated data with its labels hidden: no confident wrong answer, at least 90% agree.
- Cost: about 18 microseconds per row. A 200,000-row import went from about 21 s to about 35 s; a re-import with no changes costs nothing extra.

## Known limits

- Names are English-shaped. Other naming conventions (for example surname in capitals) stay unclassified.
- `agent`, `bot` and `job` can be part of a person's login; the reason shows the marker, and confidence is medium.
- Two-word display names of services with no service word and an unremarkable login stay unclassified or, with a department only, medium-confidence human.
- AI agents are only found by marker (type attribute, owner, name). An AI agent with an ordinary name is missed.
- Classification state of rows stored before IDN-02 is filled by the first `POST /identities/classify`.
