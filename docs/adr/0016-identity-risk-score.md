# ADR 0016: Identity risk score (IDN-11)

Status: accepted, 2026-11-23

## Context

IDN-03 to IDN-08 each judge one thing (stale accounts, excess permissions, standing administrator roles, old keys, weak MFA, shared accounts). An analyst needs one ordered list and one number for the organization, and needs to see why. The score must never be a black box: every point has to trace to a finding a person can read.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | The score is judged on request and never stored | Same design as the checks: a changed setting or a new import shows at once and nothing goes stale |
| 2 | It is built only from the findings of the six checks, by asking them (`identity/risk_service.py`). It adds no judgement of its own | The score cannot disagree with the finding lists. A test compares every demo identity's score in the list, the ranking and its own report: 255 of 255 agree |
| 3 | Each check has a weight: the share of risk, in percent, that one high finding is worth. Defaults: MFA 30, administrator roles 30, credentials 20, permissions 20, stale 15, shared 15. A medium finding is worth 0.6 of it, low 0.3, info 0.1. "Critical" from the permissions check counts as high | A missing second factor or a standing administrator role matters most; a stale account least |
| 4 | Findings of one check count once, at their worst; the number of findings is shown | Ten old keys are not ten times the risk of one, and one account cannot reach 100 by owning many small problems |
| 5 | The checks combine as independent risks: score = 100 x (1 - product of (1 - share)) | It cannot pass 100, a new finding never lowers it, and two serious findings read worse than either alone. The checks run in a fixed order so the same input always gives the same number |
| 6 | The explanation is one line per check: the worst finding in the check's own words, its weight, the points it explains (the score split in proportion to the shares) and the number of findings. Biggest first | The first line is the first thing to fix |
| 7 | Unknown is never read as bad or good. A check with no data adds nothing and the report lists it in `no_data`. MFA is not applicable to machines and AI agents and is not listed as missing | A score that punishes missing data would reward hiding it |
| 8 | Levels: 0 none, 1 to 24 low, 25 to 49 medium, 50 to 69 high, 70 and above critical | Five serious findings together (an administrator with no MFA, an old key, a wildcard permission and many devices) score 73 and must read as critical. A critical line of 75 could be reached only by failing all six checks at once |
| 9 | Weights come from `TRUSTGRID_RISK_WEIGHTS` (`mfa=40,stale=10`). A weight of 0 switches a check off. A mistyped name, a number outside 0 to 100 or a repeat stops the app at start | A typo would otherwise change every score quietly |
| 10 | The organization score is the mean of all identities' scores, with the count at each level and the share at medium or worse. An empty estate has no score, not a perfect one | One number for a dashboard, and the distribution so the mean does not hide the worst accounts |
| 11 | Three read endpoints (`identities.read`): `/identities/{id}/risk`, `/identities/risk` (ranking, score above zero), `/identities/risk-summary`. The fixed paths are mounted before the identity routes | Same pattern as IDN-08 |
| 12 | The identity list carries `risk_score` and `risk_level`, and takes `sort=risk`. The web app opens on it | The explorer can finally order the whole list by risk instead of one page |
| 13 | Two ways to read the same data: a page reads each identity's rows; the ranking, the summary and `sort=risk` read every row once. Both call the same judgement | A page of 50 stays fast, and the whole-estate views are not 50,000 queries |
| 14 | The demo has an account that every check finds something on (Viktor Hale, critical) | The top of the scale shows in the demo |

## Known limits

- Scoring the whole estate is linear. Measured on a throwaway database: 20,000 identities with 50,000 roles, 50,000 keys, 170,000 permissions and 22,000 MFA rows took 11.7 s; a page of 50 took 0.4 s. At 100,000 identities expect about a minute for the overview, the ranking and `sort=risk`. There is no cache on purpose (a cache would break decision 1). Stored scores, which also give a trend, are the next step if this matters.
- The weights and levels are a reasoned starting point, not calibrated on real incidents. They are visible and changeable.
- There is no score history, so no trend yet.
- The mean can look low on a large estate with a few terrible accounts. The level counts and the ranking show them.
- The shared-account check has data only where sign-in events exist (TEL-01 and the demo).
