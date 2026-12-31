# Manual test report: IDN-02 identity classification (2026-11-17)

Build: `make ci` green (732 tests, 98.7% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database.

## 1. Hand-labelled comparison (MT-S1-11, 30 records)

I wrote the expected answers first (`labels` in the scratchpad), including awkward real-world shapes, then imported the file as an Active Directory export and compared.

| | First run | After fixes |
|---|---|---|
| Agree with the hand label | 20 of 30 | 27 of 30 |
| Confident wrong answer | 6 | 1 |
| Left unclassified where a person would have answered | 4 | 2 |

What the first run got wrong, and the fix:

| Record | Problem | Fix |
|---|---|---|
| `SQL Server Agent`, `Nessus Scanner` (service accounts) | Called human. Two with high confidence, because a Department attribute raised confidence | Display-name service words (server, scanner, service ...); high confidence now needs a title, manager, employee ID or given name, not a department |
| `Jenkins CI` | Called human | An all-capitals word (`SQL`, `CI`) is an acronym, so the name is not a person. Now unclassified (no machine evidence either) |
| `backup$` | Called human | A login ending in `$` is the AD marker for computer and managed service accounts: machine, high |
| `Sa Lee` (login `sa.lee`) | Called machine | A prefix marker like `sa` or `ci` needs a dash or underscore, not a dot (first.last is a person's login) |
| `Smith, John`, `O'Brien, Patrick`, `John Lee (Contractor)` | Unclassified | `Last, First` and a trailing note are accepted |

Still open from this run:
- `Agent Smith` (login `agent-smith`) is called machine, medium confidence, because `agent` is a service marker. Accepted: a deliberately adversarial row, and the reason shows the marker.
- `Adm - John Smith` stays unclassified. Guessing at prefixes is not safe.
- `Jenkins CI` stays unclassified.

## 2. Other checks

| Check | Result |
|---|---|
| Rules against generated data with labels hidden | No confident wrong answer; at least 90% agree. Before adding `agent` as a service word the machine rate was only 50%, since `monitoring-agent` was missed |
| Shadow with a sanctioned list, import order cloud then AD, and AD then cloud | Same result both ways (tests/unit/test_idn_02_service.py) |
| Stated classes (Entra) and a generic file's `identity_class` column | Kept, marked `source`; an empty cell takes a stated class back and the rules decide again |
| Re-import of the same file | All rows unchanged; classes untouched |
| 200,000-row import, AD format | About 35 s, against about 21 s without classification (about 18 microseconds per row for the rules, plus extra columns written). A re-import with no changes: 14 s, no extra cost. A full `POST /identities/classify`: about 10 s, mostly reading rows |
| Peak memory on that import | About 800 MB (was about 1 GB before in-line classification replaced a second pass) |

## 3. Findings

| ID | Finding | Status |
|---|---|---|
| F1 | A regression found by an older test: the generic CSV layout has an empty `identity_class` column, and treating an empty cell as "take back the stated class" wiped the classifier's result on every re-import, so re-imports reported "updated" | Fixed: an empty cell only takes back a class the source stated; tested |
| F2 | The 6 confident wrong answers and 4 misses above | Fixed except the 3 listed as open |
| F3 | Classification adds about 14 s to a 200,000-row import | Reduced from a second full pass to in-line classification of changed rows only; remaining cost recorded under D-S1-01 (imports should become background jobs before UI-10) |
| F4 | bandit B105 on a rule named `human.console_password` (false positive: the word password) | Rule renamed `human.console_login` |
| F5 | IDN-01's class-filter test assumed nothing is classified automatically | Test updated to the new counts (4 human, 3 machine, 1 unclassified) |
| F6 | A test of mine could not see the fixture because it sat in the wrong folder; moved to tests/unit | Fixed |

## 4. Not done / carried forward

- MT-S1-11 on 100 real records, and MT-S1-11c (reading reasons in the UI), need the owner and UI-03.
- AI agents are only found by a marker (type attribute, owner, name). An AI agent with an ordinary name is missed.
- Names are English-shaped; other conventions stay unclassified rather than guessed.
- Rows stored before IDN-02 (class unknown, not stated) are classified by the first `POST /identities/classify`.
- Fuzzy matching of one person across directories is IDN-09, not done here.
- D-S1-01, D-S1-02 and W3 to W8 are unchanged.
