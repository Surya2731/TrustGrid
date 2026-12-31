# Resume bullets

Each line is backed by code, tests or a decision record in this project; the last column says where. Use two or three. Change "Built" to what you did yourself, and be ready to show the evidence.

Do not add customers, production use, certifications or "detects X% of attacks": none of them is true.

## Short

> Built TRUSTGRID, a security analytics demo (Python, FastAPI, React, TypeScript) that finds excess trust in accounts, integrations and software suppliers, groups related alerts into incidents and runs approved containment playbooks against simulated systems. Developed test-first, on synthetic data.

## By topic

| Bullet | Evidence |
|---|---|
| Turned the published findings of an incident response report into 17 problem statements, each traced to features and acceptance tests | [Problems](../PROJECT.md#2-the-problems-we-are-solving) |
| Designed a detection engine with rules as YAML files (thresholds, sequences and baselines) and scored it against 12 scripted scenarios, including a benign week that must stay quiet | [ADR 0024](../adr/0024-detection-rule-engine.md), [ADR 0031](../adr/0031-attack-scenarios-and-scoring.md) |
| Built correlation that joins alerts sharing a person, device, address or session into one incident and gives the same result in whatever order late logs arrive | [ADR 0028](../adr/0028-alerts-incidents-and-time-to-exfiltration.md) |
| Built containment playbooks with a dry run, human approval, protected accounts, limits on size and rate, and undo | [ADR 0033](../adr/0033-playbooks-guardrails-and-undo.md) |
| Separated organizations at the database session, with a test that inspects the SQL of the read routes for a missing filter | [ADR 0010](../adr/0010-organizations-and-tenant-scoping.md) |
| Built a hash-checked, append-only audit log; the app refuses to start if a route that changes data is not on the audit list | [ADR 0019](../adr/0019-immutable-audit-log.md) |
| Modelled privilege escalation as a graph and explained the shortest path from any account to administrator | [ADR 0018](../adr/0018-privilege-escalation-paths.md) |
| Kept sign-in tokens out of reach of page scripts, with rotating refresh tokens and reuse detection | [ADR 0014](../adr/0014-web-app-and-session-handling.md) |
| Enforced one gate for every change: types, style, code scan, browser tests, and coverage of at least 85% for the backend and 80% for the web app | [Quality gates](../PROJECT.md#10-tdd-workflow-and-quality-gates) |

## Before you use a number

Take it from the day you use it, and say what it counts. Features and tests: the [tracker](../TRUSTGRID-Feature-and-Test-Plan.xlsx). Coverage: the last lines of `make coverage` and `make fe-test`. A detection score always goes with the words "on scripted scenarios written with the rules".
