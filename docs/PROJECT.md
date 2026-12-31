# TRUSTGRID: Project Specification and Developer Guide

**T**rust **R**eduction & **U**nified **S**ecurity **T**elemetry for **G**aps in **I**dentity & **D**efense

Progress: 46 of 91 features done, 289 of 433 tests green. Plan size: 30 detection rules (10 shipped), 12 scenarios, 107 API endpoints.

This file is the master written specification. The companion workbook `TRUSTGRID-Feature-and-Test-Plan.xlsx` (same folder) is the tracker: use it to update feature and test status as work progresses. IDs (FND-01, IDN-03-T02, DR-014, SC-04, P6) are identical in both files.

## Contents

1. Vision and goals
2. The problems we are solving
3. Scope, non-goals and safety rules
4. Architecture
5. Tech stack
6. Project structure
7. Development setup and commands
8. Configuration
9. Conventions
10. TDD workflow and quality gates
11. Common event schema
12. Data model
13. API reference
14. Detection rules and rule format
15. Playbook format
16. Scenarios and fixtures
17. Features and acceptance tests
18. Sprint plan
19. Decisions and open items
20. Portfolio notes

## 1. Vision and goals

TRUSTGRID is a security product that finds and reduces excessive trust in a real environment: over-permissioned identities, unmanaged integrations, trusted vendor channels and unmonitored infrastructure. It works on real exports and logs you import (plus optional live read-only connectors), puts every signal on one timeline, correlates activity across surfaces into incidents, and runs containment playbooks safely: dry-run first, approval required, protected accounts excluded. It runs entirely on your own machine.

Goals:

- Turn the findings of the Palo Alto Networks Unit 42 Global Incident Response Report 2026 into working, tested software.
- Build it test-first so every feature has a documented, repeatable proof that it works.
- Run on real exports and logs from your own environment, locally, with no data leaving the machine.
- Produce a portfolio-quality product with a real backend and frontend, clear documentation and a one-command demo.

Success measures:

- All P0 features Done and all their tests Green; P1 features as time allows.
- Scenarios SC-01 to SC-11 replay with the expected detections; the benign baseline SC-12 produces no high-severity alerts.
- `make ci` passes: lint, types, tests, coverage gates, security scans.
- A reviewer can run the demo in under five minutes.

## 2. The problems we are solving

Source: Palo Alto Networks Unit 42, *Global Incident Response Report 2026* (February 2026), based on more than 750 incident response cases in over 50 countries between October 2024 and September 2025.

| ID | Problem statement | Main pillar | Evidence in the report |
|---|---|---|---|
| P1 | Identity is the main way in, and defenders watch it least. | Identity Fabric | About 90% of cases involved identity weaknesses; 65% of initial access was identity-driven. |
| P2 | MFA and session tokens can be bypassed. | Identity Fabric | Adversary-in-the-middle phishing, token theft and illicit OAuth grants skip MFA. |
| P3 | Cloud permissions are excessive. | Identity Fabric | 99% of 680,000 cloud identities had excessive permissions. |
| P4 | Machine, AI and shadow identities are unmanaged. | Identity Fabric | Service accounts, API keys and AI agents are over-privileged, long-lived and poorly monitored. |
| P5 | Identity silos hide attacker movement. | Identity Fabric | AD, Okta and cloud IAM each hold part of the picture. |
| P6 | Defenders cannot match attack speed. | Machine-Speed Response | Fastest quarter of intrusions exfiltrated in 72 minutes (285 in 2024). |
| P7 | AI lowers the skill needed to attack. | Unified Telemetry | AI-written scripts, deepfakes, hyper-personalized lures, AI-assisted extortion. |
| P8 | AI platforms are a new attack surface. | Unified Telemetry | 'Living off the AI land': assistants misused with stolen credentials. |
| P9 | Organizations cannot see their SaaS and third-party permissions. | Trust Map | SaaS data relevant in 23% of cases; about 100 unknown integrations in one case. |
| P10 | A supplier compromise forces every customer to triage at once. | Trust Map | No inventory, no effective-permission view, trusted-channel logs look legitimate. |
| P11 | Build and dependency pipelines are exposed. | Trust Map | 60%+ of vulnerabilities in transitive libraries; install-time malicious packages; RMM tools in 39% of C2 techniques. |
| P12 | Preventable gaps enable over 90% of breaches. | Unified Telemetry | Limited visibility, inconsistent controls, excessive identity trust. |
| P13 | Telemetry is fragmented. | Unified Telemetry | 87% of investigations needed 2+ evidence sources; up to 10. |
| P14 | Intrusions span many surfaces. | Unified Telemetry | 87% span 2+ surfaces, 43% span 4+; browser in 48%. |
| P15 | Ransomware is no longer the main signal. | Unified Telemetry | Encryption in 78% of extortion cases; backups hit in 26%. |
| P16 | Fake employees and candidates bypass hiring and contractor checks. | Identity Fabric | Wagemole (20+ environments), Contagious Interview (10+). |
| P17 | Hypervisors and edge devices are rarely monitored. | Unified Telemetry | BRICKSTORM hid C2 in encrypted web sessions on virtualization platforms for a year. |

Note on the report's own figures: it says identity played a role in 'nearly 90%' of investigations, but Section 4.3 says 'over half'. Phishing and vulnerability exploitation are each 22% of initial access overall; the 33% figure sometimes quoted for phishing is all identity-related social engineering.

The four pillars answer these problems:

| Pillar | Answers |
|---|---|
| Identity Fabric | One inventory and hygiene view of human, machine, AI and shadow identities; MFA strength; privilege paths; just-in-time access (P1 to P5, P16) |
| Trust Map | Inventory and blast radius of SaaS, OAuth, vendor and dependency connections; revocation plans (P9 to P11, P17) |
| Unified Telemetry | One normalized timeline and a detection and correlation engine across surfaces (P7, P8, P12 to P15, P17) |
| Machine-Speed Response | Playbooks with approval, guardrails, rollback and metrics, against mock adapters (P6) |

## 3. Scope, non-goals and safety rules

In scope: a locally run web application and API; import of real exports and logs; optional read-only live connectors; detection rules; correlation and timeline; identity and integration risk analysis; response playbooks with mock adapters for tests and opt-in real adapters; reports; a synthetic data generator and scenario replay for tests and demos.

Non-goals:

- Not a replacement for a SIEM, EDR or identity provider; it works alongside them.
- Not a cloud service. It runs on the user's machine and sends nothing out unless a connector is explicitly enabled.
- No unattended real containment by default.
- No offensive capability. It detects and responds; it does not attack.

Safety and privacy rules (apply to every feature):

1. Real data stays local: stored in the configured data directory, excluded from any repository, never committed and never sent to external services. Outbound network calls are off by default and this is tested.
2. Test and demo data is synthetic and flagged `synthetic=true`; imported or connector data is flagged `synthetic=false`.
3. Personal data is masked in logs, and any dataset can be purged.
4. Containment defaults to `dry_run`. Real adapters are opt-in, need a prior dry-run and explicit approval, never act on protected accounts, are audited, and are reversible where possible. Tests use mock adapters.
5. Hiring and contractor risk scoring (IDN-13) never rejects anyone automatically; it lists reasons for a human to review.
6. Secrets are never stored or logged. Credentials are represented by fingerprints.
7. AI prompt monitoring (TEL-14) stores only hashes or redacted snippets.
8. Real company data should not be pasted into AI chat sessions. Development uses synthetic fixtures; run the tool on real data yourself.

## 4. Architecture

```mermaid
flowchart LR
  subgraph Inputs
    I1[Identity exports]
    I2[Integration exports]
    I3[Dependency manifests]
    I4[Real log exports: IdP, cloud, SaaS, endpoint, proxy, hypervisor, AI]
    I5[Synthetic generator for tests and demos]
    I6[Live read-only connectors, opt-in]
  end
  I1 & I2 & I3 --> IMP[Import and validation]
  I4 & I5 & I6 --> PAR[Parsers]
  PAR --> NRM[Normalizer to common event schema]
  IMP --> DB[(Database)]
  NRM --> DB
  DB --> IDN[Identity analyzers]
  DB --> TRM[Trust Map analyzers]
  DB --> RUL[Rule engine]
  RUL --> ALR[Alerts: dedupe and prioritize]
  ALR --> COR[Correlation engine]
  COR --> INC[Incidents and cases]
  INC --> PBK[Playbook engine]
  PBK --> ADP[Adapters: mock, or real when enabled]
  IDN & TRM & INC --> API[FastAPI REST API]
  API --> UI[React web app]
```

Module responsibilities (backend package `trustgrid`):

| Package | Responsibility | Main features |
|---|---|---|
| core | Config, logging, errors, security helpers, auth | FND-02, FND-04..FND-07 |
| db | SQLAlchemy models, sessions, repositories, Alembic migrations | FND-03 |
| schemas | Pydantic models including the common event schema | FND-08 |
| ingest | Importers, log parsers, normalization pipeline, quarantine | FND-09, TEL-01, TEL-02 |
| identity | Inventory, classification, hygiene checks, MFA report, graph, risk score, JIT | IDN-01..IDN-15 |
| trustmap | Integration analysis, blast radius, SBOM and package matching, revocation plans | TRM-01..TRM-12 |
| detection | Rule engine, YAML rules, MITRE mapping, alert dedupe, specialist detectors | TEL-05..TEL-14 |
| correlation | Timeline and cross-surface incident grouping | TEL-03, TEL-04, TEL-07, TEL-08 |
| response | Playbook engine, mock adapters, approval and guardrails, rollback, cases, metrics | RSP-01..RSP-09 |
| collect | Collector packs, engine, scheduler, vendor API reader, source health | TEL-12, TEL-15..TEL-17 |
| datagen | Seeded synthetic data and scenario generator | FND-10 |
| reporting | Markdown and PDF reports | RSP-09, TRM-10 |
| api | FastAPI routers only; no business logic | PLT-01 |

Dependency rule: `identity`, `trustmap`, `detection`, `correlation` and `response` depend on `core`, `db` and `schemas`, never directly on each other. They communicate through stored data (alerts, incidents, findings) or through small interfaces defined in `schemas`.

## 5. Tech stack

Decided by the project owner. Versions are not pinned in this document: use the latest stable release at setup time and pin it in lockfiles.

| Area | Decision | Status | Purpose | Alternatives considered | Quality / test tool | Notes |
|---|---|---|---|---|---|---|
| Backend language | Python 3.12 | Decided | All backend logic: ingestion, detection, analysis, response | Python 3.9 (system), Go, Node | pytest | System Python is 3.9 (end of life). Install 3.12 inside the TrustGrid folder; do not touch system Python. |
| API framework | FastAPI | Decided | REST API with generated OpenAPI docs | Flask, Django REST | httpx + pytest | Typed request/response models; auto docs at /docs. |
| Validation & schemas | Pydantic v2 + pydantic-settings | Decided | Event schema, API models, rule and playbook models, typed config | dataclasses, marshmallow | pytest, hypothesis | One model definition shared by API and tests. |
| ORM | SQLAlchemy 2.x | Decided | Database access and repositories | SQLModel, raw SQL | pytest | Repository pattern keeps SQL out of business logic. |
| Migrations | Alembic | Decided | Versioned schema changes | none | pytest | Migration up/down tested (FND-03). |
| Main database | PostgreSQL | Changed | Storage for identities, events, alerts, incidents | MySQL, MongoDB | pytest | FND-28, Phase 1. Now: SQLite. Why: many writers at once; row-level security between customers (FND-20). To port: audit triggers, real-data mode, single-writer lock; run the tests on both. |
| Auth & passwords | PyJWT + argon2-cffi | Decided | Access/refresh tokens and password hashing | passlib, sessions | security tests | Short-lived tokens (15 min), lockout after repeated failures. |
| Rate limiting | slowapi | Decided | Protect login and import endpoints | custom middleware | security tests | Covers PLT-05. |
| Graph analysis | networkx | Decided | Privilege paths and blast radius | Neo4j | pytest, hypothesis | No extra server needed at this scale. |
| YAML handling | PyYAML (safe_load only) validated by Pydantic | Decided | Detection rules and playbooks as code | JSON, Sigma format | pytest golden files | Never use yaml.load on untrusted input. |
| Logging | structlog (JSON) with request IDs | Decided | Structured logs and correlation IDs | stdlib logging | pytest caplog | Covers FND-07. |
| Reporting | Jinja2 + Markdown; reportlab for PDF | Decided | Incident reports and runbook export | WeasyPrint | pytest | reportlab is pure Python, so no system libraries needed. |
| Test data | Faker + custom seeded generator (random.Random(seed)) | Decided | Deterministic synthetic identities, logs and scenarios for tests and demos | real data in committed tests | pytest | Covers FND-10; same seed gives identical output. |
| Time handling | zoneinfo + python-dateutil; freezegun in tests | Decided | UTC normalization and time-window tests | pendulum | pytest | All stored timestamps are UTC ISO-8601. |
| Backend testing | pytest, pytest-cov, hypothesis, schemathesis, freezegun, httpx | Decided | Unit, integration, property, contract and API tests | unittest | - | Coverage gate 85% (100% for detection and guardrail code). |
| Backend quality | ruff (lint + format), mypy, bandit, pip-audit | Decided | Style, types and security checks | flake8, black, pylint | make ci | mypy strict on core and detection packages. |
| Frontend runtime | Node.js 20 LTS (or newer LTS) | Decided | Build and test tooling for the UI | Node 16 (system) | - | System Node is 16, too old for current Vite, Vitest and Playwright. Install locally inside the TrustGrid folder. |
| Frontend framework | React + TypeScript (strict) + Vite | Decided | Single-page application | Vue, Svelte | Vitest | Version: latest stable at setup time, pinned in package-lock.json. |
| Routing & server state | React Router + TanStack Query | Decided | Navigation, caching, loading and error states | SWR, RTK Query | Vitest + MSW |  |
| Styling & components | Tailwind CSS + shadcn/ui (Radix primitives) | Decided | Clean, accessible UI components | MUI, Chakra | axe-core | Dark and light theme (UI-13). |
| Graphs & charts | Cytoscape.js (graphs), Recharts (charts) | Decided | Privilege path graph, trust map, KPI charts | D3, React Flow | Playwright | Cytoscape handles larger graphs than most React graph libraries. |
| Forms & validation | React Hook Form + Zod | Decided | Settings and import forms | Formik | Vitest |  |
| Frontend testing | Vitest, React Testing Library, MSW, Playwright, axe-core | Decided | Unit, component, E2E and accessibility tests | Jest, Cypress | - | Coverage gate 80%. |
| Frontend quality | TypeScript strict, ESLint, Prettier, npm audit | Decided | Style, types, dependency checks | Biome | make ci |  |
| Task runner | Makefile (GNU Make 4.3 present) | Decided | One-line commands: setup, test, lint, ci, run, seed | npm scripts only, just | - | Same command locally and in any future CI. |
| CI | Remote pipeline that runs make ci on every push; make ci locally before it | Changed | Runs lint, type-check, tests, coverage and scans | Local only | make ci | PLT-13, Phase 1. Now: local only. Provider to be chosen by the owner. |
| Version control | Git, with a private remote | Changed | Undo history and one commit per feature | None | - | PLT-13, Phase 1. Now: no repository. Containers, releases and a second developer depend on it. |
| Deployment (containers) | Docker | Changed | Repeatable releases | - | compose smoke test | PLT-11, Phase 1. Now: runs on one machine. |
| Docs | Markdown, Mermaid diagrams, ADRs in docs/adr | Decided | Specification, decisions and demo notes | Docusaurus, MkDocs | link check | PROJECT.md is the master spec. |
| Version policy | Latest stable at setup time; pin exact versions | Decided | Reproducible builds | floating versions | lockfiles | Record versions in uv.lock / pyproject.toml and package-lock.json. Do not copy version numbers from this sheet. |
| Background work | Separate worker processes | Changed | A heavy import can't slow the API | - | - | PLT-09, Phase 1. Now: collectors run inside the API process. |
| Findings and risk scores | Calculated by workers and stored | Changed | Stays fast for large customers | - | - | PLT-10, Phase 1. Now: calculated on each request. |
| Sign-in | Add SSO (OIDC/SAML) and SCIM | Changed | Most enterprise buyers ask for it | - | - | FND-16, FND-22, FND-23, Phase 2. Now: password, MFA and optional OpenID Connect (FND-16). SAML and SCIM: not built. |
| Secrets | Keys in Vault or a cloud KMS | Changed | Safer key storage and rotation | - | - | FND-21, Phase 2. Now: encrypted in the database. Check the Vault licence before bundling it. |
| Monitoring | OpenTelemetry, Prometheus, Grafana | Changed | See problems before customers do | - | - | PLT-12, Phase 2. Now: structured logs. Check the Grafana licence before bundling it. |
| Backups | Automatic backups with tested restores | Changed | Needed for the first enterprise customer | - | - | PLT-14 (basic backup and tested restore), Phase 1, before real customer data. PLT-08 (encrypted, automatic), Phase 2. Now: none for the database. |
| Event storage | ClickHouse | Changed | Fast search over billions of events | - | - | TEL-18, Phase 3. Now: same SQLite file. Needs its own customer separation: FND-20 covers PostgreSQL only. |
| Log intake (push) | HTTPS push endpoint | Changed | Enterprises stream logs | - | - | TEL-19 and FND-27, Phase 3. Now: file upload and scheduled pulls. |
| Raw log files | S3-compatible object storage | Changed | Needed with more than one server | - | - | PLT-15, Phase 3. Now: local folder. |
| Log intake (queue) | Redpanda or Kafka | Only if needed | Absorbs traffic spikes | - | - | PLT-16, Phase 4. Now: none. Only when measured volume needs it. Check the Redpanda licence. |
| Deployment (cluster) | Kubernetes | Only if needed | Failover and scaling | - | - | PLT-16, Phase 4. Now: runs on one machine. Only for an availability promise one server cannot keep. |

"Changed" rows are the agreed direction and are not built yet: the note says what runs today, the feature and its phase. Phase 1 comes before the first real customer.

Machine check (this development computer): Python 3.9 (too old), Node 16 (too old), GNU Make 4.3, SQLite 3.34, Git, Docker, Podman and the PostgreSQL client present. Python 3.12 and Node 20+ are installed locally inside the project folder, so system tools stay untouched.

## 6. Project structure

```text
TrustGrid/
  Makefile                       setup, test, lint, ci, run, seed
  .env.example                   documented environment variables, no secrets
  .tools/                        local Python 3.12, uv, Node (not part of the product)
  docs/
    PROJECT.md                   master specification (this file)
    TRUSTGRID-Feature-and-Test-Plan.xlsx   tracker
    adr/                         architecture decision records
    reference/                   source report and problem statements
  backend/
    pyproject.toml
    src/trustgrid/
      core/  db/  schemas/  ingest/  identity/  trustmap/
      detection/rules/*.yaml     detection rules as code
      collect/packs/<id>/        collector packs: pack.yaml and a sample log
      correlation/  response/playbooks/*.yaml  reporting/  datagen/  api/
    tests/
      unit/  integration/  api/  security/  performance/  contract/
    fixtures/                    scenario fixtures sc01..sc12
  frontend/
    package.json  vite.config.ts  playwright.config.ts
    src/
      api/         typed client (generated from openapi.json), queries
      auth/        session (token in memory, refresh cookie), guards
      layout/      app shell, role-aware menu
      pages/       Login, Overview, Identities (+ drawer), Findings, Import, Datasets,
                   Organizations, Users, Account, Platform, Collectors
      components/  small design-system pieces (tokens in styles.css, dark/light)
      lib/  test/
    tests/e2e/     Playwright (real backend on a throwaway demo database)
  scripts/                       helper scripts (seed, setup)
```

## 7. Development setup and commands

### Prerequisites

| Item | Detail |
|---|---|
| Python 3.12 | Install locally into TrustGrid/.tools using uv (single binary). Leaves system Python 3.9 untouched. Needs internet once. |
| uv | Not installed. Download the standalone binary into TrustGrid/.tools and add that folder to PATH only inside the project's shell (make targets do this). |
| Node.js 20 LTS+ | System has Node 16. Download the official Linux tarball into TrustGrid/.tools/node and use it for frontend commands. |
| Make | GNU Make 4.3 is installed. |
| SQLite | 3.34 is installed; Python bundles its own driver. |
| Playwright browsers | Downloaded by 'npx playwright install chromium' into the project (needs internet once). |
| Docker / Podman | Installed. Not needed to run the product today; needed from Phase 1 (PLT-11). |

### Ports

| Item | Detail |
|---|---|
| Backend API | http://localhost:8000 (docs at /docs) |
| Frontend dev server | http://localhost:5173 |

### Commands

| Item | Detail |
|---|---|
| make setup | Create virtual environment, install backend and frontend dependencies. |
| make migrate | Create or update the database tables (run after every pull that adds a migration). |
| make create-user | Create a user; asks for the password. Example: make create-user EMAIL=you@example.com ROLE=admin. There is no default account. |
| make test | Run all backend tests. Frontend: make fe-test. |
| make test-unit | Fast unit tests only (use during red-green-refactor). |
| make e2e | Run the Playwright browser tests against a real backend on a throwaway demo database. |
| make lint | ruff, ruff format check and mypy (backend). Frontend: make fe-lint (eslint, prettier, tsc). |
| make coverage | Run tests with coverage and enforce the gates. |
| make ci | Backend lint, type-check, tests with the 85% coverage gate and bandit; then frontend lint, Vitest with the 80% gate and the browser tests. Must pass before a feature is marked Done. |
| make seed | Generate synthetic data with a fixed seed (one organization). |
| make demo | Load the demo: three organizations of synthetic data dated to today and a login per role (admin@demo.test, analyst@demo.test, viewer@demo.test, auditor@demo.test, admin@northwind.demo, admin@contoso.demo, customer@northwind.demo, customer@contoso.demo; the password is printed). Refused in production and in real-data mode. |
| make run | Start the API and the web app together; Ctrl-C stops both. The secret is made on the first start and kept in the data folder. `make run DEMO=1` loads the demo first and lets approved playbooks act on the simulated systems. |
| make docs-check | Check every link and heading in the documentation (offline). |
| make zip | Pack the project for another computer, without data, secrets or packages. `make snapshot` puts a dated one into backups/. |
| make api | Run the API on http://localhost:8000. Needs TRUSTGRID_JWT_SECRET. |
| make dev-ui | Run the web app on http://localhost:5173 (start the API first). The dev server proxies /api, so the browser sees one origin. |
| make fe-lint, make fe-test | Frontend lint and type-check; component tests with the 80% coverage gate. |

First-time setup on a new computer: [LAPTOP-SETUP.md](LAPTOP-SETUP.md) (uv and Node.js 22.12 or later, then `make setup` and `make run DEMO=1`).

## 8. Configuration

| Variable | Meaning |
|---|---|
| TRUSTGRID_ENV | dev \| test \| prod. Default dev. |
| TRUSTGRID_DB_URL | Default sqlite:///./trustgrid.db. Tests use an in-memory or temp database. |
| TRUSTGRID_JWT_SECRET | Required, no default. App refuses to start without it (FND-02). |
| TRUSTGRID_ACCESS_TOKEN_MINUTES | Default 15. |
| TRUSTGRID_STALE_DAYS | Default 60 (IDN-03). An enabled account unused for this many days or more is flagged, exact to the second. |
| TRUSTGRID_TIMEBOUND_MAX_DAYS | Default 7 (IDN-05). An administrator role that expires further away than this is still standing. |
| TRUSTGRID_ADMIN_ROLES | Default empty. Comma-separated extra role names (whole name, any case) to treat as administrator roles, besides names with admin, administrator, root or superuser and "owner" (IDN-05). |
| TRUSTGRID_BREAK_GLASS_ACCOUNTS | Default empty. Comma-separated logins, names or email addresses of break-glass accounts. Their standing admin roles are informational only (IDN-05). |
| TRUSTGRID_UNUSED_PERMISSION_DAYS | Default 90 (IDN-04). A permission not used for this many days or more is unused. |
| TRUSTGRID_KEY_MAX_AGE_DAYS | Default 90 (IDN-06). A key, token or certificate older than this is overdue for a privileged identity. |
| TRUSTGRID_KEY_MAX_AGE_STANDARD_DAYS | Default 180 (IDN-06). The same limit for every other identity. |
| TRUSTGRID_GENERIC_NAMES | Default empty (IDN-08). Comma-separated extra generic account names (whole name, any case) for shared-account detection. |
| TRUSTGRID_SHARED_HOSTS_THRESHOLD | Default 5, minimum 2 (IDN-08). A person-type account signing in interactively from this many different devices within the window is flagged. |
| TRUSTGRID_SHARED_HOSTS_WINDOW_HOURS | Default 24 (IDN-08). The rolling window for the device count. |
| TRUSTGRID_RISK_WEIGHTS | Default empty (IDN-11). Comma-separated name=percent pairs that change how much each check counts in the risk score, for example `mfa=40,stale=10`. Names: mfa, roles, credentials, permissions, stale, shared. 0 to 100; 0 switches a check off. A mistyped weight stops the app at start. |
| TRUSTGRID_SHARED_LOOKBACK_DAYS | Default 30 (IDN-08). How far back sign-in events are read. |
| TRUSTGRID_DORMANT_INTEGRATION_DAYS | Default 90 (TRM-03). |
| TRUSTGRID_DATA_DIR | Where imported real data and the database live. Default ./data (excluded from any repository). |
| TRUSTGRID_ALLOW_EXTERNAL_CALLS | Default false. No outbound network calls at all. When true, only what is set up makes them: collectors that read an API, single sign-on, and live containment. |
| TRUSTGRID_SANCTIONED_SOURCES | Default empty. Comma-separated source tags of sanctioned directories and HR rosters (for example ad,entra,hr). An account in any other source that matches no account in these is classified shadow (IDN-02). Empty turns the shadow rule off. |
| TRUSTGRID_REAL_DATA_MODE | Default false. When true the app starts only if the database is a local SQLite file inside TRUSTGRID_DATA_DIR and external calls are off; demo data cannot be loaded; /health reports data_mode real. |
| TRUSTGRID_ACTION_MODE | dry_run (default) \| approval \| auto. Real adapters additionally need TRUSTGRID_ENABLE_LIVE_ACTIONS=true (default false). |
| TRUSTGRID_ALLOWED_ORIGINS | Comma-separated list; default http://localhost:5173. Never '*'. |
| TRUSTGRID_MFA_ENCRYPTION_KEY | Fernet key that encrypts stored authenticator-app secrets (FND-13). Required in production (the app refuses to start without it); derived from the JWT secret in dev and test. It also encrypts collector credentials (TEL-17). Changing it makes stored secrets unreadable. |
| TRUSTGRID_REQUIRE_MFA_FOR | Comma-separated roles that must enrol an authenticator app first (FND-13). Unset: admin and enterprise in production, nobody in dev and test. Set but empty: nobody. |
| TRUSTGRID_COLLECT_SCHEDULER | Default true (TEL-17). Runs collectors on their schedule inside the API process, and looks for new alerts after them. Off: only by hand. Temporary access (IDN-14) and playbooks end and run on time either way. |
| TRUSTGRID_COLLECT_POLL_SECONDS | Default 30 (TEL-17). How often the scheduler looks for collectors that are due. Temporary access that is over is ended as often, and at least every 30 seconds. |
| TRUSTGRID_COLLECT_DIR | Default `<data dir>/collect` (TEL-17). Each collector has an inbox, processed and failed folder here. |
| TRUSTGRID_COLLECT_KEEP_DAYS | Default 7 (TEL-17). Raw log files are deleted this long after they were read. |
| TRUSTGRID_COLLECT_MAX_FILE_BYTES | Default 100 MB (TEL-17). The largest log file, unpacked. |
| TRUSTGRID_MFA_CHALLENGE_MINUTES | Default 5. How long the second sign-in step stays open (FND-13). |
| TRUSTGRID_RULES_DIR | Default `<data dir>/rules` (TEL-05). Your own rule files. |
| TRUSTGRID_DETECT_MAX_EVENTS | Default 500000 (TEL-05). The most events one look at the rules reads; more is reported as cut off. |
| TRUSTGRID_DETECT_AUTO | Default true (TEL-04). The scheduler looks for new alerts as logs come in. |
| TRUSTGRID_ALERT_MERGE_MINUTES | Default 10 (TEL-04). The same rule and entity again within this gap is one alert. |
| TRUSTGRID_INCIDENT_WINDOW_MINUTES | Default 120 (TEL-04). Alerts this close together that share a person, device or address are one incident. |
| TRUSTGRID_ADVISORIES_DIR | Default `<data dir>/advisories` (TRM-08). Your own advisory files. |
| TRUSTGRID_PLAYBOOKS_DIR | Default `<data dir>/playbooks` (RSP-01). Your own playbooks. |
| TRUSTGRID_PROTECTED_ACCOUNTS | Default empty (RSP-02). Comma-separated accounts that no automatic run may touch, on top of the break-glass accounts. |
| TRUSTGRID_MAX_AFFECTED | Default 50 (RSP-02). An automatic run that would touch more than this is blocked. |
| TRUSTGRID_MAX_ACTIONS_PER_HOUR | Default 100 (RSP-02). Automatic actions per organization and hour. |
| TRUSTGRID_SECOND_PERSON | Default false. When true, nobody can approve a playbook run they asked for themselves. |
| TRUSTGRID_VERIFICATION_MINUTES | Default 60, 5 to 1440 (RSP-08). How long a verified out-of-band check may be used. |
| TRUSTGRID_SESSION_MAX_DAYS | Default 30 (FND-04). A session ends this long after the sign-in, however often it was renewed. |
| TRUSTGRID_RATE_LIMIT_PER_SECOND | Default 50, off in tests (PLT-05). Requests one address may make each second before it gets 429; sign-ins and codes: the same number a minute. 0 switches it off. The address is the one of the connection, so behind a proxy start uvicorn with `--proxy-headers --forwarded-allow-ips=<proxy>`. |
| TRUSTGRID_SSO_ISSUER, _SSO_CLIENT_ID, _SSO_CLIENT_SECRET | Default unset (FND-16). Single sign-on through OpenID Connect is on only when all three are set and external calls are allowed. The issuer must be https. |
| TRUSTGRID_SSO_REDIRECT_URI | Default http://localhost:5173/sso/callback (FND-16). The web app's page the provider sends people back to; https in production. |
| TRUSTGRID_SSO_LABEL | Default "Sign in with single sign-on" (FND-16). The text of the button. |
| TRUSTGRID_SSO_GROUPS_CLAIM | Default groups (FND-16). Entra ID needs the email and groups claims added to the ID token. Google sends no groups: use hd, the domain. |
| TRUSTGRID_SSO_ROLE_MAP | Default empty (FND-16). Comma-separated group=role pairs, staff roles only (admin, analyst, auditor, viewer). Nobody without a mapped group gets in. |
| TRUSTGRID_SSO_SESSION_HOURS | Default 12, up to 720 (FND-16). A session made through the provider ends after this long, so that a lost group ends access. |
| TRUSTGRID_SSO_ENFORCED | Default false (FND-16). Passwords then work only for the accounts in TRUSTGRID_SSO_LOCAL_ADMINS. That shuts out enterprise and customer accounts too, because single sign-on gives staff roles only. |
| TRUSTGRID_SSO_LOCAL_ADMINS | Default empty (FND-16). Emergency administrators who sign in with a password; they never use single sign-on. Required when it is enforced. While it is empty, all administrators keep their passwords, even one who lost their group at the provider: list at least one before relying on single sign-on. |

Rules: settings are typed (pydantic-settings); required secrets have no default and the app fails fast with a message naming the variable; defaults are safe (debug off, CORS not wildcard).

## 9. Conventions

| Topic | Convention |
|---|---|
| Test names | test_<feature id>_<behaviour>, e.g. test_idn_03_flags_account_at_60_days. Record it in the workbook. |
| Commit messages | feat(IDN-03): flag stale accounts. Types: feat, test, fix, refactor, docs, chore. One feature or test group per commit. |
| Python style | Fully typed public functions; ruff format; no business logic in API routers; no SQL outside repositories. |
| Module boundaries | Pillar packages (identity, trustmap, detection, response) depend on core and schemas only, never on each other directly. |
| API style | Prefix /api/v1; JSON; error envelope {code, message, details, request_id}; pagination page and page_size (default 50, max 200). |
| Access control | Every route except the public ones (health, login, refresh) must declare Depends(require_role(Role.X)). A guard test and a startup check refuse any route without access control. Roles: viewer < analyst < admin. |
| Time | Store and exchange UTC ISO-8601. Convert to local time only in the UI. |
| IDs | UUID4 strings for records created by the app; external IDs kept in external_id. |
| Severity | low, medium, high, critical (lower case in code and API). |
| Secrets | Never commit or log secrets. Store credential fingerprints only. Redact prompts and tokens in logs. |
| Synthetic vs real data | Generated test and demo data carries synthetic=true; imported or connector data carries synthetic=false. Real data stays local in the data directory and is never committed. |
| Containment safety | Default mode is dry_run. Real adapters are opt-in, need a prior dry-run and approval, and never act on protected accounts. Tests use mock adapters. |

## 10. TDD workflow and quality gates

For each feature, in sprint order:

1. In the workbook, set the feature to In Progress.
2. Filter Test Cases by the feature ID. Write each test; run it; confirm it fails for the right reason; set Status = Red.
3. Write the smallest code that passes; set Status = Green.
4. Refactor with tests green; set Status = Refactored.
5. Run `make ci`. When it passes and all the feature's tests are Green or Refactored, set the feature to Done.

| Topic | Guidance |
|---|---|
| Cycle | Red: write one failing test from the Test Cases sheet. Green: write the smallest code that passes. Refactor: clean up with tests green. Update the Status column after each step. |
| Order of work | Take features in sprint order. For each feature, write all of its tests as failing (Status = Red) before coding. |
| Test pyramid | Unit about 70%, integration and API about 20%, E2E about 10%. Detection logic should be unit tested against fixtures from the generator. |
| Naming | test_<feature id>_<behaviour>, e.g. test_idn_03_flags_account_at_60_days. Put the name in the 'Test file / function' column. |
| Fixtures | Tests use synthetic data from FND-10 with a fixed seed. Each scenario SC-xx has a fixture file and labelled expected detections. Real data is used only through the import and connector path, never in committed tests. |
| Time | Freeze time (freezegun) for any test that depends on days or windows. |
| Detection quality | A detection feature is done only when its scenario replays with the expected rules AND the benign baseline SC-12 stays quiet. |
| Coverage gates | Backend 85% line coverage and 100% on detection and guardrail code. Frontend 80%. make ci fails below the gate. |
| Status values (features) | Not Started, In Progress, Done, Blocked. |
| Status values (tests) | Not Written, Red (written and failing), Green (passing), Refactored (passing after cleanup). |
| Definition of Done (feature) | All its tests Green or Refactored; coverage gate met; API documented in OpenAPI; audit and permission checks in place; no lint or type errors; README or ADR updated if behaviour changed. |
| Definition of Done (sprint) | Sprint exit criteria met; demo outcome shown; make ci green; the sprint's manual test gate in `MANUAL-TEST-PLAN.md` run and its report saved in `docs/reports/`. |
| Manual testing | `MANUAL-TEST-PLAN.md` holds the manual test cases for every sprint, the cross-cutting security, accessibility, performance, privacy and supply-chain tracks, and the production release gate. Update it in the same change as any feature change. |
| Safety rule | Real containment adapters are off by default. Every real action needs a prior dry-run, explicit approval and respects protected accounts. Tests always use mock adapters or test doubles. |
| Data rule | Real data stays on this machine in the data directory (excluded from any repository), is never sent to external services, and is masked in logs. Never commit real logs, keys or personal data. Do not paste real company data into AI chat sessions. |

Test types used: Unit, Integration, API, E2E, Security, Performance, Contract.

## 11. Common event schema

Every log source is normalized into this shape (FND-08). Timestamps are UTC ISO-8601.

| Field | Type | Required | Notes |
|---|---|---|---|
| id | string (UUID) | yes | Assigned on normalization |
| ts | datetime (UTC) | yes | Event time; reject if missing |
| source_type | enum | yes | idp, cloud_audit, saas_audit, endpoint, proxy, hypervisor, ai_platform, build, hr, helpdesk |
| source_id | string | yes | Which log source instance |
| surface | enum | yes | identity, endpoint, network, cloud, saas, email, browser, hypervisor, ai, build, human |
| actor.id / actor.type / actor.name | strings | yes | type is human, machine, ai_agent, unknown |
| action | string | yes | Normalized verb, e.g. login, mfa_reset, oauth_grant, role_assign, file_download, process_start |
| target.type / target.id | strings | no | Resource acted on |
| outcome | enum | yes | success, failure, unknown |
| src_ip | string | no | IPv4 or IPv6 |
| device_id | string | no | Device or session fingerprint |
| session_id | string | no | Token or session identifier (fingerprint only) |
| geo | object | no | country, city, lat, lon |
| attributes | object | no | Source-specific fields kept for rules |
| raw | string / object | no | Original record |
| synthetic | boolean | yes | true for generated test and demo data; false for imported or connector data |

Example:

```json
{
  "id": "6f1c1b1e-0a32-4b21-9b8f-3d0e8a2f9c11",
  "ts": "2026-03-04T10:02:11Z",
  "source_type": "idp",
  "source_id": "idp-main",
  "surface": "identity",
  "actor": {"id": "u-1042", "type": "human", "name": "a.rao"},
  "action": "mfa_reset",
  "target": {"type": "user", "id": "u-1042"},
  "outcome": "success",
  "src_ip": "203.0.113.45",
  "device_id": "dev-new-77",
  "synthetic": true
}
```

## 12. Data model

Every table that belongs to an organization has `organization_id`, and most have `synthetic` (made-up data), `created_at` and `updated_at`; these are left out below where they say nothing special.

| Entity | Key fields | Relationships | Features | Notes |
|---|---|---|---|---|
| User (app) | id, email, password_hash, role, organization_id, active, must_change_password, mfa_enabled, locked_until, sso_subject | has many AuditLog; belongs to Organization | FND-04, FND-05, FND-12..FND-15 | Application login accounts, not monitored identities. Roles (FND-14, FND-17): admin, analyst, viewer, auditor, enterprise, customer. An enterprise administrator and a customer belong to one organization (FND-15). |
| Organization | id, name, active, created_at | has many User (app) and every data record | FND-15 | Data belongs to an organization. Platform staff have no organization; an enterprise administrator or a customer has exactly one. |
| UserMfa | user_id, secret_encrypted, confirmed_at, last_step; recovery codes in mfa_recovery_codes (id, user_id, code_hash, used_at) | belongs to User (app) | FND-13 | Authenticator-app MFA of an application user. The secret is encrypted with a key from configuration; recovery codes are stored hashed. |
| MfaMethod | id, identity_id, method, active | belongs to Identity (deleted with it) | IDN-07 | The kind of multi-factor method an identity has enrolled, or none. Kind only: never a secret, phone number or key. |
| HrRecord | id, organization_id, employee_id, name, email, login, status, start_date, end_date, department | per organization; unique on (organization, employee_id) | IDN-12 | Personal data: only these columns are kept. Imported with import_type=hr; deleted with DELETE /hr-roster. |
| AccessLink | id, organization_id, kind (member_of, has_role, grants), from_type (identity, group, role), identity_id, from_key, from_ref, to_key, to_ref, synthetic | per organization; unique on (organization, kind, from_type, from_key, to_key); an identity member is deleted with the identity | IDN-10 | The edges of the privilege graph that an identity's own roles and permissions do not give. Names of groups, roles and permissions are matched without regard to case. Imported with import_type=access_links; the synthetic purge removes the generated ones. |
| Identity | id, organization_id, source, external_id, name, identity_class, class_reason, enabled, last_login, account_created, owner, raw_attributes | has many Credential, RoleGrant; links to other Identity records | IDN-01..IDN-12 | class is human, machine, ai_agent or shadow. |
| Credential | id, identity_id, credential_id, type, issued_at, last_used, usage_known, active, fingerprint, environment | belongs to Identity (deleted with it) | IDN-06, IDN-07, IDN-15 | Facts only, never the secret; the file importer refuses values that look like secrets. Imported with import_type=credentials (our layout, or the AWS credential report). fingerprint (IDN-15) is added by that feature; MFA methods are in MfaMethod (IDN-07). |
| PermissionGrant | id, identity_id, permission, scope, granted_at, last_used, usage_known | belongs to Identity (deleted with it) | IDN-04 | One row per permission; usage_known says whether the source reports use, so no data is never read as unused. Imported with import_type=permissions. |
| RoleGrant | id, identity_id, role, scope, granted_at, expires_at, last_used, usage_known | belongs to Identity (deleted with it) | IDN-05, IDN-10, IDN-14 | No expires_at means the role never expires. Imported with import_type=roles. |
| Integration | source, external_id, vendor, name, kind, owner, granted_by, granted_at, last_used, usage_known, enabled, scopes, used_scopes, users, can_create | per organization | TRM-01..TRM-05 | OAuth apps, API keys and connectors. Scopes are kept on the row; findings are worked out on request. |
| SupplyProject | name, manifest, kind, owner, problems, problem_count | per organization; has many SupplyPackage and SupplyChange | TRM-07 | An application and the manifest, lockfile or SBOM it was read from. |
| SupplyPackage | project_id, ecosystem, name, version, requirement, pinned, direct, dev, depth, path, install_script, package_host | belongs to SupplyProject (deleted with it) | TRM-07..TRM-09 | One dependency, with the path that brings it in. |
| SupplyChange | project_id, ecosystem, name, kind, from_version, to_version, at | belongs to SupplyProject (deleted with it) | TRM-09 | What was added, removed or changed when the manifest was sent again. |
| Advisory | id, package, affected ranges, severity, summary | matched to SupplyPackage | TRM-08 | Not a table: a file that comes with the app plus an optional folder of your own (`advisories_dir`), so nothing is asked of the internet. |
| InfraAsset | name, kind, vendor, product, version, address, owner, environment, internet_facing, log_source_id, known_exploited, controls | per organization | TRM-12, RSP-07 | Hypervisors, VPNs, edge devices and servers. Urgency is worked out on request. |
| Person | reference, name, kind, claimed_country, seen_country, timezone, uses_vpn, device, phone, payment and resume fingerprints, review, review_note, reviewed_by | per organization | IDN-13 | Table `people`. Personal data: candidates and contractors. Phone and payment details are kept as fingerprints only. Roles without `people.read` see that an alert is about a person, not who. |
| Alert | fingerprint, rule_id, rule_version, severity, technique, entity, correlation_keys, first_seen, last_seen, onset_at, fired_at, detected_at, event_count, occurrences, event_ids, message, priority, priority_reasons, status, status_reason, incident_id | per organization; belongs to Incident | TEL-05, TEL-09 | One row per ongoing episode of a rule and an entity. A dismissed or closed alert does not grow; later events make a new one. |
| Incident | number, title, status, severity, priority, entities, surfaces, labels, compromised_at, exfiltrated_at, detected_at, opened_at, contained_at, closed_at, resolution, assignee_id | per organization; has many Alert, IncidentActivity, IncidentEvidence and Run | TEL-04, TEL-08, RSP-05, RSP-06 | The times to detect, contain and exfiltrate come from here. |
| IncidentActivity | seq, incident_id, at, kind, text, author_email | belongs to Incident | RSP-06 | Notes and what happened to the incident, in order. |
| IncidentEvidence | incident_id, event_id, ts, source, action, outcome, actor, target, note, added_by | belongs to Incident | RSP-06 | A copy of an event that somebody kept. |
| ReferenceEntry | list_name, value, scope, starts_at, ends_at, note, created_by | per organization, or for all of them | TEL-05 | What rules compare against: known package hosts, approved tools, change windows and so on. |
| Playbook | id, name, version, match, mode, steps | has many Run | RSP-01 | A YAML file, not a table: built in, plus an optional folder of your own (`playbooks_dir`). |
| Run | number, playbook_id, playbook_version, incident_id, dry_run, live, started_by_rule, status, affected, blocked_reasons, requested_by, decided_by, decided_at, decision_reason | per organization; belongs to Incident; has many RunAction | RSP-01..RSP-04, RSP-10 | Table `playbook_runs`. `live` means real systems; otherwise simulated ones. |
| RunAction | run_id, position, action, target_kind, target, status, reason, before, after, reversible, rollback, rollback_reason | belongs to Run | RSP-04 | One step on one target, with the state before and after, which makes the undo possible. |
| SimulatedTarget | kind, ref, state, changed_by_run | per organization | RSP-02 | The made-up systems that playbooks act on. |
| LiveConnection | kind (okta, entra, aws), name, enabled, settings, credential_sealed, checked_at, problem, created_by | per organization | RSP-10 | A real system that may be contained. Off by default. The credential is stored encrypted and never returned. |
| Elevation | identity_id, role, scope, reason, duration_minutes, status, requested_by, decided_by, decision_reason, expires_at, ended_at, grant_id | per organization; belongs to Identity | IDN-14 | Temporary privileged access. Nobody approves their own request. |
| Verification | request_type, subject, requested_via, note, status, channel, evidence, created_by, completed_by, expires_at, used_at | per organization | RSP-08 | A check over a second channel. It is used once. |
| PlatformSetting | key, value, updated_by, updated_at | none | UI-12 | A setting changed in the app. Global. The value from the environment is the default to go back to. |
| Scenario | id, name, events, expected rules | none | PLT-04, FND-10 | Not a table: code that makes the events, with what must be found, for precision and recall. |
| AuthSession | user_id, created_at, sso, revoked_at; refresh tokens in refresh_tokens (session_id, token_hash, expires_at, used_at) | belongs to User (app) | FND-04, FND-13, FND-16 | Refresh tokens are stored hashed, work once, and end with the session. |
| DatasetPurge | kind, source, counts deleted, purged_by, purged_at | per organization | FND-11 | The record that data was deleted. |
| Import | import_type, format, source, status, filename, file_sha256, row counts, errors, created_by | per organization | FND-09 | What was imported, and which rows were refused. |
| LogSource | source_id, source_type, last event, count, lag | groups Event | TEL-12 | Not a table: health is worked out from the events and collectors on request. |
| Collector | id, organization_id, name, pack_id, source_id, transport (folder, api), enabled, interval_minutes, time_zone, settings, credential_sealed, checkpoint, next_run_at, lease, failures, last_status, last_error, synthetic | per organization; unique on (organization, source_id); has many CollectorRun | TEL-15, TEL-17 | The credential is encrypted and never returned. The checkpoint moves in the same transaction as the events. |
| CollectorRun | id, collector_id, organization_id, trigger (schedule, manual, upload), status, started_at, finished_at, received, accepted, duplicates, quarantined, error_code, error | belongs to Collector (deleted with it) | TEL-17 | The latest 200 of each collector are kept. |
| Event | id, organization_id, ts, source_type, source_id, surface, actor_id, actor_type, actor_name, action, target_type, target_id, outcome, src_ip, device_id, session_id, geo, attributes, raw | belongs to LogSource | TEL-01..TEL-04 | Common schema, indexed by actor and ts. |
| Rule | id, name, description, technique, detection_id, severity, enabled, type (threshold, sequence, baseline), type-specific settings | has many Alert | TEL-05, TEL-06 | A YAML file, not a table: `detect/builtin` plus an optional folder of your own (`rules_dir`, default `<data_dir>/rules`; a file of your own with the same id replaces the built-in one). Version = first 12 hex of the file's SHA-256. |
| AuditLog | seq, id, occurred_at, organization_id, actor_id, actor_email, actor_role, action, target_type, target_id, before, after, request_id, hash | none | FND-06 | Append-only: no API to change it and database triggers refuse updates and deletes. Each row carries a hash of its own content; the check finds edited rows and sequence gaps, and gives one digest over all rows to keep elsewhere. |
| CorrelationDecision | id, organization_id, identity_a, identity_b, decision (linked or unlinked), decided_by, decided_at | pairs of Identity | IDN-09 | The analyst's decisions, which survive every re-run. Proposed links are worked out on request and not stored. The pair is stored in a fixed order. |
| QuarantinedEvent | id, organization_id, quarantined_at, parser, source_id, line, reason, field, record, synthetic | none | TEL-02 | A record that could not become an event, with why. At most 50,000 rows; the overflow is counted, not stored. |
| RuleSetting | rule_id, enabled, params (JSON), updated_by, updated_at | Rule (by id) | TEL-05 | What an admin changed about a rule. Global, not per organization. A row that changes nothing is deleted. |

## 13. API reference

Base path `/api/v1`. JSON in and out. Errors use `{code, message, details, request_id}`. Roles: admin, analyst, viewer, auditor, enterprise, customer, decided by a permission matrix (FND-14, FND-17, ADR 0009, ADR 0026). Staff can name an organization with the `X-Organization` header; an enterprise administrator and a customer are always limited to their own (FND-15, ADR 0010). The Roles column is made from that matrix; an enterprise administrator and a customer only ever reach their own organization. Fields of the newer answers are in the interactive documentation at `/docs` (not in production) and in `frontend/openapi.json`.

| Method | Path | Feature | Purpose | Roles | Request | Response | Code |
|---|---|---|---|---|---|---|---|
| GET | /api/v1/health | PLT-01 | Service health | Public | none | status, version | 200 |
| POST | /api/v1/auth/login | FND-04 | Log in | Public | email, password, portal (optional: admin, enterprise, customer) | access token, refresh token, expiry; or, for a user with MFA, mfa_required and a challenge_token (FND-13) | 200 |
| POST | /api/v1/auth/mfa/verify | FND-13 | Second login step | Public | challenge_token, code (app code or recovery code) | access and refresh tokens | 200 |
| POST | /api/v1/auth/refresh | FND-04 | Refresh the access token | Signed in | refresh token in the body, or the tg_refresh httpOnly cookie | new access and refresh tokens (the old refresh token stops working); the cookie is replaced, and cleared when the refresh fails | 200 |
| POST | /api/v1/auth/logout | FND-04 | Invalidate the session | Signed in | none | empty | 204 |
| POST | /api/v1/auth/password | FND-13 | Change own password | Signed in | current_password, new_password | none | 204 |
| POST | /api/v1/auth/mfa/setup | FND-13 | Start authenticator enrolment | Signed in | none | setup key and recovery codes, shown once | 200 |
| POST | /api/v1/auth/mfa/confirm | FND-13 | Activate MFA with a first code | Signed in | code | mfa enabled | 200 |
| GET | /api/v1/auth/sessions | FND-13 | List own sessions | Signed in | none | sessions | 200 |
| DELETE | /api/v1/auth/sessions/{session_id} | FND-13 | Revoke one of own sessions | Signed in | none | none | 204 |
| GET | /api/v1/auth/sso | FND-16 | Whether single sign-on is on | Public | none | see /docs | 200 |
| GET | /api/v1/auth/sso/login | FND-16 | Start OpenID Connect sign-in | Public | none | redirect to the provider | 302 |
| GET | /api/v1/auth/sso/callback | FND-16 | Finish OpenID Connect sign-in | Public | code, state | access and refresh tokens | 200 |
| GET | /api/v1/coverage/problems | UI-09 | The 17 problems of the report, with what is built and tested | Admin, analyst, viewer, auditor | none | see /docs | 200 |
| GET | /api/v1/settings | UI-12 | Thresholds and lists of names an administrator can change | Admin | none | see /docs | 200 |
| PUT | /api/v1/settings | UI-12 | Change settings | Admin | values | see /docs | 200 |
| GET | /api/v1/exports/{kind} | UI-11 | Download a list as CSV | Admin, analyst, auditor, enterprise | q, status, severity, source, identity_class, type, assignee, rule_id, incident_id | see /docs | 200 |
| GET | /api/v1/demo | UI-14 | Whether the guided demo can run, and what it has played | Admin, analyst | none | see /docs | 200 |
| POST | /api/v1/demo/start | UI-14 | Play a scenario in the demo's own organization | Admin, analyst | scenario_id | see /docs | 200 |
| POST | /api/v1/demo/reset | UI-14 | Remove everything the guided demo made | Admin, analyst | none | see /docs | 200 |
| GET | /api/v1/live-connections | RSP-10 | The real systems that are connected | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/live-connections | RSP-10 | Connect a real system | Admin | kind, name, settings, credential | see /docs | 201 |
| PATCH | /api/v1/live-connections/{connection_id} | RSP-10 | Switch a connection on or off | Admin | enabled | see /docs | 200 |
| POST | /api/v1/live-connections/{connection_id}/check | RSP-10 | Check a connection with one read-only call | Admin | none | see /docs | 200 |
| DELETE | /api/v1/live-connections/{connection_id} | RSP-10 | Remove a connection and its credential | Admin | none | none | 204 |
| GET | /api/v1/incidents/{incident_id}/report | RSP-09 | Download the report of an incident | Admin, analyst, auditor, enterprise | format | see /docs | 200 |
| GET | /api/v1/audit | FND-06 | Read the audit log | Admin, auditor | actor, action, range, page | paged audit rows | 200 |
| GET | /api/v1/audit/verify | FND-06 | Check the audit log for edits and gaps | Admin, auditor | none | ok flag, bad rows, head hash | 200 |
| GET | /api/v1/events/parsers | TEL-02 | Kinds of log that can be sent in | Admin, analyst, auditor, enterprise | none | parsers with their formats | 200 |
| POST | /api/v1/events/ingest | TEL-02 | Ingest raw log batch | Admin, analyst, enterprise | source type, records | accepted, quarantined, errors | 202 |
| GET | /api/v1/events/quarantine | TEL-02 | Records that could not become events | Admin, analyst, auditor, enterprise | parser, reason, page | paged quarantine rows, counts by reason | 200 |
| GET | /api/v1/collectors | TEL-17 | The connected collectors and their health | Admin, analyst, viewer, auditor, enterprise | none | collectors, total | 200 |
| POST | /api/v1/collectors | TEL-17 | Connect a pack | Admin, enterprise | pack_id, name, source_id, transport, settings, credential, interval_minutes, time_zone | collector (never the credential) | 201 |
| GET | /api/v1/collectors/{collector_id} | TEL-17 | One collector with its latest runs | Admin, analyst, viewer, auditor, enterprise | none | collector, files_waiting, files_failed, runs | 200 |
| PATCH | /api/v1/collectors/{collector_id} | TEL-17 | Change, pause or resume; replace the credential | Admin, enterprise | name, enabled, interval_minutes, time_zone, settings, credential | collector | 200 |
| DELETE | /api/v1/collectors/{collector_id} | TEL-17 | Remove a collector, its history, credential and held files; its events stay | Admin, enterprise | none | empty | 204 |
| POST | /api/v1/collectors/{collector_id}/run | TEL-17 | Run it now | Admin, analyst, enterprise | none | the run | 200 |
| POST | /api/v1/collectors/{collector_id}/files | TEL-17 | Upload a log file and read it | Admin, analyst, enterprise | filename; the file as the body | the run | 200 |
| GET | /api/v1/collector-packs | TEL-16 | The packs that can be connected | Admin, analyst, viewer, auditor, enterprise | none | packs, outbound_calls | 200 |
| GET | /api/v1/collector-packs/{pack_id} | TEL-16 | One pack with its sample log as events | Admin, analyst, viewer, auditor, enterprise | none | pack, sample_events | 200 |
| GET | /api/v1/sources/health | TEL-12 | Log source health | Admin, analyst, viewer, auditor, enterprise | none | items (status, reason, events, lag, collector), needs_attention, coverage (kinds of log and blind spots) | 200 |
| GET | /api/v1/rules | TEL-05 | List rules | Admin, analyst, viewer, auditor, enterprise | none | rules with status | 200 |
| POST | /api/v1/rules/validate | TEL-05 | Validate rule YAML | Admin | yaml | valid flag, errors | 200 |
| GET | /api/v1/rules/{rule_id}/alerts | TEL-05 | What a rule raises on the events held | Admin, analyst, viewer, auditor, enterprise | since, until | alerts (one per episode), events scanned | 200 |
| PATCH | /api/v1/rules/{rule_id} | TEL-05 | Enable, disable or tune a rule | Admin | enabled, params | rule | 200 |
| GET | /api/v1/timeline | TEL-03 | Entity timeline | Admin, analyst, viewer, auditor, enterprise | entity, from, to, sources, page | paged events | 200 |
| GET | /api/v1/alerts | TEL-09 | Alerts, most urgent first | Admin, analyst, viewer, auditor, enterprise | status, severity, rule_id, entity, incident_id, since, until, sort, page, page_size | see /docs | 200 |
| POST | /api/v1/alerts/detect | TEL-09 | Run detection now | Admin, analyst, enterprise | days | see /docs | 200 |
| GET | /api/v1/alerts/{alert_id} | TEL-09 | One alert | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| PATCH | /api/v1/alerts/{alert_id} | TEL-09 | Acknowledge, dismiss or reopen an alert | Admin, analyst, enterprise | status, reason | see /docs | 200 |
| GET | /api/v1/incidents | RSP-06 | Incidents, most urgent first | Admin, analyst, viewer, auditor, enterprise | status, active, severity, assignee, q, sort, page, page_size | see /docs | 200 |
| POST | /api/v1/incidents | RSP-06 | Open an incident from alerts | Admin, analyst, enterprise | alert_ids, title | see /docs | 201 |
| GET | /api/v1/incidents/metrics | RSP-05 | Open work, time to detect and time to contain | Admin, analyst, viewer, auditor, enterprise | weeks | see /docs | 200 |
| GET | /api/v1/incidents/{incident_id} | RSP-06 | One incident: its alerts, activity and evidence | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| GET | /api/v1/incidents/{incident_id}/assignees | RSP-06 | Who the incident can be given to | Admin, analyst, enterprise | none | see /docs | 200 |
| PATCH | /api/v1/incidents/{incident_id} | RSP-06 | Move, assign, rename or close an incident | Admin, analyst, enterprise | status, resolution, assignee_id, title | see /docs | 200 |
| POST | /api/v1/incidents/{incident_id}/notes | RSP-06 | Add a note | Admin, analyst, enterprise | text | see /docs | 201 |
| POST | /api/v1/incidents/{incident_id}/evidence | RSP-06 | Keep events as evidence | Admin, analyst, enterprise | event_ids, note | see /docs | 201 |
| GET | /api/v1/supply/review | TRM-09 | New, lookalike, scripted and unpinned dependencies | Admin, analyst, viewer, auditor, enterprise | code, project_id, page, page_size | see /docs | 200 |
| GET | /api/v1/remote-tools | TRM-11 | Remote-access tools seen on hosts | Admin, analyst, viewer, auditor, enterprise | days | see /docs | 200 |
| GET | /api/v1/infrastructure | TRM-12 | Hypervisors, VPNs and edge devices | Admin, analyst, viewer, auditor, enterprise | kind | see /docs | 200 |
| DELETE | /api/v1/infrastructure | TRM-12 | Delete the infrastructure list | Admin | none | see /docs | 200 |
| GET | /api/v1/people-risk | IDN-13 | Candidates and contractors to look at | Admin, analyst, auditor, enterprise | level, page, page_size | see /docs | 200 |
| PATCH | /api/v1/people-risk/{person_id} | IDN-13 | Record what a person decided | Admin, analyst, enterprise | review, note | see /docs | 200 |
| DELETE | /api/v1/people-risk | IDN-13 | Delete every candidate and contractor record | Admin | none | see /docs | 200 |
| GET | /api/v1/playbooks | RSP-01 | Playbooks that can be run | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/playbooks/{playbook_id}/run | RSP-01 | Ask for a run, or a dry run | Admin, analyst, enterprise | incident_id, dry_run, live | see /docs | 202 |
| GET | /api/v1/runs | RSP-04 | Playbook runs, newest first | Admin, analyst, viewer, auditor, enterprise | status, incident_id, page, page_size | see /docs | 200 |
| GET | /api/v1/runs/{run_id} | RSP-04 | One run with its steps | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/runs/{run_id}/approve | RSP-03 | Approve a waiting run and start it | Admin, enterprise | none | see /docs | 200 |
| POST | /api/v1/runs/{run_id}/reject | RSP-03 | Reject a waiting run | Admin, enterprise | reason | see /docs | 200 |
| POST | /api/v1/runs/{run_id}/rollback | RSP-04 | Undo what a run changed, where possible | Admin, enterprise | reason | see /docs | 200 |
| GET | /api/v1/simulated-targets | RSP-02 | State of the simulated systems | Admin, analyst, viewer, auditor, enterprise | kind, search, page, page_size | see /docs | 200 |
| GET | /api/v1/elevations | IDN-14 | Requests for temporary privileged access | Admin, analyst, viewer, auditor, enterprise | status, page, page_size | see /docs | 200 |
| POST | /api/v1/elevations | IDN-14 | Ask for a privileged role for a limited time | Admin, analyst, enterprise | identity_id, role, scope, reason, duration_minutes | see /docs | 201 |
| POST | /api/v1/elevations/{elevation_id}/approve | IDN-14 | Approve someone else's request | Admin, enterprise | none | see /docs | 200 |
| POST | /api/v1/elevations/{elevation_id}/reject | IDN-14 | Reject a request | Admin, enterprise | reason | see /docs | 200 |
| POST | /api/v1/elevations/{elevation_id}/revoke | IDN-14 | End active access early | Admin, enterprise | reason | see /docs | 200 |
| GET | /api/v1/verifications | RSP-08 | Second-channel checks | Admin, analyst, viewer, auditor, enterprise | status, page, page_size | see /docs | 200 |
| POST | /api/v1/verifications | RSP-08 | Start a second-channel check | Admin, analyst, enterprise | request_type, subject, requested_via, note | see /docs | 201 |
| POST | /api/v1/verifications/{verification_id}/complete | RSP-08 | Record the result of the check | Admin, analyst, enterprise | channel, passed, evidence | see /docs | 200 |
| POST | /api/v1/verifications/{verification_id}/perform | RSP-08 | Do what was asked, once verified | Admin, analyst, enterprise | none | see /docs | 200 |
| GET | /api/v1/exposure | RSP-07 | Infrastructure ranked by urgency | Admin, analyst, viewer, auditor, enterprise | limit | see /docs | 200 |
| GET | /api/v1/coverage/attack | TEL-06 | ATT&CK techniques the rules cover | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| GET | /api/v1/coverage/surfaces | TEL-07 | Attack surfaces with and without logs | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| GET | /api/v1/scenarios | PLT-04 | Attack scenarios the rules are tested with | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/scenarios/{scenario_id}/replay | PLT-04 | Replay a scenario in memory and score the rules | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/scenarios/{scenario_id}/play | PLT-04 | Play a scenario into an organization as synthetic events | Admin, analyst, enterprise | none | see /docs | 200 |
| GET | /api/v1/reference-lists | TEL-05 | What the rules compare against | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/reference-lists/{name}/entries | TEL-05 | Add an entry | Admin, analyst, enterprise | value, scope, starts_at, ends_at, note | see /docs | 201 |
| DELETE | /api/v1/reference-lists/{name}/entries/{entry_id} | TEL-05 | Remove an entry | Admin, analyst, enterprise | none | none | 204 |
| GET | /api/v1/supply/projects | TRM-07 | Applications whose dependencies are known | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| POST | /api/v1/supply/projects | TRM-07 | Send in a manifest, lockfile or SBOM | Admin, analyst, enterprise | name, filename, kind, owner | see /docs | 201 |
| GET | /api/v1/supply/projects/{project_id} | TRM-07 | One application: its packages and what is wrong with them | Admin, analyst, viewer, auditor, enterprise | none | see /docs | 200 |
| DELETE | /api/v1/supply/projects/{project_id} | TRM-07 | Forget an application's dependencies | Admin | none | none | 204 |
| GET | /api/v1/supply/findings | TRM-08 | Vulnerable and malicious packages in use | Admin, analyst, viewer, auditor, enterprise | severity, q, page, page_size | see /docs | 200 |
| GET | /api/v1/supply/affected | TRM-06 | Do we use this package, or anything with this CVE? | Admin, analyst, viewer, auditor, enterprise | package, version, ecosystem, advisory | see /docs | 200 |
| GET | /api/v1/trust/affected | TRM-06 | Do we use this vendor? | Admin, analyst, viewer, auditor, enterprise | vendor | see /docs | 200 |
| GET | /api/v1/trust/revocation-plan | TRM-10 | Who does what, in which order, to cut a vendor off | Admin, analyst, viewer, auditor, enterprise | vendor | see /docs | 200 |
| GET | /api/v1/trust/revocation-plan/export | TRM-10 | The same plan as a Markdown runbook | Admin, analyst, viewer, auditor, enterprise | vendor | see /docs | 200 |
| GET | /api/v1/users/me | FND-05 | Current user, role and what they may do | Signed in | none | id, email, role, organization_id, organization_name, permissions (sorted), mfa_enabled, restriction (password_change or mfa_enrolment) | 200 |
| GET | /api/v1/users | FND-12 | List application users | Admin, enterprise | role, active, organization_id, search, page, page_size | paged users | 200 |
| POST | /api/v1/users | FND-12 | Create an application user | Admin, enterprise | email, role, password, organization_id (customers), must_change_password (optional) | user without secrets | 201 |
| GET | /api/v1/users/{user_id} | FND-12 | One application user | Admin, enterprise | none | user without secrets | 200 |
| PATCH | /api/v1/users/{user_id} | FND-12 | Change role or active state | Admin, enterprise | role, active, organization_id (customers) | user | 200 |
| POST | /api/v1/users/{user_id}/reset-password | FND-13 | Reset a password and force a change | Admin, enterprise | none | one-time temporary password | 200 |
| POST | /api/v1/users/{user_id}/reset-mfa | FND-13 | Clear a user's MFA so they enrol again | Admin, enterprise | none | user | 200 |
| POST | /api/v1/users/{user_id}/remove-sso-link | FND-16 | Remove a user's link to single sign-on | Admin, enterprise | none | see /docs | 200 |
| POST | /api/v1/imports | FND-09 | Upload and validate a data file | Admin, analyst, enterprise | file as raw body (text/csv or application/json); query import_type (identities, permissions, roles, credentials, mfa, hr, access_links), filename, strict, source_format, source (identities only) | import id, counts, row errors | 202 |
| GET | /api/v1/imports/{import_id} | FND-09 | Import status and errors | Admin, analyst, auditor, enterprise | none | status, counts, errors | 200 |
| GET | /api/v1/identities/risk | IDN-11 | Identities ranked by risk score | All roles | level, class, source, min_score, page, page_size | paged identities with a score above zero, highest first | 200 |
| GET | /api/v1/identities/risk-summary | IDN-11 | The organization's risk score | All roles | none | identities, mean score, count by level, at-risk count and percent, identities per check, weights | 200 |
| GET | /api/v1/identities/{identity_id}/risk | IDN-11 | Why one identity has its risk score | All roles | none | score, level, contributions (check, worst finding in words, severity, weight, points, finding count), no_data, weights | 200 |
| GET | /api/v1/identities/shared-accounts | IDN-08 | Accounts with a generic name or used from many devices | All roles | severity, rule, source, privileged, page, page_size | paged findings, worst first | 200 |
| GET | /api/v1/identities/shared-summary | IDN-08 | How many accounts look shared and how much data that rests on | All roles | source | applicable, flagged, by rule, by severity, with_host_data and percent, the limits in force | 200 |
| GET | /api/v1/identities/{identity_id}/shared | IDN-08 | Whether one identity looks shared | All roles | none | applicable, flagged, host_data, host_data_ambiguous, privilege, peak_hosts, findings with evidence | 200 |
| GET | /api/v1/identities/orphaned-accounts | IDN-12 | Accounts of people who left, and accounts no HR record knows | All roles | severity, rule, source, privileged, page, page_size | paged findings, worst first, with reason, recommendation and evidence | 200 |
| GET | /api/v1/identities/orphan-summary | IDN-12 | How many orphaned accounts, and whether there is a roster | All roles | source | applicable, roster_loaded, roster_records, matched, ambiguous, flagged, departed_enabled, counts by rule and severity | 200 |
| GET | /api/v1/identities/{identity_id}/orphan | IDN-12 | Whether one identity is an orphaned account | All roles | none | applicable, roster_loaded, matched, ambiguous, flagged, privileged, matched roster record, findings | 200 |
| GET | /api/v1/identities/reused-credentials | IDN-15 | Credentials whose secret is held elsewhere | All roles | environment, system, page | reuse groups, worst first | 200 |
| GET | /api/v1/identities/reuse-summary | IDN-15 | How many credentials are reused | All roles | none | counts and what they rest on | 200 |
| GET | /api/v1/identities/correlation | IDN-09 | People found in more than one directory | All roles | page | people with their accounts and links | 200 |
| GET | /api/v1/identities/correlation-candidates | IDN-09 | Proposed links with a confidence | All roles | min confidence, page | candidate pairs with reasons | 200 |
| GET | /api/v1/identities/correlation-summary | IDN-09 | Counts of people and linkable accounts | All roles | none | counts | 200 |
| POST | /api/v1/identities/correlation-decisions | IDN-09 | Say that accounts are or are not one person | Admin, analyst, enterprise | identity_id, others, decision | the decision | 200 |
| DELETE | /api/v1/identities/correlation-decisions | IDN-09 | Take back a decision | Admin, analyst, enterprise | identity_id, others | none | 200 |
| GET | /api/v1/identities/escalation-paths | IDN-10 | Identities that can reach administrator access, and how, shortest first | All roles | status (path or admin), max_length, source, page, page_size | paged: identity, steps, first hop, whole path | 200 |
| GET | /api/v1/identities/escalation-summary | IDN-10 | How many identities can reach administrator access, and what the answer rests on | All roles | none | with_path, already_admin, no_path, too_long, unknown, shortest, longest, links_loaded, max_depth | 200 |
| GET | /api/v1/identities/{identity_id}/escalation-path | IDN-10 | The shortest path from one identity to administrator access | All roles | none | status (admin, path, none, too_long, unknown), length, nodes, edges, steps in words | 200 |
| GET | /api/v1/integrations/summary | TRM-01 | Integrations by risk and kind | All roles | none | counts | 200 |
| GET | /api/v1/integrations | TRM-01 | List integrations | All roles | risk, owner, dormant, page | paged integrations | 200 |
| GET | /api/v1/integrations/findings | TRM-02 | Findings on integrations, worst first (orphaned, dormant, over-scoped) | All roles | kind, severity, page | paged findings | 200 |
| GET | /api/v1/integrations/{integration_id} | TRM-04 | Integration detail and scope risk | All roles | none | integration, scopes, findings | 200 |
| DELETE | /api/v1/integrations | TRM-01 | Delete the integration inventory | Admin | confirm=integrations | none | 200 |
| GET | /api/v1/trust/blast-radius | TRM-05 | What could be reached through a vendor or an integration | All roles | vendor, integration | see /docs | 200 |
| GET | /api/v1/trust/map | UI-05 | Owners, integrations and the data they reach, as a graph | All roles | vendor, risk, category, max_integrations | see /docs | 200 |
| GET | /api/v1/privilege-graph | UI-04 | The escalation paths as a graph to draw | All roles | identity, max_nodes | nodes, edges, truncated, total_paths, shown_paths, total_nodes | 200 |
| DELETE | /api/v1/hr-roster | IDN-12 | Delete the organization's HR roster | Admin | confirm=hr-roster | deleted | 200 |
| GET | /api/v1/identities | IDN-01 | List identities with filters | All roles | class, source, enabled, search, stale (IDN-03), sort (risk or name, IDN-11), page, page_size | paged identities with class fields, account_created, hygiene, risk_score and risk_level | 200 |
| GET | /api/v1/identities/permission-summary | IDN-04 | Excessive permissions across all identities | All roles | none | identities with grants, with findings, percent, by severity and class | 200 |
| GET | /api/v1/identities/mfa-gaps | IDN-07 | Identities with no, weak or not phishing-resistant MFA | All roles | severity, rule, source, privileged, page, page_size | paged findings, worst first | 200 |
| GET | /api/v1/identities/mfa-summary | IDN-07 | MFA coverage across identities | All roles | source | applicable, known, unknown, with and without MFA, percentages, by method, by strength | 200 |
| GET | /api/v1/identities/overdue-credentials | IDN-06 | Credentials older than their rotation limit, across identities | All roles | severity, type, source, privileged, page, page_size | paged findings, worst first then oldest | 200 |
| GET | /api/v1/identities/standing-admins | IDN-05 | Identities that hold a standing administrator role | All roles | severity, class, source, page, page_size | paged identities with findings, worst first | 200 |
| GET | /api/v1/identities/{identity_id} | IDN-01 | Identity detail | All roles | none | identity with raw_attributes, class reason and hygiene (credentials and grants arrive with IDN-04, IDN-06) | 200 |
| GET | /api/v1/identities/{identity_id}/permissions | IDN-04 | Granted against used permissions of one identity | All roles | status, page, page_size | counts, findings, one page of grants | 200 |
| GET | /api/v1/identities/{identity_id}/roles | IDN-05 | Roles of one identity and which administrator roles are standing | All roles | state, page, page_size | counts, findings with a just-in-time recommendation, one page of roles | 200 |
| GET | /api/v1/identities/{identity_id}/credentials | IDN-06 | Credentials of one identity and which are past their rotation limit | All roles | state, page, page_size | privileged flag and evidence, limit, findings with a rotate-or-delete recommendation, one page of credentials | 200 |
| GET | /api/v1/identities/{identity_id}/mfa | IDN-07 | Multi-factor methods of one identity and what is wrong with them | All roles | none | state, best method, privileged flag and evidence, finding, methods strongest first | 200 |
| POST | /api/v1/identities/classify | IDN-02 | Classify identities again (after changing sanctioned sources) | Admin, analyst, enterprise | none | examined, changed, by_class | 200 |
| GET | /api/v1/datasets | FND-11 | List the datasets held (real by source, generated) | Admin, analyst, viewer, auditor, enterprise | none | items: kind, source, identities, imports, events | 200 |
| DELETE | /api/v1/datasets | FND-11 | Purge a dataset and record the purge | Admin | kind (real or synthetic), source (real only), confirm | purge id, counts deleted | 200 |
| GET | /api/v1/organizations | FND-15 | List organizations | Admin, analyst, viewer, auditor | none | organizations with identity counts, and a total | 200 |
| POST | /api/v1/organizations | FND-15 | Create an organization | Admin | name | organization | 201 |
| GET | /api/v1/organizations/overview | FND-19 | Every organization with its accounts, data and collectors | Admin | none | items, total, staff_users | 200 |
| POST | /api/v1/organizations/onboard | FND-19 | Add an organization and its first administrator | Admin | name, admin_email | organization, admin, temporary_password (once) | 201 |
| PATCH | /api/v1/organizations/{organization_id} | FND-15 | Rename or deactivate an organization | Admin | name, active | organization | 200 |

## 14. Detection rules and rule format

| ID | Rule | Problems | MITRE technique | Data sources | Logic | Severity | Feature | Scenarios |
|---|---|---|---|---|---|---|---|---|
| DR-001 | Impossible travel login | P1 | T1078 Valid Accounts | IdP | Two successful logins for one identity from locations too far apart for the elapsed time. | High | TEL-05 | SC-02, SC-03 |
| DR-002 | MFA fatigue | P2 | T1621 MFA Request Generation | IdP | N or more MFA prompts for one user in a short window followed by an approval. | High | TEL-05 | SC-02 |
| DR-003 | Session token reuse from a new device or IP | P2 | T1550.004 Web Session Cookie | IdP, SaaS audit | Same session or token used from a second IP or device fingerprint without re-authentication. | High | TEL-05 | SC-03, SC-04 |
| DR-004 | Illicit OAuth consent grant | P2, P9 | T1528 Steal Application Access Token | IdP, SaaS audit | New OAuth grant with a high-risk scope by a non-admin or to an unknown app. | High | TEL-05 | SC-01 |
| DR-005 | OAuth app token volume spike | P9, P10 | T1528 / T1550 | SaaS audit | Integration token reads far above its baseline or from an unusual network. | High | TEL-05 | SC-01 |
| DR-006 | Help-desk reset then login from a new device | P1, P2 | T1556 / T1078 | IdP, help-desk log | Password or MFA reset followed within a short window by login from a never-seen device or location. | Critical | TEL-05 | SC-02 |
| DR-007 | Credential stuffing or brute force burst | P1 | T1110 Brute Force | IdP, VPN | Many failed logins across accounts from one source, or many from one account. | Medium | TEL-05 | SC-10 |
| DR-008 | Login with credential seen in a breach list | P1 | T1078 Valid Accounts | IdP | Successful login for an account whose credential fingerprint appears in a breach list. | High | TEL-05 | SC-03 |
| DR-009 | Privilege escalation through role or policy write | P3 | T1098 Account Manipulation | Cloud audit | Identity grants itself or another identity a higher-privilege role or edits IAM policy. | Critical | TEL-05 | SC-10 |
| DR-010 | New admin account outside change window | P3 | T1136 Create Account | IdP, cloud audit | Admin account created without a matching approved change. | High | TEL-05 | SC-02, SC-04 |
| DR-011 | Service account used interactively or from a new location | P4 | T1078.004 Cloud Accounts | Cloud audit, IdP | Machine identity performs an interactive login or acts from a never-seen network. | High | TEL-05 | SC-10 |
| DR-012 | Old privileged key used | P4 | T1552 Unsecured Credentials | Cloud audit | A privileged key older than the rotation limit is used. | Medium | TEL-05 | SC-10 |
| DR-013 | Bulk download or mass export | P9, P15 | T1530 / T1567 | SaaS audit, cloud audit | Data read or export volume far above the identity's baseline. | High | TEL-05 | SC-01, SC-11 |
| DR-014 | Archive staging then outbound transfer | P15 | T1074 / T1560 / T1567 | Endpoint, proxy | Archive creation followed by a large upload to an external service. | High | TEL-10 | SC-04, SC-09, SC-11 |
| DR-015 | Backup deletion or recovery inhibition | P15 | T1490 Inhibit System Recovery | Endpoint, cloud audit | Backup jobs, snapshots or shadow copies deleted outside maintenance. | Critical | TEL-10 | SC-04 |
| DR-016 | Security tooling or logging disabled | P12 | T1562 Impair Defenses | Endpoint, cloud audit | Agent stopped, logging disabled or detection policy relaxed. | High | TEL-05 | SC-04, SC-07 |
| DR-017 | Log clearing | P12 | T1070 Indicator Removal | Endpoint, hypervisor | Event logs cleared or deleted. | High | TEL-05 | SC-04, SC-07 |
| DR-018 | New remote-management tool installed | P11 | T1219 Remote Access Software | Endpoint | Remote access or RMM tool installed that is not on the allowlist. | High | TRM-11 | SC-06 |
| DR-019 | Hypervisor admin login from a new source | P17 | T1078 Valid Accounts | Hypervisor | Administrative login to a hypervisor from a never-seen IP or identity. | High | TEL-13 | SC-07 |
| DR-020 | Hypervisor or edge device rare outbound connection | P17 | T1071 / T1572 | Hypervisor, network | Outbound connection from infrastructure that normally has none, or to a rare destination. | High | TEL-13 | SC-07 |
| DR-021 | Clipboard paste-and-run after browsing | P14 | T1204 User Execution | Proxy, endpoint | Encoded shell command shortly after a browser visit to a lookalike or SEO-poisoned site. | High | TEL-11 | SC-03 |
| DR-022 | Admin tool from a lookalike domain | P14 | T1189 Drive-by Compromise | Proxy, endpoint | Executable downloaded from a non-vendor domain and executed by an administrator. | High | TEL-11 | SC-04 |
| DR-023 | Package install script spawns shell or network | P11 | T1195 Supply Chain Compromise | Endpoint, build logs | Package install step starts a shell or makes an unexpected outbound connection. | High | TRM-09 | SC-05 |
| DR-024 | Dependency from an unknown registry or typosquat | P11 | T1195.001 Compromise Software Dependencies | SBOM, build logs | New dependency with a near-miss name or from a non-approved source. | Medium | TRM-09 | SC-05 |
| DR-025 | Sensitive AI assistant query | P8 | T1213 Data from Information Repositories | AI platform logs | Prompt requesting credentials, secrets or network maps. | Medium | TEL-14 | SC-08 |
| DR-026 | AI service-account token spike | P7, P8 | T1078 Valid Accounts | AI platform logs | AI service account activity far above baseline or new model-job permissions. | High | TEL-14 | SC-08 |
| DR-027 | Candidate or contractor identity reuse | P16 | T1656 Impersonation | HR / vendor records | Shared device, phone, payment account or resume text across supposedly distinct people. | Medium | IDN-13 | SC-06 |
| DR-028 | Rapid multi-host authentication | P5, P6 | T1021 Remote Services | IdP, endpoint | One identity authenticates to many hosts in a short window. | High | TEL-05 | SC-04, SC-09 |
| DR-029 | Multi-surface chain inside 72 minutes | P6, P14 | Composite | Correlated incident | Identity, endpoint and cloud or SaaS activity linked to exfiltration within 72 minutes of first compromise. | Critical | TEL-08 | SC-09 |
| DR-030 | Dormant integration suddenly active | P9 | T1550 Use Alternate Authentication Material | SaaS audit | Integration inactive past the dormant threshold becomes active. | High | TRM-03 | SC-01 |

Further rules that are built in. A letter marks another way to see the same thing as the row above with that number:

| ID | Rule | MITRE technique | Severity | Type |
|---|---|---|---|---|
| DR-003B | Session used from a second address | T1550.004 Web Session Cookie | Low | threshold |
| DR-005B | Integration token used from a new country | T1550 Use Alternate Authentication Material | High | first_seen |
| DR-007B | Password spraying from one address | T1110.003 Password Spraying | Medium | threshold |
| DR-010B | Account created as an administrator without an approved change | T1136 Create Account | High | threshold |
| DR-013B | Mass export far above normal | T1567 Exfiltration Over Web Service | High | baseline |
| DR-014B | Extortion note left behind | T1657 Financial Theft | High | threshold |
| DR-015B | Shadow copies handled by a script | T1490 Inhibit System Recovery | Medium | threshold |
| DR-016B | Hypervisor settings changed outside working hours | T1562 Impair Defenses | High | threshold |
| DR-022B | Administrator ran a program from a downloaded disk image | T1553.005 Mark-of-the-Web Bypass | High | sequence |
| DR-026B | New right to run model jobs | T1098 Account Manipulation | High | threshold |
| DR-027B | Two people registered with the same phone number | T1656 Impersonation | Medium | threshold |
| DR-027C | Two people registered with the same payment account | T1656 Impersonation | Medium | threshold |
| DR-027D | Two people registered with the same resume | T1656 Impersonation | Medium | threshold |
| DR-031 | Many files encrypted by one process | T1486 Data Encrypted for Impact | Critical | threshold |
| DR-031B | One program gave many kinds of files the same new ending | T1486 Data Encrypted for Impact | High | threshold |
| DR-031C | One program gave very many files the same new ending | T1486 Data Encrypted for Impact | High | threshold |

Rule file format (YAML, validated by Pydantic; loaded with `safe_load`; anchors, aliases and files over 16 KB are refused; an unknown setting is an error, so a typo cannot silently disable a rule). Four rule types: `threshold`, `sequence`, `baseline` and `first_seen`. Every problem comes back with its YAML line.

Common settings: `id`, `name`, `severity` (info, low, medium, high, critical), `type`; optional `description`, `technique`, `detection_id` (the row above), `enabled` (default true), `tags`. Durations are `30s`, `5m`, `2h` or `1d` (1 second to 30 days). A match condition is a value, a list (any of), or a mapping with `in`, `not_in`, `not`, `prefix`, `suffix`, `contains`, `contains_all`, `any_word`, `file_name`, `at_least`, `in_list`, `not_in_list` (a reference list), `address` (external or internal), `outside_hours` or `exists`; an event with no value for the field never matches a negative condition (unknown is not read as bad or good). Fields: `action`, `outcome`, `source_type`, `source_id`, `surface`, `actor.id`, `actor.name`, `actor.type`, `target.type`, `target.id`, `src_ip`, `device_id`, `session_id`, `geo.country`, `geo.city`, `attributes.<name>`, and values worked out from the event, such as `account` (the login without its domain), `remote_tool`, `runs_unseen` or `outside_hosts`: the whole list with its meaning is `FIELDS` in `backend/src/trustgrid/detect/rule.py`.

```yaml
id: DR-007
detection_id: DR-007
name: Brute force against one account
technique: T1110 Brute Force
severity: medium
type: threshold
match: {action: login, outcome: failure}
group_by: actor.id        # one alert per value (an event without it is skipped)
threshold: 10             # events in the window (with `distinct: <field>`, different values; with `sum: <field>`, a total)
window: 5m                # `also_distinct` and `also_threshold` ask for a second count
```

```yaml
id: DR-001
name: Impossible travel login
severity: high
type: sequence
group_by: actor.id
window: 1h
steps:                    # 2 to 6, in this order, all inside the window
  - match: {action: login, outcome: success}
  - match: {action: login, outcome: success}
    different: [geo.country]   # also: same, key, count
```

```yaml
id: DR-013
name: Bulk download far above normal
severity: high
type: baseline
match: {action: [get_object, download, export]}
group_by: actor.id
bucket: 1h
history: 72               # earlier buckets that make this identity's own baseline
min_history: 24           # buckets with activity needed before judging (default: half)
sigma: 4
min_count: 50
```

```yaml
id: DR-019
name: Hypervisor sign-in from a new source
severity: high
type: first_seen
match: {source_type: hypervisor, action: login, outcome: success}
unless:
  account: {in_list: approved_changes}
group_by: device_or_source   # whose history a value is compared with
fields: [src_ip, account]    # a value of one of these that was not seen there before
history: 14d
min_history: 3d
window: 1h
```

One alert is raised per episode (a gap longer than the window ends it), not one per event; it counts all events in the episode and names up to 25. An identity with too little history is not judged by a baseline rule. A `first_seen` rule stays silent until it has seen enough history, and so does a `baseline` rule: a new installation needs some days of logs. Every rule in the two tables above is built in; DR-029 is worked out from the incident and is not a file. An admin can turn a rule off or change its numbers (`threshold`, `window`, `sigma`, `min_count`, `history`, `bucket`, `above_peak`) and working hours (`hours`, `days`, `time_zone`) through `PATCH /rules/{id}`; the file is never edited.

Acceptance for every rule: it fires on its listed scenarios, stays quiet on SC-12, has a technique ID, and has at least one unit test and one scenario test.

## 15. Playbook format

Playbooks (RSP-01) are YAML files with a fixed set of actions and no code: ordered steps, conditions, a time limit for each step and what to do after an error (`stop` or `continue`). Six are built in. A folder of your own (`TRUSTGRID_PLAYBOOKS_DIR`) can add more or replace one with the same id. Actions go to simulated systems (RSP-02) unless a real one is connected (RSP-10).

```yaml
id: PB-001
name: Contain a compromised identity
description: >
  Somebody else is using this account. Ends its sessions, asks for a new password and takes back the
  apps it let in. When the incident is critical the account is disabled as well. The person is
  locked out until the help desk has called them back.
mode: manual
trigger:
  incident_severity: [high, critical]
  surface: identity
on_error: continue
steps:
  - action: revoke_sessions
    target: ${incident.actor}
    timeout: 30s
  - action: reset_password
    target: ${incident.actor}
  - action: disable_account
    target: ${incident.actor}
    when: ${incident.severity} == 'critical'
  - action: revoke_oauth_grants
    target: ${incident.actor}
  - action: notify
    channel: analyst-queue
    message: Call the person behind ${incident.reference} back on a known number.
```

| ID | Playbook | Start | Actions |
|---|---|---|---|
| PB-001 | Contain a compromised identity | a person starts it | revoke_sessions, reset_password, disable_account, revoke_oauth_grants, notify |
| PB-002 | Cut off a compromised integration | starts by itself in `auto` mode | revoke_oauth_grants, block_address, notify |
| PB-003 | Isolate a host under fast attack | starts by itself in `auto` mode | isolate_host, revoke_sessions, disable_account, notify |
| PB-004 | Rotate a leaked or old key | a person starts it | rotate_key, block_address, notify |
| PB-005 | Hypervisor intrusion | a person starts it | notify, block_address, revoke_sessions |
| PB-006 | End a stolen session | starts by itself in `auto` mode | revoke_sessions, reset_password, notify |

`TRUSTGRID_ACTION_MODE` decides what may happen: `dry_run` (the default) only shows the plan, `approval` runs what a person approved, `auto` also lets the playbooks marked `auto` start by themselves. The engine, not the playbook, enforces the limits (RSP-03): protected and emergency accounts and administrators are never acted on, an automatic run that touches too much or comes too often is blocked, and every step records the state before and after, which makes the undo possible (RSP-04). See [ADR 0033](adr/0033-playbooks-guardrails-and-undo.md).

## 16. Scenarios and fixtures

Each scenario is code that makes its events (`backend/src/trustgrid/datagen/scenarios*.py`), each labelled as attack or benign, with the rules that must fire. The scoring harness (PLT-04) replays a scenario and reports precision and recall; the test suite fails when the recall of one drops by more than 0.05 below `scenarios/baseline.json`, or when the normal week (SC-12) raises a high alert. DR-029 is not a rule file: it is worked out from the incident (TEL-08).

| ID | Scenario | Narrative | Basis in the report | Data sources | Rules that fire | Expected outcome | Where |
|---|---|---|---|---|---|---|---|
| SC-01 | OAuth integration token abuse | A trusted sales-engagement integration is compromised; its tokens read data from downstream CRM tenants. The traffic resembles normal automation. | Report Trend 3: Salesloft/Drift case | SaaS audit, IdP | DR-004, DR-005, DR-005B, DR-013B, DR-030 | One incident; blast radius lists affected tenants; revocation plan produced. | `SC-01` in code |
| SC-02 | Help-desk social engineering to admin takeover | A caller convinces the help desk to reset MFA, then logs in from a new device and creates an admin account. | Report Trend 2 and Section 3.2: help-desk manipulation (Muddled Libra) | IdP, help-desk log | DR-001, DR-002, DR-006, DR-010 | Critical incident; playbook disables the new admin and revokes sessions. | `SC-02` in code |
| SC-03 | ClickFix to infostealer to cloud credentials | An employee pastes a command from a spoofed page; credentials and tokens are stolen and reused from a new location. | Report Section 3.1: browser attack surface | Proxy, endpoint, IdP, cloud audit | DR-001, DR-003, DR-003B, DR-008, DR-021 | Multi-surface incident across browser, endpoint, identity and cloud. | `SC-03` in code |
| SC-04 | SEO-poisoned admin tool to ransomware | An administrator downloads a trojaned tool, a domain admin runs it, the attacker moves laterally, exfiltrates data, deletes backups and deploys ransomware. | Report Section 3.1: medical technology firm case | Proxy, endpoint, IdP, cloud audit | DR-003, DR-003B, DR-010, DR-014, DR-014B, DR-015, DR-016, DR-017, DR-022, DR-028, DR-031 | Critical incident; extortion indicators; time-to-exfil computed. | `SC-04` in code |
| SC-05 | Poisoned package at build time | A malicious version of an npm package runs code at install, in several build environments. | Report Trend 3: The Malicious Package | Build logs, SBOM, endpoint | DR-023, DR-024 | Affected builds listed with the transitive dependency path. | `SC-05` in code |
| SC-06 | Fake IT worker (Wagemole style) | A remote contractor with a synthetic persona is hired, installs remote tools and accesses code repositories. | Report Trend 4: North Korea, Weaponized HR Part I | HR/vendor records, endpoint, IdP | DR-018, DR-027, DR-027B, DR-027C, DR-027D | Contractor flagged for human review with reasons. | `SC-06` in code |
| SC-07 | Hypervisor persistence (BRICKSTORM style) | An attacker compromises a virtualization platform and hides command-and-control traffic in encrypted web sessions for months. | Report Trend 4: China, edge and virtualization focus | Hypervisor, network | DR-016B, DR-017, DR-019, DR-020 | Incident on an infrastructure asset with no user endpoint involved. | `SC-07` in code |
| SC-08 | AI assistant abuse | With stolen credentials, an intruder uses an internal assistant to find runbooks, secrets and network maps. | Report Trend 1: living off the AI land | AI platform logs, IdP | DR-025, DR-026, DR-026B | Alert chain tied to one compromised identity. | `SC-08` in code |
| SC-09 | 72-minute exfiltration | Initial access, privilege escalation and data exfiltration within about an hour across three surfaces. | Report Section 3.3: velocity | IdP, endpoint, cloud audit, proxy | DR-001, DR-009, DR-014, DR-028, DR-029 | Time-to-exfil under 72 minutes flagged; automated containment path validated. | `SC-09` in code |
| SC-10 | Stale service account escalation | An over-permissioned, old service account key is used to write IAM policy and escalate. | Report Trend 2: privilege escalation and machine identities | Cloud audit, IdP | DR-007, DR-007B, DR-009, DR-011, DR-012, DR-013 | Escalation path shown on the privilege graph. | `SC-10` in code |
| SC-11 | Extortion without encryption | Data is stolen and used for extortion; nothing is encrypted. | Report Section 3.4: extortion beyond encryption | SaaS audit, endpoint, proxy | DR-013B, DR-014, DR-014B | Incident labelled data-extortion even with no encryption events. | `SC-11` in code |
| SC-12 | Benign baseline (false-positive control) | A normal week: scheduled backups, admin changes in a change window, service accounts working as designed, travel by staff. | Test design: control scenario | All sources | None | No high-severity alerts. Every false positive is a failing test. | `SC-12` in code |

The scenarios and the rules were written by the same project, so a perfect score shows that they fit together, not how they do on real attacks.

## 17. Features and acceptance tests

Each feature lists its acceptance tests as a checklist. Tick them here or track status in the workbook. Test IDs match the workbook's Test Cases sheet.

### Foundation

#### FND-01 Repo scaffolding & local tooling (Done)

As a developer, I get a repo with lint, type-check, pytest and a coverage gate so every commit is test-verified.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: Project setup
- Problems addressed: none (enabling work)
- Depends on: none
- Acceptance tests:
  - [x] **FND-01-T01** (Unit) Lint passes on a clean repo. Given: Fresh scaffold. When: Run lint and type-check. Then: Exit code 0.
  - [x] **FND-01-T02** (Unit) Coverage gate fails below threshold. Given: Threshold 85%, actual coverage 70%. When: Run the test command. Then: Non-zero exit with a clear message.

#### FND-02 Configuration management (Done)

Typed, environment-based settings with safe defaults; secrets are never committed.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: Project setup
- Problems addressed: none (enabling work)
- Depends on: none
- Acceptance tests:
  - [x] **FND-02-T01** (Unit) Loads settings from environment. Given: DB_URL set in env. When: Load settings. Then: settings.db_url equals the env value.
  - [x] **FND-02-T02** (Unit) Missing required secret fails fast. Given: JWT_SECRET unset. When: Start the app. Then: ConfigError naming the variable.
  - [x] **FND-02-T03** (Unit) Defaults are safe. Given: No env overrides. When: Load settings. Then: debug is False and CORS is not wildcard.
  - [x] **FND-02-T04** (Unit) Wildcard CORS origin is rejected. Given: Allowed origins set to *. When: Load settings. Then: ConfigError naming TRUSTGRID_ALLOWED_ORIGINS.
  - [x] **FND-02-T05** (Unit) Origins read from a comma-separated value. Given: Two origins separated by a comma. When: Load settings. Then: List of two origins.
  - [x] **FND-02-T06** (Unit) Short secret is rejected. Given: JWT secret under 32 characters. When: Load settings. Then: ConfigError naming the variable; the value is not shown.
  - [x] **FND-02-T07** (Security) Secret hidden in printed settings. Given: Valid settings loaded. When: Print or repr the settings. Then: Secret value absent.

#### FND-03 Database & migrations (Done)

Relational schema with versioned migrations and a repository layer.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: Data layer
- Problems addressed: none (enabling work)
- Depends on: FND-02
- Acceptance tests:
  - [x] **FND-03-T01** (Integration) Migrations apply on an empty DB. Given: Empty database. When: Run migrate up. Then: All expected tables exist.
  - [x] **FND-03-T02** (Integration) Migration rollback. Given: Latest migration applied. When: Run migrate down 1. Then: Last change reverted, earlier tables intact.
  - [x] **FND-03-T03** (Unit) Repository CRUD. Given: Identity repository. When: Create, read, update, delete. Then: Each operation persists and returns the expected result.
  - [x] **FND-03-T04** (Unit) Duplicate source and external id is a conflict. Given: Identity already stored. When: Add another with the same source and external id. Then: 409 conflict and nothing extra stored.
  - [x] **FND-03-T05** (Unit) Missing identity behaviour. Given: No such identity. When: get, update and delete it. Then: get returns None; update and delete raise not found.
  - [x] **FND-03-T06** (Unit) Lookup by source and external id; paging. Given: Two identities stored. When: Look up and list with limit and offset. Then: Correct identity found; paging works.
  - [x] **FND-03-T07** (Unit) Session scope rolls back on error. Given: Identity added inside a failing block. When: Block raises. Then: Nothing was stored.
  - [x] **FND-03-T08** (Unit) Event round-trips with UTC timestamp. Given: Events with offsets, geo, target and raw data. When: Store and read back. Then: Equal to the original; timestamp is aware UTC.
  - [x] **FND-03-T09** (Unit) Actor events come back oldest first. Given: Events for two actors out of order. When: List for one actor. Then: Only that actor, ordered by time.
  - [x] **FND-03-T10** (Unit) Duplicate event id is a conflict. Given: Event already stored. When: Add the same event again. Then: 409 conflict.
  - [x] **FND-03-T11** (Unit) Naive datetime refused by column type. Given: Datetime without timezone. When: Bind to the column. Then: ValueError mentioning timezone.
  - [x] **FND-03-T12** (Security) SQLite enforces foreign keys. Given: Fresh connection. When: Check PRAGMA foreign_keys. Then: Enabled.
  - [x] **FND-03-T13** (Security) Database password hidden in logged URLs. Given: URL with a password. When: Redact it. Then: Password absent; host kept; SQLite path unchanged.
  - [x] **FND-03-T14** (Integration) Upgrade is repeatable and can return to empty. Given: Upgraded database. When: Upgrade again, then downgrade to base. Then: No error; no tables left except the version table.
  - [x] **FND-03-T15** (Integration) Models and migrations do not drift. Given: Fully migrated database. When: Compare with the models. Then: No differences.
  - [x] **FND-03-T16** (Integration) Data folder created for a file database. Given: Folder does not exist (name has a space). When: Run migrations. Then: Folder and database file exist.
  - [x] **FND-03-T17** (Integration) Command line runs migrations. Given: Empty database. When: Run upgrade, downgrade and current. Then: Exit 0; revision printed.

#### FND-04 Application authentication (Done)

Users log in and receive short-lived tokens; refresh and logout supported; lockout on repeated failures.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: App security
- Problems addressed: P2
- Depends on: FND-03
- Acceptance tests:
  - [x] **FND-04-T01** (API) Valid login returns tokens. Given: User exists with a known password. When: POST /auth/login. Then: 200 and an access token expiring in 15 minutes or less.
  - [x] **FND-04-T02** (API) Wrong password rejected. Given: User exists. When: POST /auth/login with wrong password. Then: 401, no token, generic message.
  - [x] **FND-04-T03** (Security) Lockout after repeated failures. Given: 5 failed attempts. When: 6th attempt. Then: Locked out (423/429) and the event is logged.
  - [x] **FND-04-T04** (API) Expired token rejected. Given: Token past expiry. When: GET /identities. Then: 401.
  - [x] **FND-04-T05** (Unit) Passwords are hashed. Given: New user created. When: Inspect the stored value. Then: Argon2/bcrypt hash, never plaintext.
  - [x] **FND-04-T06** (Security) Unknown email looks like a wrong password. Given: One real user. When: Log in with a wrong password, then with an unknown email. Then: Same status, code and message.
  - [x] **FND-04-T07** (Security) Unknown email costs the same work. Given: Unknown email. When: Log in. Then: Exactly one password check is performed, so timing does not reveal accounts.
  - [x] **FND-04-T08** (Security) Lockout ends after the lockout period. Given: Locked account. When: Try at 14 and at 16 minutes. Then: Still locked at 14; login works at 16.
  - [x] **FND-04-T09** (Security) Success resets the failure count. Given: 4 failures. When: Succeed, then fail 4 more times. Then: Never locked.
  - [x] **FND-04-T10** (Unit) Lockout limits are configurable. Given: threshold 2. When: Fail twice. Then: Locked on the third attempt.
  - [x] **FND-04-T11** (Security) Disabled user cannot log in. Given: User disabled. When: Log in with the right password. Then: 401 generic message.
  - [x] **FND-04-T12** (Security) Disabling a user stops existing tokens. Given: Valid token. When: Disable the user, call the API. Then: 401.
  - [x] **FND-04-T13** (Security) Missing or malformed credentials rejected. Given: No header, Basic scheme, empty or junk bearer. When: Call a protected route. Then: 401 with WWW-Authenticate: Bearer in the error envelope.
  - [x] **FND-04-T14** (Security) Forged token rejected. Given: Claims copied from a real token, signed with another secret. When: Call a protected route. Then: 401.
  - [x] **FND-04-T15** (Security) Token for an unknown session rejected. Given: Correctly signed token for a session that does not exist. When: Call a protected route. Then: 401.
  - [x] **FND-04-T16** (API) Current user shows only id, email, role. Given: Logged in. When: GET /users/me. Then: Exactly those three fields.
  - [x] **FND-04-T17** (API) Refresh rotates tokens. Given: Valid refresh token. When: POST /auth/refresh. Then: New access and refresh tokens; new access token works; Cache-Control: no-store.
  - [x] **FND-04-T18** (Security) Refresh token reuse revokes the session. Given: A refresh token already used once. When: Present it again. Then: 401; the newer tokens stop working; reuse is logged.
  - [x] **FND-04-T19** (Security) Unknown or expired refresh token rejected. Given: Random token; token older than 7 days. When: Refresh. Then: 401.
  - [x] **FND-04-T20** (Security) Refresh refused for a disabled user. Given: User disabled after login. When: Refresh. Then: 401.
  - [x] **FND-04-T21** (API) Logout ends the session. Given: Logged in. When: POST /auth/logout. Then: 204; access and refresh tokens both stop working.
  - [x] **FND-04-T22** (API) Logout affects only that session. Given: Two logins for one user. When: Log out of one. Then: The other still works.
  - [x] **FND-04-T23** (Security) Logout requires authentication. Given: No token. When: POST /auth/logout. Then: 401.
  - [x] **FND-04-T24** (API) Login input validated. Given: Over-long password or missing field. When: POST /auth/login. Then: 422 and the submitted value is not echoed.
  - [x] **FND-04-T25** (Security) Login not exposed to other origins. Given: Origin https://evil.example. When: POST /auth/login. Then: No CORS allow header.
  - [x] **FND-04-T26** (Security) Old password hashes upgraded on login. Given: Hash made with weak parameters. When: Log in. Then: Stored hash replaced with current parameters.
  - [x] **FND-04-T27** (Unit) Emails normalized and unique. Given: Mixed-case email with spaces. When: Create, create again in lower case, log in in upper case. Then: Duplicate is a conflict; login is case-insensitive.
  - [x] **FND-04-T28** (Unit) Invalid emails refused. Given: Empty, no @, double @, spaces. When: Create a user. Then: ValueError.
  - [x] **FND-04-T29** (Unit) Weak password refused at creation. Given: Password under 12 characters. When: Create a user. Then: ValueError naming the minimum.
  - [x] **FND-04-T30** (Security) Failed logins never log passwords or raw emails. Given: Failed attempts. When: Read the logs. Then: No password, no email address; login_failed is logged with a short hash.
  - [x] **FND-04-T31** (Security) Malformed email gets the generic answer. Given: Malformed address. When: Log in. Then: 401 with the generic message.
  - [x] **FND-04-T32** (Integration) CLI creates a user who can log in. Given: Migrated database. When: create-user --role admin. Then: User can log in and has the admin role; password not printed.
  - [x] **FND-04-T33** (Integration) CLI refuses a weak password. Given: Migrated database. When: create-user with a short password. Then: Exit 1 and the reason.
  - [x] **FND-04-T34** (Integration) CLI refuses a duplicate email. Given: User exists. When: create-user again. Then: Exit 1, already exists.
  - [x] **FND-04-T35** (Integration) CLI explains missing migrations. Given: Empty database. When: create-user. Then: Exit 1 telling the user to run migrate upgrade.
  - [x] **FND-04-T36** (Integration) CLI rejects an empty password. Given: Nothing on stdin. When: create-user --password-stdin. Then: Exit 1.
  - [x] **FND-04-T37** (Integration) CLI prompts twice. Given: Interactive mode. When: create-user. Then: Asks twice; user created; password not printed.
  - [x] **FND-04-T38** (Integration) CLI refuses mismatched prompts. Given: Two different answers. When: create-user. Then: Exit 1, passwords do not match.
  - [x] **FND-04-T39** (Integration) CLI runs as python -m. Given: Migrated database. When: Run the module. Then: Exit 0 and the user is created.
  - [x] **FND-04-T40** (Unit) Passwords hashed with salted Argon2id. Given: A password. When: Hash it twice. Then: Argon2id strings, different each time, no plaintext; verify works.
  - [x] **FND-04-T41** (Unit) Verify tolerates bad stored values. Given: Empty, plaintext, broken or bcrypt strings. When: Verify. Then: False, never an exception.
  - [x] **FND-04-T42** (Unit) Outdated hash parameters detected. Given: Weak-parameter hash. When: Check needs_rehash. Then: True for weak, False for current.
  - [x] **FND-04-T43** (Unit) Short passwords refused. Given: 0 to 11 characters. When: Validate. Then: PasswordPolicyError.
  - [x] **FND-04-T44** (Unit) Overlong passwords refused. Given: 129 characters. When: Validate. Then: PasswordPolicyError (bounds hashing cost).
  - [x] **FND-04-T45** (Unit) Long passphrases accepted. Given: 128 characters or a spaced phrase. When: Validate. Then: Accepted; no composition rules.
  - [x] **FND-04-T46** (Unit) Access token round trip. Given: Issue with 15 minutes. When: Decode. Then: Same user and session; expiry minus issue time is 15 minutes.
  - [x] **FND-04-T47** (Security) Expired token refused. Given: Token at 10:00. When: Decode at 10:15:01. Then: InvalidAccessTokenError.
  - [x] **FND-04-T48** (Security) Wrong-secret token refused. Given: Different secret. When: Decode. Then: InvalidAccessTokenError.
  - [x] **FND-04-T49** (Security) Unsigned (alg none) token refused. Given: Token with no signature. When: Decode. Then: InvalidAccessTokenError.
  - [x] **FND-04-T50** (Security) Token missing a required claim refused. Given: Each of sub, sid, jti, exp, iat, iss removed. When: Decode. Then: InvalidAccessTokenError.
  - [x] **FND-04-T51** (Unit) Garbage token refused. Given: Empty, junk or Bearer-prefixed text. When: Decode. Then: InvalidAccessTokenError.

#### FND-05 Application RBAC (Done)

admin / analyst / viewer roles enforced on every endpoint.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: App security
- Problems addressed: P3
- Depends on: FND-04
- Acceptance tests:
  - [x] **FND-05-T01** (API) Viewer cannot modify. Given: Role is viewer. When: POST /playbooks/{id}/run. Then: 403.
  - [x] **FND-05-T02** (API) Analyst can triage alerts. Given: Role is analyst. When: PATCH /alerts/{id}. Then: 200.
  - [x] **FND-05-T03** (API) Settings are admin-only. Given: Role is analyst. When: PUT /settings. Then: 403.
  - [x] **FND-05-T04** (API) Full role by action matrix. Given: 3 roles, 4 stand-in routes. When: Call every combination. Then: Allowed only where the role is high enough; admin can do everything.
  - [x] **FND-05-T05** (Security) No login is 401, not 403. Given: No or junk token. When: Call a role-protected route. Then: 401, never 403.
  - [x] **FND-05-T06** (Security) 403 uses the envelope and hides the rule. Given: Viewer calls an admin route. When: PUT /settings. Then: code forbidden with request id; no role names in the body.
  - [x] **FND-05-T07** (Security) Denied requests are logged. Given: Viewer calls an admin route with a token in the query. When: PUT /settings?token=.... Then: access_denied with user, role, required role, method, path; no query or token.
  - [x] **FND-05-T08** (Security) Role checked before the body. Given: Viewer sends an invalid body. When: PUT /settings. Then: 403, not a 422 that describes the schema.
  - [x] **FND-05-T09** (Security) Role changes apply to existing tokens. Given: Viewer token. When: Promote to analyst, then demote. Then: Allowed after promotion, denied after demotion, same token.
  - [x] **FND-05-T10** (Unit) Role hierarchy. Given: Each pair of roles. When: has_at_least. Then: viewer < analyst < admin.
  - [x] **FND-05-T11** (Security) Every real route is public by decision or protected. Given: The real app. When: Scan all routes. Then: None unprotected.
  - [x] **FND-05-T12** (Security) Public route list is deliberate. Given: PUBLIC_ROUTES. When: Compare. Then: Exactly health, login, refresh.
  - [x] **FND-05-T13** (Security) Unprotected route detected. Given: Routes added without access control. When: Scan and assert. Then: Both are listed and the assertion raises.
  - [x] **FND-05-T14** (Unit) require_role counts as protection. Given: Routes using require_role. When: Scan. Then: None unprotected.
  - [x] **FND-05-T15** (Unit) Stale public entry is an error. Given: Public list naming a route that does not exist. When: Assert. Then: UnprotectedRouteError.
  - [x] **FND-05-T16** (Security) Guard inspects real routes (no vacuous pass). Given: The real app. When: List discovered routes. Then: Health, login, refresh, logout, me are all seen.
  - [x] **FND-05-T17** (Security) Raw and mounted routes flagged. Given: Plain Starlette route and a mounted app. When: Scan. Then: Both flagged.
  - [x] **FND-05-T18** (Security) App refuses to start with an open route. Given: An open route added to a real router. When: create_app. Then: UnprotectedRouteError naming the route.

#### FND-06 Immutable audit log (Done)

Every state-changing action is recorded with actor, time, before and after.

- Priority: P1 (Important) | Sprint: S1 | Layer: Backend | Module: App security
- Problems addressed: P12
- Depends on: FND-04
- Acceptance tests:
  - [x] **FND-06-T01** (Integration) State change is audited. Given: Admin disables a rule. When: PATCH /rules/{id}. Then: Audit row with actor, action, before, after, timestamp.
  - [x] **FND-06-T02** (Security) Audit log is immutable. Given: Audit rows exist. When: Try to update or delete through the API. Then: Rejected; no such endpoint exists.
- Notes: Built as: an append-only table with a SHA-256 hash per row and one digest over all of them; the application never updates or deletes, and SQLite triggers refuse it. `GET /audit/verify` finds edited rows and gaps. Every changing route is either listed as audited (with the action it writes) or listed with the reason it is not; the app refuses to start with a changing route on neither list. See ADR 0019.

#### FND-07 Error handling & structured logging (Done)

Consistent error envelope, structured logs, request correlation IDs.

- Priority: P1 (Important) | Sprint: S0 | Layer: Backend | Module: Project setup
- Problems addressed: none (enabling work)
- Depends on: none
- Acceptance tests:
  - [x] **FND-07-T01** (API) Consistent error envelope. Given: Invalid payload. When: POST /imports. Then: 422 with code, message, details and request_id.
  - [x] **FND-07-T02** (Unit) Correlation ID propagated. Given: Request carries X-Request-ID. When: Handle the request. Then: Same ID in logs and response header.
  - [x] **FND-07-T03** (API) Request ID generated when absent. Given: Request without X-Request-ID. When: Handle the request. Then: A unique 32-character ID in the header and error body.
  - [x] **FND-07-T04** (Security) Unsafe request ID replaced. Given: X-Request-ID with markup, spaces or 200 characters. When: Handle the request. Then: Replaced by a generated ID; the unsafe value is never logged.
  - [x] **FND-07-T05** (API) AppError maps to its status and code. Given: Route raises NotFoundError. When: Request. Then: 404 with code not_found and the safe message.
  - [x] **FND-07-T06** (API) Unknown route uses the envelope. Given: Request for a path that does not exist. When: Request. Then: 404 envelope with code not_found.
  - [x] **FND-07-T07** (API) Unexpected error returns a generic 500. Given: Route raises an exception with sensitive text. When: Request. Then: 500 internal_error; no internals in the body; traceback logged with the request ID.
  - [x] **FND-07-T08** (Unit) Logs are JSON lines with level and UTC timestamp. Given: Logging configured. When: Log an event. Then: One JSON line with event, level, timestamp ending in Z and extra fields.
  - [x] **FND-07-T09** (Unit) Log level is respected. Given: Level set to WARNING. When: Log info and warning. Then: Only the warning is written.
  - [x] **FND-07-T10** (Security) Query string not logged. Given: Request with ?token=abc123. When: Handle the request. Then: Token absent from logs; path logged without the query.
  - [x] **FND-07-T11** (Unit) Access log has the expected fields. Given: Any request. When: Handle the request. Then: method, path, status, duration_ms and request_id logged.
  - [x] **FND-07-T12** (Security) Validation errors do not echo submitted values. Given: Invalid payload containing a secret-like value. When: POST the payload. Then: 422 body does not contain the submitted value.
  - [x] **FND-07-T13** (API) Wrong method keeps its headers in the envelope. Given: POST to a GET-only route. When: Request. Then: 405 with code method_not_allowed and the Allow header.
  - [x] **FND-07-T14** (Unit) Server startup and shutdown pass through. Given: App started with lifespan events. When: Start the app and send a request. Then: Works; non-HTTP events are not blocked.
  - [x] **FND-07-T15** (Unit) Error after the response started is logged. Given: Streaming response fails after sending data. When: Request. Then: unhandled_error logged with the request ID and path.

#### FND-08 Common event schema (Done)

Canonical normalized event model (actor, action, target, source IP, surface, timestamp) with validation.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: Data layer
- Problems addressed: P13
- Depends on: FND-02
- Acceptance tests:
  - [x] **FND-08-T01** (Unit) Valid event accepted. Given: Event with all required fields. When: Validate. Then: Passes.
  - [x] **FND-08-T02** (Unit) Missing timestamp rejected. Given: Event without a timestamp. When: Validate. Then: ValidationError naming the field.
  - [x] **FND-08-T03** (Unit) Timestamps normalized to UTC. Given: Timestamp with +05:30 offset. When: Normalize. Then: Stored as UTC ISO-8601.
  - [x] **FND-08-T04** (Unit) Surface enum enforced. Given: surface = "banana". When: Validate. Then: Rejected.
  - [x] **FND-08-T05** (Unit) Timestamp without timezone is rejected. Given: ts has no offset. When: Validate. Then: ValidationError on ts (ambiguous time).
  - [x] **FND-08-T06** (Unit) Invalid source IP is rejected. Given: src_ip = 999.1.1.1. When: Validate. Then: ValidationError on src_ip.
  - [x] **FND-08-T07** (Unit) Unknown top-level field is rejected. Given: Extra field outside attributes. When: Validate. Then: ValidationError naming the field.
  - [x] **FND-08-T08** (Unit) Action must be lower snake case. Given: action = Mfa Reset. When: Validate. Then: ValidationError on action.
  - [x] **FND-08-T09** (Unit) Ids assigned and unique. Given: Two events without ids. When: Create. Then: Different UUID strings.
  - [x] **FND-08-T10** (Unit) JSON round trip. Given: A fully populated event. When: Dump to JSON and load back. Then: Equal to the original.
  - [x] **FND-08-T11** (Unit) Any timezone keeps the same instant (property test). Given: Random aware datetimes in any timezone. When: Validate. Then: Same instant, stored as UTC.
  - [x] **FND-08-T12** (Unit) Ambiguous local time keeps its instant. Given: 01:30 during the repeated daylight-saving hour. When: Validate. Then: Correct UTC instant.

#### FND-09 Data import & validation (Done)

Upload CSV/JSON; schema validation, row-level error report, idempotent re-import.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Full-stack | Module: Data layer
- Problems addressed: P5
- Depends on: FND-03
- Acceptance tests:
  - [x] **FND-09-T01** (API) Valid CSV imports. Given: 100-row valid identities CSV. When: POST /imports. Then: 100 created, 0 errors.
  - [x] **FND-09-T02** (API) Row-level errors reported. Given: CSV with 3 bad rows. When: POST /imports. Then: 3 errors listed with row numbers.
  - [x] **FND-09-T03** (Integration) Re-import is idempotent. Given: Same file imported twice. When: Import again. Then: No duplicates; second run reports updated or unchanged.
  - [x] **FND-09-T04** (Security) Oversize or malicious file. Given: 100 MB file, and CSV cells starting with =. When: Import. Then: Oversize rejected; formula cells neutralized.

#### FND-10 Synthetic data generator (Done)

Deterministic, seeded generator for identities, integrations, logs and attack scenarios. Provides the fixtures for TDD.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: Test support
- Problems addressed: P12
- Depends on: FND-08
- Acceptance tests:
  - [x] **FND-10-T01** (Unit) Deterministic output. Given: seed = 42. When: Generate twice. Then: Identical datasets.
  - [x] **FND-10-T02** (Unit) Scenario injection. Given: Scenario SC-01 selected. When: Generate. Then: Contains the scripted attack events at known timestamps.
  - [x] **FND-10-T03** (Unit) Realistic volume. Given: Profile = medium. When: Generate. Then: Identity and event counts within configured bounds.
  - [x] **FND-10-T04** (Unit) Benign noise included. Given: Any scenario. When: Generate. Then: Background events outnumber attack events per configured ratio.

#### FND-11 Real-data mode & privacy controls (Done)

Imported real data stays local: stored in a configured data directory, no outbound network calls by default, personal data masked in logs, datasets can be purged, imported vs generated data flagged.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Data privacy
- Problems addressed: P12
- Depends on: FND-09
- Acceptance tests:
  - [x] **FND-11-T01** (Security) Real data stays in the data directory. Given: A real import file. When: Import. Then: Stored only under the configured data directory.
  - [x] **FND-11-T02** (Security) No outbound network by default. Given: Default config. When: Run import and detect with sockets blocked. Then: Completes with no network call attempted.
  - [x] **FND-11-T03** (Security) Personal data masked in logs. Given: Records containing emails and IPs. When: Process at debug log level. Then: Logs contain masked values only.
  - [x] **FND-11-T04** (Unit) Dataset purge. Given: An imported real dataset. When: Purge that dataset. Then: All its records removed and the purge audited.
  - [x] **FND-11-T05** (Unit) Real vs synthetic flag. Given: One imported file and one generated file. When: Store both. Then: Imported has synthetic false, generated has synthetic true.

#### FND-12 Application user management (Done)

Admins create, list, change the role of, disable and re-enable application users through the API; the last admin cannot be removed.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: App security
- Problems addressed: P3
- Depends on: FND-05
- Acceptance tests:
  - [x] **FND-12-T01** (API) Admin creates a user. Given: Admin token. When: POST /users with email, role and a strong password. Then: 201; the response has id, email, role and active, and never a password or hash.
  - [x] **FND-12-T02** (API) Only an admin can manage users. Given: Analyst and viewer tokens. When: POST, GET and PATCH /users. Then: 403 for each; 401 without a token.
  - [x] **FND-12-T03** (API) A role change takes effect at once. Given: A viewer with a valid token. When: Admin sets the role to analyst. Then: The same token passes analyst routes with no new login.
  - [x] **FND-12-T04** (API) Disabling blocks the user. Given: An active user with a live session. When: Admin sets active to false. Then: The old token gets 401, login fails and the sessions are revoked.
  - [x] **FND-12-T05** (API) The last admin is protected. Given: Exactly one active admin. When: That admin demotes or disables themself. Then: 409 and nothing changes.
  - [x] **FND-12-T06** (API) Duplicate and weak input are rejected. Given: An existing email (in another letter case) and a weak password. When: POST /users. Then: 409 for the duplicate; 422 for the weak password.
  - [x] **FND-12-T07** (API) The list is paged and filtered. Given: 30 users. When: GET /users?role=viewer&page=2. Then: The right page and total; no secrets in any row.
  - [x] **FND-12-T08** (Security) No secret leaves the API or the logs. Given: Any /users response and the log. When: Inspect them. Then: No password or hash in either; no raw email address in the log.

#### FND-13 Account security: passwords, MFA and sessions (Done)

Users change their own password, enrol an authenticator app (TOTP) with recovery codes, and list and revoke their sessions. Admins reset passwords and MFA. MFA can be required by role.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: App security
- Problems addressed: P2
- Depends on: FND-04, FND-12
- Acceptance tests:
  - [x] **FND-13-T01** (API) Change own password. Given: A signed-in user. When: POST /auth/password with the right current and a strong new password. Then: 204; the old password stops working and the other sessions are revoked.
  - [x] **FND-13-T02** (API) A wrong current password is refused. Given: A signed-in user. When: POST /auth/password with a wrong current password. Then: 401; it counts toward lockout; nothing changes.
  - [x] **FND-13-T03** (API) An admin reset forces a change. Given: Admin resets a user's password and sees a one-time temporary password once. When: The user logs in with it. Then: Only the change-password call is allowed until a new password is set.
  - [x] **FND-13-T04** (API) Enrol an authenticator app. Given: A signed-in user. When: POST /auth/mfa/setup, then /auth/mfa/confirm with a valid code. Then: The secret and recovery codes are shown once; MFA is active only after the confirm.
  - [x] **FND-13-T05** (API) Login needs the second step. Given: A user with MFA enabled. When: Log in with the correct password. Then: 200 with mfa_required and a short-lived challenge and no tokens; tokens only after POST /auth/mfa/verify with a valid code.
  - [x] **FND-13-T06** (API) A wrong or reused code is refused. Given: A user with MFA. When: Send a wrong code, then a code already used. Then: 401 each time; each counts toward lockout; a used code is not accepted again.
  - [x] **FND-13-T07** (API) MFA can be required by role. Given: TRUSTGRID_REQUIRE_MFA_FOR=admin. When: An admin without MFA logs in. Then: Only the enrolment calls are allowed until MFA is active.
  - [x] **FND-13-T08** (API) Recovery codes work once. Given: A user with recovery codes. When: Log in with a recovery code, then again with the same one. Then: The first works; the second is refused.
  - [x] **FND-13-T09** (API) Sessions can be listed and revoked. Given: A user with two sessions. When: GET /auth/sessions, then DELETE one. Then: That session's tokens get 401; the other still works.
  - [x] **FND-13-T10** (API) An admin can reset a user's MFA. Given: A user who lost their device. When: Admin calls POST /users/{id}/reset-mfa. Then: MFA is cleared, the user must enrol again, and the reset is recorded.
  - [x] **FND-13-T11** (Security) MFA secrets are protected. Given: A stored MFA secret. When: Inspect the database, the responses and the log. Then: Encrypted with a key from configuration; never returned after setup; never logged.

#### FND-14 Role and permission model (Done)

Replace the admin > analyst > viewer ladder with a permission matrix, and add the auditor (read-only with audit access) and customer (own organization only) roles. Existing behaviour does not change.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: App security
- Problems addressed: P3
- Depends on: FND-05
- Acceptance tests:
  - [x] **FND-14-T01** (Unit) One matrix is the source of truth. Given: Roles admin, analyst, viewer, auditor and customer. When: Read the matrix. Then: Each role maps to a fixed set of permissions; admin has all; customer has only customer-safe ones.
  - [x] **FND-14-T02** (API) The three existing roles behave as before. Given: Every FND-05 test. When: Run them unchanged. Then: Same results.
  - [x] **FND-14-T03** (API) Auditor is read-only with audit access. Given: An auditor token. When: GET /audit-log, then POST /imports. Then: 200, then 403.
  - [x] **FND-14-T04** (Integration) A route with no permission refuses to start. Given: A route declared without a permission. When: Start the app. Then: Startup fails and names the route.
  - [x] **FND-14-T05** (API) An unknown role fails closed. Given: A user whose role is not in the matrix. When: Any request. Then: Refused and logged.
  - [x] **FND-14-T06** (API) A customer is denied by default. Given: A customer token. When: Call every route not marked customer-safe (a guard test lists the routes). Then: 403 on all of them.

#### FND-15 Organizations and the customer role (Done)

Data belongs to an organization. Platform staff work across organizations; a customer user sees only their own organization's data, read-only. Lets one deployment serve several customers without mixing their data.

- Priority: P1 (Important) | Sprint: S2 | Layer: Backend | Module: App security
- Problems addressed: P3, P10
- Depends on: FND-14
- Acceptance tests:
  - [x] **FND-15-T01** (API) Admin creates and lists organizations. Given: An admin token. When: POST and GET /organizations. Then: 201 and a list with counts; analyst, viewer and customer cannot create (403).
  - [x] **FND-15-T02** (API) A customer sees only their own organization. Given: Two organizations with identities; a customer of A. When: GET /identities. Then: Only A's identities, in the rows, the totals and the filters.
  - [x] **FND-15-T03** (API) Another organization's object is a 404. Given: A customer of A and an id from B. When: GET /identities/{id}. Then: 404, with the same body as an id that does not exist.
  - [x] **FND-15-T04** (API) Summaries never leak counts. Given: A customer of A. When: GET the summary, dataset and MFA summary endpoints. Then: Numbers cover A only.
  - [x] **FND-15-T05** (API) A customer is read-only. Given: A customer token. When: POST /imports and PATCH anything. Then: 403.
  - [x] **FND-15-T06** (API) Imports go into an organization. Given: An analyst names organization B. When: POST /imports with the X-Organization header naming B. Then: The identities belong to B; the same file into A makes separate records.
  - [x] **FND-15-T07** (Integration) Purge is per organization. Given: Data in A and B. When: Purge A's dataset. Then: B is untouched.
  - [x] **FND-15-T08** (Security) Every query is scoped. Given: The repository layer. When: A guard test inspects every query on a table that holds organization data. Then: It fails if one has no organization filter.

#### FND-16 Single sign-on (OpenID Connect)

Optional sign-in through an OpenID Connect provider (Entra ID, Okta, Google). Roles come from group claims. Off by default, and used only when external calls are allowed.

- Priority: P2 (Stretch) | Sprint: S7 | Layer: Backend | Module: App security
- Problems addressed: P2
- Depends on: FND-13, FND-14
- Acceptance tests:
  - [ ] **FND-16-T01** (Unit) The ID token is validated. Given: Tokens with a wrong signature, issuer, audience or nonce, and an expired one. When: Validate each. Then: All are rejected; a valid token is accepted.
  - [ ] **FND-16-T02** (API) A group claim sets the role. Given: A group-to-role mapping. When: The callback arrives with the admin group. Then: The user is created or updated as admin; a user in no mapped group gets no access.
  - [ ] **FND-16-T03** (API) State is checked. Given: A callback with a missing or wrong state. When: GET /auth/sso/callback. Then: 400 and no session.
  - [ ] **FND-16-T04** (API) SSO can be enforced. Given: Enforcement on. When: POST /auth/login. Then: 403 for everyone except the listed break-glass local admins.

#### FND-17 Enterprise administrator role (Done)

An outside organization runs itself: its own administrator manages its people, data and collectors, and can never see or touch another organization or the platform.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: App security
- Problems addressed: P3, P10
- Depends on: FND-14, FND-15
- Acceptance tests:
  - [x] **FND-17-T01** (Unit) The role holds no platform permission. Given: The permission matrix. When: Read the enterprise role. Then: No organizations, rules, purge or audit-log permission.
  - [x] **FND-17-T02** (API) Only their own organization's users. Given: Two organizations with users. When: GET /users and /users/{id}. Then: Only their own; another organization's user is a 404.
  - [x] **FND-17-T03** (API) New users join their organization. Given: An enterprise administrator. When: POST /users. Then: The user belongs to that organization, even with none named.
  - [x] **FND-17-T04** (API) Never platform staff. Given: An enterprise administrator. When: Create or change a user to a staff role. Then: 403.
  - [x] **FND-17-T05** (API) No moving between organizations. Given: A user of A. When: PATCH organization_id to B. Then: Refused.
  - [x] **FND-17-T06** (API) Cannot lock themselves out. Given: An enterprise administrator. When: Demote, disable or reset themselves. Then: 409.
  - [x] **FND-17-T07** (API) The header cannot widen the scope. Given: An administrator of A. When: Send X-Organization naming B. Then: Only A's data, or a refusal.
  - [x] **FND-17-T08** (API) Needs an active organization. Given: No organization, or a disabled one. When: Create or use the account. Then: Refused.

#### FND-18 Sign-in portals (Done)

One sign-in service with an admin, an enterprise and a customer door. An account signs in only at its own; the shared door takes everyone.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: App security
- Problems addressed: P2, P3
- Depends on: FND-04, FND-17
- Acceptance tests:
  - [x] **FND-18-T01** (API) Each account at its own portal. Given: An account of each kind. When: Log in at every portal. Then: 200 at its own and at the shared one, 403 wrong_portal elsewhere.
  - [x] **FND-18-T02** (Security) The portal is named only after a right password. Given: A wrong password at the wrong portal. When: POST /auth/login. Then: The same 401 as any wrong password.
  - [x] **FND-18-T03** (Security) No fresh guesses. Given: An account with MFA. When: Use the wrong portal between code guesses. Then: The count of guesses is not reset.
  - [x] **FND-18-T04** (API) Unknown portal. Given: portal=root. When: POST /auth/login. Then: 422.

#### FND-19 Enterprise onboarding and platform console (Done)

A platform administrator sees every organization in one place, and adds one together with its first administrator in a single step.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: App security
- Problems addressed: P3, P10
- Depends on: FND-17
- Acceptance tests:
  - [x] **FND-19-T01** (API) Onboarding. Given: A name and an email. When: POST /organizations/onboard. Then: Organization, enterprise administrator and a one-time password.
  - [x] **FND-19-T02** (API) All or nothing. Given: An email that is taken. When: POST /organizations/onboard. Then: 409 and no organization is left behind.
  - [x] **FND-19-T03** (API) Counts per organization. Given: Organizations with data. When: GET /organizations/overview. Then: Accounts, identities, events, collectors and failures of each.
  - [x] **FND-19-T04** (API) Platform administrators only. Given: Every other role. When: Call both. Then: 403.

### Identity Fabric

#### IDN-01 Identity inventory ingestion (Done)

Ingest users, service accounts, API keys and AI agents from multiple directories into one inventory.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Inventory
- Problems addressed: P4, P5
- Depends on: FND-09
- Acceptance tests:
  - [x] **IDN-01-T01** (Integration) Multi-source merge. Given: AD export and cloud export. When: Ingest both. Then: Inventory holds both with a source tag.
  - [x] **IDN-01-T02** (Unit) Duplicate record handling. Given: Same identity ID twice. When: Ingest. Then: One record, updated.
  - [x] **IDN-01-T03** (Unit) Unknown fields preserved. Given: Extra attributes in the file. When: Ingest. Then: Stored in raw_attributes.

#### IDN-02 Identity classification (Done)

Classify each identity as human, machine, AI agent or shadow (unsanctioned).

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Inventory
- Problems addressed: P4
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-02-T01** (Unit) Service account is machine. Given: Name svc-backup, no interactive logon. When: Classify. Then: machine.
  - [x] **IDN-02-T02** (Unit) AI agent classified. Given: Token owner marked assistant/bot. When: Classify. Then: ai_agent.
  - [x] **IDN-02-T03** (Unit) Shadow identity flagged. Given: Account in no sanctioned directory or HR roster. When: Classify. Then: shadow.
  - [x] **IDN-02-T04** (Unit) Normal employee is human. Given: Standard employee record. When: Classify. Then: human.

#### IDN-03 Stale & dormant account detection (Done)

Flag accounts unused for a configurable number of days (default 60), prioritizing privileged ones.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Hygiene
- Problems addressed: P3, P12
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-03-T01** (Unit) Boundary: exactly at threshold. Given: Last login exactly 60 days ago. When: Evaluate. Then: Flagged (rule is 60 days or more).
  - [x] **IDN-03-T02** (Unit) Active account not flagged. Given: Last login 5 days ago. When: Evaluate. Then: Not flagged.
  - [x] **IDN-03-T03** (Unit) Privileged never-used account. Given: Admin created 90 days ago, never logged in. When: Evaluate. Then: Flagged high severity.
  - [x] **IDN-03-T04** (Unit) Threshold is configurable. Given: Threshold 30, last login 45 days ago. When: Evaluate. Then: Flagged.

#### IDN-04 Excessive permission analysis (Done)

Compare granted vs used permissions; flag unused privileges and over-scoped roles.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Hygiene
- Problems addressed: P3
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-04-T01** (Unit) Unused permissions identified. Given: 20 granted, 3 used in 90 days. When: Analyze. Then: 17 unused permissions listed.
  - [x] **IDN-04-T02** (Unit) Wildcard permission flagged. Given: Policy grants *:*. When: Analyze. Then: Critical finding.
  - [x] **IDN-04-T03** (Unit) Least-privilege identity is clean. Given: Granted equals used. When: Analyze. Then: No finding.
  - [x] **IDN-04-T04** (Integration) Org-level summary. Given: 1,000 seeded identities. When: Analyze all. Then: Percent with excessive permissions computed.

#### IDN-05 Standing admin detection (Done)

Find permanent admin roles and recommend just-in-time elevation.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Hygiene
- Problems addressed: P1, P3
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-05-T01** (Unit) Permanent admin flagged. Given: Admin role with no expiry. When: Detect. Then: Finding raised.
  - [x] **IDN-05-T02** (Unit) Time-bound admin not flagged. Given: Admin role expires in 2 hours. When: Detect. Then: No finding.
  - [x] **IDN-05-T03** (Unit) Break-glass account allowlisted. Given: Account in break-glass list. When: Detect. Then: Informational only.

#### IDN-06 Credential age & rotation checker (Done)

Flag privileged credentials and keys older than 90 days (configurable).

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Hygiene
- Problems addressed: P4
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-06-T01** (Unit) Privileged key at 91 days. Given: Privileged key age 91 days, limit 90. When: Check. Then: Flagged.
  - [x] **IDN-06-T02** (Unit) Privileged key at 89 days. Given: Key age 89 days. When: Check. Then: Not flagged.
  - [x] **IDN-06-T03** (Unit) Non-privileged limit differs. Given: Non-privileged key 120 days, limit 180. When: Check. Then: Not flagged.

#### IDN-07 MFA coverage & strength report (Done)

Per-user MFA method; flag no MFA, SMS or push-only; admins without phishing-resistant MFA.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Backend | Module: Authentication
- Problems addressed: P1, P2
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-07-T01** (Unit) Admin without phishing-resistant MFA. Given: Admin using TOTP. When: Evaluate. Then: Flagged.
  - [x] **IDN-07-T02** (Unit) FIDO2 admin compliant. Given: Admin using FIDO2. When: Evaluate. Then: Compliant.
  - [x] **IDN-07-T03** (Unit) SMS MFA is weak. Given: User using SMS. When: Evaluate. Then: Weak-MFA finding.
  - [x] **IDN-07-T04** (Unit) Coverage percentage. Given: 80 of 100 users have MFA. When: Report. Then: 80% overall with breakdown by method.

#### IDN-08 Shared & generic account detection (Done)

Detect generic names and accounts used interactively from many hosts or people.

- Priority: P1 (Important) | Sprint: S2 | Layer: Backend | Module: Hygiene
- Problems addressed: P1, P3
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-08-T01** (Unit) Generic name pattern. Given: Accounts named admin, shared-ops. When: Detect. Then: Flagged.
  - [x] **IDN-08-T02** (Unit) Interactive use from many hosts. Given: One human account on 6 hosts in a day. When: Detect. Then: Flagged.
  - [x] **IDN-08-T03** (Unit) Expected machine fan-out not flagged. Given: Machine account on many hosts. When: Detect. Then: Not flagged as shared.

#### IDN-09 Cross-directory identity correlation (Done)

Link the same person or service across AD, IdP, cloud and SaaS (fuzzy matching) to expose silos.

- Priority: P1 (Important) | Sprint: S2 | Layer: Backend | Module: Correlation
- Problems addressed: P5
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-09-T01** (Unit) Exact email match links. Given: Same email in AD and the IdP. When: Correlate. Then: One unified identity.
  - [x] **IDN-09-T02** (Unit) Fuzzy match proposes link. Given: j.smith and john.smith. When: Correlate. Then: Candidate link with a confidence score.
  - [x] **IDN-09-T03** (Unit) False merge avoided. Given: Two different people with similar names. When: Correlate. Then: Not merged below the threshold.
  - [x] **IDN-09-T04** (Unit) Manual unlink persists. Given: Analyst unlinks two records. When: Re-run correlation. Then: They stay unlinked.
- Notes: Built as: people are found on request from exact email and from names (accents and case ignored); only the analyst's link/unlink decisions are stored. A candidate below the confidence threshold is shown as a candidate, never merged. See ADR 0020.

#### IDN-10 Privilege escalation path finder (Done)

Build an identity-role-resource graph and find the shortest path from a low-privilege identity to admin.

- Priority: P1 (Important) | Sprint: S2 | Layer: Backend | Module: Graph
- Problems addressed: P3
- Depends on: IDN-04
- Acceptance tests:
  - [x] **IDN-10-T01** (Unit) Direct path. Given: User holds the admin role. When: Find path. Then: Path length 1.
  - [x] **IDN-10-T02** (Unit) Multi-hop path. Given: user to group to role to policy-write to admin. When: Find path. Then: Shortest path returned with edges.
  - [x] **IDN-10-T03** (Unit) No path. Given: Isolated identity. When: Find path. Then: Empty result.
  - [x] **IDN-10-T04** (Unit) Cycle safe. Given: Circular group nesting. When: Find path. Then: Terminates.
  - [x] **IDN-10-T05** (Performance) Large graph. Given: 50,000 nodes. When: Find path. Then: Completes in under 2 seconds.

#### IDN-11 Identity risk score (Done)

Weighted, explainable risk score per identity and for the organization.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: Risk
- Problems addressed: P1, P3, P4
- Depends on: IDN-03, IDN-04, IDN-05, IDN-06, IDN-07
- Acceptance tests:
  - [x] **IDN-11-T01** (Unit) Score is deterministic. Given: Same inputs. When: Compute twice. Then: Same score.
  - [x] **IDN-11-T02** (Unit) Score is explainable. Given: Identity with 3 findings. When: Compute. Then: Returns contributing factors with weights.
  - [x] **IDN-11-T03** (Unit) Score bounds. Given: Any identity. When: Compute. Then: Between 0 and 100.
  - [x] **IDN-11-T04** (Unit) Weights configurable. Given: Change one weight. When: Recompute. Then: Score changes accordingly.

#### IDN-12 Orphaned account detection (Done)

Use an HR roster to flag active accounts of departed staff and accounts with no HR match.

- Priority: P1 (Important) | Sprint: S2 | Layer: Backend | Module: Hygiene
- Problems addressed: P3, P4
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-12-T01** (Unit) Departed but active. Given: HR says left 10 days ago, account enabled. When: Detect. Then: Critical finding.
  - [x] **IDN-12-T02** (Unit) Departed and disabled. Given: Account disabled. When: Detect. Then: No finding.
  - [x] **IDN-12-T03** (Unit) No HR match. Given: Account with no HR record. When: Detect. Then: Flagged as unmatched.

#### IDN-13 Hiring & contractor identity risk

Score candidate and contractor records for synthetic-persona signals (shared device, phone or payment account, geo mismatch). Human review only.

- Priority: P2 (Stretch) | Sprint: S4 | Layer: Backend | Module: People risk
- Problems addressed: P16
- Depends on: FND-09
- Acceptance tests:
  - [ ] **IDN-13-T01** (Unit) Shared device fingerprint. Given: Two candidates on the same device ID. When: Score. Then: High-risk signal.
  - [ ] **IDN-13-T02** (Unit) Geo mismatch. Given: Claims US, IP and timezone elsewhere, no VPN. When: Score. Then: Medium signal.
  - [ ] **IDN-13-T03** (Unit) Reused payment account. Given: Two workers with the same bank account. When: Score. Then: High-risk signal.
  - [ ] **IDN-13-T04** (Unit) Clean candidate. Given: No signals. When: Score. Then: Low.
  - [ ] **IDN-13-T05** (Unit) Human-in-the-loop. Given: Any flagged record. When: Score. Then: Reasons listed; never auto-rejects.

#### IDN-14 JIT privileged elevation workflow

Request, approve, time-box and auto-expire privileged access with a full audit trail.

- Priority: P1 (Important) | Sprint: S5 | Layer: Backend | Module: Privilege
- Problems addressed: P1, P3
- Depends on: FND-05, FND-06
- Acceptance tests:
  - [ ] **IDN-14-T01** (API) Request elevation. Given: Eligible user. When: POST /elevations. Then: 201, status pending.
  - [ ] **IDN-14-T02** (API) Approval grants time-bound role. Given: Pending request. When: Approve. Then: Role granted with expires_at set.
  - [ ] **IDN-14-T03** (Integration) Auto-expiry. Given: Expiry time passes. When: Run the expirer. Then: Role revoked and audited.
  - [ ] **IDN-14-T04** (Security) Self-approval blocked. Given: Requester equals approver. When: Approve. Then: 403.

#### IDN-15 Credential reuse across environments (Done)

Detect the same credential fingerprint in production and non-production or on multiple systems.

- Priority: P2 (Stretch) | Sprint: S2 | Layer: Backend | Module: Hygiene
- Problems addressed: P1, P3
- Depends on: IDN-01
- Acceptance tests:
  - [x] **IDN-15-T01** (Unit) Same fingerprint in prod and non-prod. Given: Same secret hash in two environments. When: Detect. Then: Flagged.
  - [x] **IDN-15-T02** (Unit) Unique credentials. Given: Distinct fingerprints. When: Detect. Then: No finding.
  - [x] **IDN-15-T03** (Security) Fingerprints only. Given: Any credential. When: Store. Then: No plaintext secret stored.
- Notes: Built as: only a SHA-256 fingerprint is accepted and stored; anything that is not a hash is refused and never reaches the database. A credential with no fingerprint is not compared. See ADR 0021.

### Trust Map

#### TRM-01 SaaS / OAuth integration inventory (Done)

Import third-party apps, OAuth grants and API keys with scopes and grantor.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: Integrations
- Problems addressed: P9, P10
- Depends on: FND-09
- Acceptance tests:
  - [x] **TRM-01-T01** (Integration) Import integrations. Given: 50 OAuth apps in JSON. When: Import. Then: 50 integrations with scopes and grantor.
  - [x] **TRM-01-T02** (Unit) Scope normalization. Given: Provider-specific scope names. When: Normalize. Then: Mapped to common risk categories.

#### TRM-02 Integration ownership & orphan detection (Done)

Flag integrations with no owner or an owner who has left.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: Integrations
- Problems addressed: P9
- Depends on: TRM-01
- Acceptance tests:
  - [x] **TRM-02-T01** (Unit) No owner. Given: Owner is null. When: Evaluate. Then: Flagged.
  - [x] **TRM-02-T02** (Unit) Owner departed. Given: Owner is terminated. When: Evaluate. Then: Flagged as orphaned.
  - [x] **TRM-02-T03** (Unit) Active owner. Given: Owner is active. When: Evaluate. Then: OK.

#### TRM-03 Dormant integration detection (Done)

Flag integrations with no activity for a configurable period.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: Integrations
- Problems addressed: P9
- Depends on: TRM-01
- Acceptance tests:
  - [x] **TRM-03-T01** (Unit) Dormant over threshold. Given: Last used 120 days ago, threshold 90. When: Evaluate. Then: Dormant.
  - [x] **TRM-03-T02** (Unit) Never used. Given: No usage recorded. When: Evaluate. Then: Dormant; high severity if high-risk scope.
  - [x] **TRM-03-T03** (Unit) Recently used. Given: Last used 5 days ago. When: Evaluate. Then: OK.

#### TRM-04 Over-scoped OAuth permission analysis (Done)

Classify scopes by risk and compare granted scopes with observed use.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: Integrations
- Problems addressed: P9
- Depends on: TRM-01
- Acceptance tests:
  - [x] **TRM-04-T01** (Unit) High-risk scope flagged. Given: Scope such as manage_users or full_access. When: Analyze. Then: High risk.
  - [x] **TRM-04-T02** (Unit) Read-only scope is low risk. Given: Scope read:profile. When: Analyze. Then: Low risk.
  - [x] **TRM-04-T03** (Unit) Scope exceeds observed use. Given: Write granted, only reads observed. When: Analyze. Then: Over-scoped finding.

#### TRM-05 Blast radius calculator (Done)

For a vendor or integration, list the data, systems and users reachable if it is compromised.

- Priority: P0 (MVP) | Sprint: S2 | Layer: Backend | Module: Blast radius
- Problems addressed: P10
- Depends on: TRM-01, TRM-04
- Acceptance tests:
  - [x] **TRM-05-T01** (Unit) Reachable data listed. Given: Vendor with 3 integrations. When: Compute. Then: Union of reachable data sets and users.
  - [x] **TRM-05-T02** (Unit) Transitive reach. Given: Integration A can create integration B. When: Compute. Then: Includes B's reach.
  - [x] **TRM-05-T03** (Unit) Unknown vendor. Given: Vendor not found. When: Compute. Then: Empty result with a clear message.
  - [x] **TRM-05-T04** (Performance) 1,000 integrations. Given: Large inventory. When: Compute. Then: Under 1 second.
- Notes: Built as: reach is worked out on request, following integrations that can create other integrations; a cycle ends; unrecognised scopes add no data and no false comfort.

#### TRM-06 "Are we affected?" vendor-incident query

Enter a vendor, package or CVE and get the exposure list in seconds.

- Priority: P1 (Important) | Sprint: S3 | Layer: Full-stack | Module: Blast radius
- Problems addressed: P10, P11
- Depends on: TRM-05, TRM-08
- Acceptance tests:
  - [ ] **TRM-06-T01** (API) Query by vendor. Given: Vendor name. When: GET /trust/affected. Then: Integrations, scopes and owners listed.
  - [ ] **TRM-06-T02** (API) Query by package. Given: Package and version. When: GET /supply/affected. Then: Apps and builds using it, including transitive.
  - [ ] **TRM-06-T03** (E2E) Answer time. Given: Analyst on the UI. When: Search a vendor. Then: Results visible in under 3 seconds.

#### TRM-07 SBOM & dependency ingestion

Parse pip and npm manifests and lockfiles, including transitive dependencies.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: Supply chain
- Problems addressed: P11
- Depends on: FND-09
- Acceptance tests:
  - [ ] **TRM-07-T01** (Unit) Parse requirements.txt. Given: Pinned requirements. When: Parse. Then: Name and version list.
  - [ ] **TRM-07-T02** (Unit) Parse lockfile with transitive deps. Given: package-lock.json with nesting. When: Parse. Then: Full tree with depth.
  - [ ] **TRM-07-T03** (Unit) Malformed file. Given: Invalid JSON. When: Parse. Then: Clear error, no crash.
  - [ ] **TRM-07-T04** (Unit) Unpinned dependency flagged. Given: requests>=2. When: Parse. Then: Marked unpinned.

#### TRM-08 Vulnerable / malicious package matching

Match dependencies against a local advisory feed with version-range logic and show the transitive path.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: Supply chain
- Problems addressed: P11
- Depends on: TRM-07
- Acceptance tests:
  - [ ] **TRM-08-T01** (Unit) Known bad version matched. Given: Advisory for lib 1.2.3. When: Match. Then: Finding with severity.
  - [ ] **TRM-08-T02** (Unit) Version range logic. Given: Advisory affects below 1.5. When: Match 1.4.9 and 1.5.0. Then: 1.4.9 affected, 1.5.0 not.
  - [ ] **TRM-08-T03** (Unit) Transitive match shows path. Given: Vulnerable package at depth 3. When: Match. Then: Path from root to package shown.

#### TRM-09 New-dependency & install-script review

Flag new dependencies, install scripts, unpinned versions and typosquat lookalikes.

- Priority: P2 (Stretch) | Sprint: S4 | Layer: Backend | Module: Supply chain
- Problems addressed: P11
- Depends on: TRM-07
- Acceptance tests:
  - [ ] **TRM-09-T01** (Unit) Install script detected. Given: package.json has postinstall. When: Review. Then: Flagged.
  - [ ] **TRM-09-T02** (Unit) Typosquat distance. Given: reqeusts vs requests. When: Review. Then: Flagged as lookalike.
  - [ ] **TRM-09-T03** (Unit) New dependency since last scan. Given: Two lockfile versions. When: Diff. Then: New packages listed.

#### TRM-10 Break-glass revocation plan generator

Generate an ordered, owner-assigned plan to revoke tokens and disable connectors for a vendor.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: Blast radius
- Problems addressed: P10
- Depends on: TRM-05
- Acceptance tests:
  - [ ] **TRM-10-T01** (Unit) Ordered steps. Given: Vendor X. When: Generate. Then: Suspend tokens, disable connectors, rotate secrets, verify.
  - [ ] **TRM-10-T02** (Unit) Owners attached. Given: Plan generated. When: Inspect. Then: Every step has an owner.
  - [ ] **TRM-10-T03** (Integration) Export runbook. Given: Plan generated. When: Export. Then: Markdown or PDF produced.

#### TRM-11 Remote-access tool inventory & rogue RMM detection

Keep an allowlist of approved remote management tools and flag anything else.

- Priority: P2 (Stretch) | Sprint: S4 | Layer: Backend | Module: Trusted tools
- Problems addressed: P11, P12
- Depends on: TEL-02
- Acceptance tests:
  - [ ] **TRM-11-T01** (Unit) Unapproved remote tool flagged. Given: Tool not in allowlist. When: Detect. Then: Flagged.
  - [ ] **TRM-11-T02** (Unit) Approved tool on approved host. Given: Allowlisted tool and host. When: Detect. Then: OK.
  - [ ] **TRM-11-T03** (Unit) New install event. Given: Endpoint log shows install. When: Detect. Then: Alert raised.

#### TRM-12 Hypervisor & edge asset inventory

Register hypervisors, VPNs and edge appliances with owners and logging status.

- Priority: P2 (Stretch) | Sprint: S4 | Layer: Backend | Module: Infrastructure
- Problems addressed: P17
- Depends on: FND-09
- Acceptance tests:
  - [ ] **TRM-12-T01** (Unit) Asset without owner. Given: Asset has no owner. When: Evaluate. Then: Flagged.
  - [ ] **TRM-12-T02** (Unit) Asset not sending logs. Given: No log source linked. When: Evaluate. Then: Coverage-gap finding.
  - [ ] **TRM-12-T03** (Integration) Import hypervisor list. Given: CSV of hypervisors. When: Import. Then: Assets registered.

### Unified Telemetry

#### TEL-01 Log parsers (Done)

Parsers for real export formats of IdP (Okta, Microsoft Entra, Google Workspace), cloud audit (AWS CloudTrail), SaaS audit, endpoint, web proxy/browser and hypervisor logs.

- Priority: P0 (MVP) | Sprint: S3 | Layer: Backend | Module: Ingestion
- Problems addressed: P13, P14
- Depends on: FND-08
- Acceptance tests:
  - [x] **TEL-01-T01** (Unit) IdP log parse. Given: Sample IdP JSON. When: Parse. Then: Fields extracted.
  - [x] **TEL-01-T02** (Unit) Cloud audit parse. Given: Sample cloud audit JSON. When: Parse. Then: Actor, action, resource extracted.
  - [x] **TEL-01-T03** (Unit) Malformed line skipped. Given: One corrupt line in the file. When: Parse. Then: Counted as a parse error; others processed.
  - [x] **TEL-01-T04** (Unit) Golden-file snapshot per parser. Given: Each sample file. When: Parse. Then: Matches the stored expected output.
  - [x] **TEL-01-T05** (Unit) Real-format samples. Given: Samples modeled on public vendor documentation. When: Parse. Then: Normalize without errors (verify against your own export before relying on it).
- Notes: Built as: nine parsers (Okta, Entra sign-ins, Entra audit, Google Workspace, CloudTrail, GitHub audit, Sysmon, Squid, vCenter), each with real-format samples and a stored expected output. A bad line is counted, never repeated in the error text. Samples are modeled on vendor documentation: check them against your own export before relying on them.

#### TEL-02 Normalization pipeline (Done)

Map parsed logs to the common schema; quarantine invalid records with a reason.

- Priority: P0 (MVP) | Sprint: S3 | Layer: Backend | Module: Ingestion
- Problems addressed: P13
- Depends on: FND-08, TEL-01
- Acceptance tests:
  - [x] **TEL-02-T01** (Unit) Maps to the common schema. Given: Parsed IdP event. When: Normalize. Then: Schema-valid event.
  - [x] **TEL-02-T02** (Unit) Clock and timezone handling. Given: Mixed timezone input. When: Normalize. Then: UTC output.
  - [x] **TEL-02-T03** (Integration) Invalid records quarantined. Given: Invalid records in the batch. When: Run the pipeline. Then: Quarantined with a reason.
  - [x] **TEL-02-T04** (Performance) Throughput. Given: 100,000 events. When: Run the pipeline. Then: At least 5,000 events per second on a dev laptop.
- Notes: Built as: `POST /events/ingest` reads a log file with one parser and turns each record into a schema event or a quarantine row with a reason. Sign-in actions from every source become `login` (the vendor's name is kept in `attributes.source_action`). Event ids are deterministic, so sending a file twice adds nothing. Throughput is measured by `make perf` (about 6,200 events/s from parsed records; about 4,800/s from the file). See ADR 0023.

#### TEL-03 Entity timeline (Done)

Chronological cross-source timeline per identity, host or IP.

- Priority: P0 (MVP) | Sprint: S3 | Layer: Backend | Module: Analysis
- Problems addressed: P13, P14
- Depends on: TEL-02
- Acceptance tests:
  - [x] **TEL-03-T01** (Unit) Ordered by time. Given: Events out of order. When: Build timeline. Then: Sorted ascending.
  - [x] **TEL-03-T02** (Unit) Cross-source merge. Given: IdP and cloud events for one user. When: Build timeline. Then: Single timeline with source tags.
  - [x] **TEL-03-T03** (Unit) Alias resolution. Given: One person under different usernames. When: Build timeline. Then: Merged using IDN-09 links.
  - [x] **TEL-03-T04** (API) Pagination and filters. Given: 10,000 events. When: GET /timeline?entity=. Then: Paginated and filtered result.
- Notes: Built as: `GET /timeline` for an identity id, a login, a device or an IP address, oldest first. For an identity, the logins of the person it is linked to (IDN-09) are searched too; a login that someone outside the person also holds is left out and listed in `excluded_logins`. See ADR 0025.

#### TEL-04 Cross-surface correlation engine

Group related events and alerts across surfaces into one incident using shared entities within a time window.

- Priority: P0 (MVP) | Sprint: S4 | Layer: Backend | Module: Analysis
- Problems addressed: P13, P14
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **TEL-04-T01** (Unit) Grouped by shared entity. Given: 3 alerts, same user, 30 minutes, 3 surfaces. When: Correlate. Then: One incident with 3 surfaces.
  - [ ] **TEL-04-T02** (Unit) Outside the window. Given: Alerts 3 hours apart. When: Correlate. Then: Separate incidents.
  - [ ] **TEL-04-T03** (Unit) Different entities. Given: Alerts for different users. When: Correlate. Then: Separate incidents.
  - [ ] **TEL-04-T04** (Unit) Severity escalation. Given: Multi-surface incident. When: Correlate. Then: Severity is the maximum plus a multi-surface bonus.

#### TEL-05 Detection rule engine (Done)

YAML-defined rules (threshold, sequence, baseline deviation) on normalized events with hot reload and enable/disable.

- Priority: P0 (MVP) | Sprint: S3 | Layer: Backend | Module: Detection
- Problems addressed: P6, P12
- Depends on: TEL-02
- Acceptance tests:
  - [x] **TEL-05-T01** (Unit) Threshold rule. Given: Rule: 10 failed logins in 5 minutes. When: Evaluate. Then: Alert fires on the 10th.
  - [x] **TEL-05-T02** (Unit) Sequence rule order. Given: Rule: A then B within 15 minutes. When: Evaluate A,B and B,A. Then: Alert only for A then B.
  - [x] **TEL-05-T03** (Unit) Invalid rule rejected. Given: Malformed YAML. When: Load. Then: Rejected with the line number.
  - [x] **TEL-05-T04** (Unit) Disabled rule does not fire. Given: Rule disabled. When: Evaluate matching events. Then: No alert.
  - [x] **TEL-05-T05** (Unit) One alert per window. Given: Continuous matching events. When: Evaluate. Then: Single alert, not a flood.
  - [x] **TEL-05-T06** (Integration) Hot reload. Given: Rule file edited. When: Reload. Then: New logic active without restart.
- Notes: Built as: three rule types in YAML (threshold, sequence, baseline); 10 rules ship in `backend/src/trustgrid/detect/builtin/`. Alerts are computed on request, one per episode, and not stored. Files are re-read when they change; a file that breaks keeps its last good version. An admin can turn a rule off or tune its numbers (kept in `rule_settings`; the file is never edited). See ADR 0024.

#### TEL-06 MITRE ATT&CK mapping

Tag each rule and alert with a technique; produce a coverage matrix.

- Priority: P1 (Important) | Sprint: S4 | Layer: Backend | Module: Detection
- Problems addressed: P12
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **TEL-06-T01** (Unit) Every rule has a technique. Given: Rule library loaded. When: Validate. Then: No rule missing a technique ID.
  - [ ] **TEL-06-T02** (Unit) Coverage matrix. Given: Library loaded. When: Compute. Then: Techniques covered vs the report's top techniques.

#### TEL-07 Attack-surface coverage score

Count surfaces per incident and show which surfaces lack telemetry.

- Priority: P1 (Important) | Sprint: S4 | Layer: Backend | Module: Analysis
- Problems addressed: P14
- Depends on: TEL-04
- Acceptance tests:
  - [ ] **TEL-07-T01** (Unit) Surfaces counted. Given: Incident with endpoint, identity and cloud events. When: Compute. Then: 3.
  - [ ] **TEL-07-T02** (Unit) Blind spot shown. Given: No cloud logs ingested. When: Coverage. Then: Cloud flagged as a blind spot.

#### TEL-08 Time-to-exfiltration calculator

Measure first compromise to exfiltration per incident and compare with the 72-minute benchmark.

- Priority: P1 (Important) | Sprint: S4 | Layer: Backend | Module: Analysis
- Problems addressed: P6
- Depends on: TEL-04
- Acceptance tests:
  - [ ] **TEL-08-T01** (Unit) Exfil time computed. Given: Compromise 10:00, exfil 10:58. When: Compute. Then: 58 minutes.
  - [ ] **TEL-08-T02** (Unit) No exfil gives null. Given: Incident without exfil. When: Compute. Then: Null, not zero.
  - [ ] **TEL-08-T03** (Unit) Benchmark flag. Given: 40 minutes. When: Compute. Then: Marked faster than the 72-minute benchmark.

#### TEL-09 Alert deduplication & prioritization

Merge duplicate alerts and rank by risk and context.

- Priority: P1 (Important) | Sprint: S4 | Layer: Backend | Module: Detection
- Problems addressed: P13
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **TEL-09-T01** (Unit) Duplicates merged. Given: Same rule and entity within 10 minutes. When: Deduplicate. Then: One alert with count.
  - [ ] **TEL-09-T02** (Unit) Priority ordering. Given: Critical identity plus exfil vs a lone low alert. When: Rank. Then: Critical first.

#### TEL-10 Extortion & backup-tampering indicators

Detect data staging plus exfiltration, backup deletion, recovery inhibition and data-only extortion.

- Priority: P1 (Important) | Sprint: S4 | Layer: Backend | Module: Detection
- Problems addressed: P15
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **TEL-10-T01** (Unit) Staging then exfil. Given: Archive creation then large upload. When: Detect. Then: Alert.
  - [ ] **TEL-10-T02** (Unit) Backup deletion. Given: Shadow-copy or backup-job deletion. When: Detect. Then: Critical alert.
  - [ ] **TEL-10-T03** (Unit) Data-only extortion. Given: Exfil plus extortion note, no encryption. When: Detect. Then: Incident labelled data-extortion.
  - [ ] **TEL-10-T04** (Unit) Benign backup rotation. Given: Scheduled maintenance window. When: Detect. Then: No alert.

#### TEL-11 Browser-borne attack indicators

Detect clipboard paste-and-run, SEO-poisoned tool downloads and lookalike domains.

- Priority: P2 (Stretch) | Sprint: S4 | Layer: Backend | Module: Detection
- Problems addressed: P14
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **TEL-11-T01** (Unit) Paste-and-run. Given: Browser visit then encoded PowerShell within 60 seconds. When: Detect. Then: Alert.
  - [ ] **TEL-11-T02** (Unit) Tool from lookalike domain. Given: Executable downloaded from a non-vendor domain. When: Detect. Then: Alert.
  - [ ] **TEL-11-T03** (Unit) Legitimate download. Given: Vendor domain. When: Detect. Then: No alert.

#### TEL-12 Log source health monitoring (Done)

Detect silent, lagging or missing log sources and coverage gaps.

- Priority: P1 (Important) | Sprint: S4 | Layer: Backend | Module: Operations
- Problems addressed: P12, P13
- Depends on: TEL-02
- Acceptance tests:
  - [x] **TEL-12-T01** (Unit) Silent source. Given: No events for 24 hours from a normally busy source. When: Evaluate. Then: Gap finding.
  - [x] **TEL-12-T02** (Unit) Ingest lag. Given: Lag above threshold. When: Evaluate. Then: Warning.
  - [x] **TEL-12-T03** (Unit) Healthy source. Given: Normal flow. When: Evaluate. Then: OK.

#### TEL-13 Hypervisor & edge anomaly detection

Detect new admin sources, off-hours changes and rare outbound traffic on hypervisors and edge devices.

- Priority: P2 (Stretch) | Sprint: S4 | Layer: Backend | Module: Detection
- Problems addressed: P17
- Depends on: TEL-05, TRM-12
- Acceptance tests:
  - [ ] **TEL-13-T01** (Unit) New admin source. Given: Hypervisor login from a never-seen IP. When: Detect. Then: Alert.
  - [ ] **TEL-13-T02** (Unit) Off-hours config change. Given: Change outside the window. When: Detect. Then: Alert.
  - [ ] **TEL-13-T03** (Unit) Rare outbound. Given: Hypervisor connects to a rare external IP. When: Detect. Then: Alert.

#### TEL-14 AI platform usage monitoring

Detect sensitive prompts, service-account token spikes and new model-job permissions.

- Priority: P2 (Stretch) | Sprint: S5 | Layer: Backend | Module: Detection
- Problems addressed: P7, P8
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **TEL-14-T01** (Unit) Sensitive prompt. Given: Prompt: find all passwords. When: Detect. Then: Alert.
  - [ ] **TEL-14-T02** (Unit) Token spike. Given: AI service account at 20 times baseline. When: Detect. Then: Alert.
  - [ ] **TEL-14-T03** (Unit) Normal prompts. Given: Typical usage. When: Detect. Then: No alert.
  - [ ] **TEL-14-T04** (Security) Prompt privacy. Given: Any prompt. When: Store. Then: Only a hash or redacted snippet stored.

#### TEL-15 Read-only live connectors (opt-in) (Done)

Scheduled pulls from IdP, cloud and SaaS APIs using read-only credentials, with pagination, retry and backoff, and failure isolation. Off by default. Built for Okta, Microsoft Entra ID (sign-ins and audit) and GitHub; tested against stand-in servers, not yet against a real tenant (ADR 0027).

- Priority: P2 (Stretch) | Sprint: S7 | Layer: Backend | Module: Ingestion
- Problems addressed: P13
- Depends on: TEL-01
- Acceptance tests:
  - [x] **TEL-15-T01** (Unit) Read-only scopes enforced. Given: Connector config requesting a write scope. When: Validate. Then: Rejected.
  - [x] **TEL-15-T02** (Integration) Pagination and retry. Given: API returns 3 pages and one 429. When: Pull. Then: All pages fetched with backoff applied.
  - [x] **TEL-15-T03** (Security) Credentials never logged. Given: Connector with a token. When: Run at debug log level. Then: Token absent from logs and error messages.
  - [x] **TEL-15-T04** (Unit) Failure isolation. Given: One connector fails. When: Run all connectors. Then: Others continue; failure shown in source health.

#### TEL-16 Data collector packs (Done)

One versioned folder per product: how to export its logs, the parser, the schedule, the read-only access to grant and a sample log. Nine packs ship.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: Ingestion
- Problems addressed: P12, P13
- Depends on: TEL-01, TEL-02
- Acceptance tests:
  - [x] **TEL-16-T01** (Unit) A pack for every log we can read. Given: The parsers. When: Load the packs. Then: Every parser has one.
  - [x] **TEL-16-T02** (Unit) Every sample becomes events. Given: Each pack's sample log. When: Parse it. Then: Events, with none refused unless meant to be.
  - [x] **TEL-16-T03** (Unit) A bad pack is refused. Given: A pack with a missing or unknown field. When: Load it. Then: An error that names the pack.
  - [x] **TEL-16-T04** (Security) Read-only https only. Given: A pack asking for a write scope or http. When: Load it. Then: Refused.
  - [x] **TEL-16-T05** (Security) Only the vendor's hosts. Given: A setting that would change the host. When: Fill in the pack. Then: Refused.
  - [x] **TEL-16-T06** (Unit) Fails at start. Given: A folder that does not match its pack. When: Start the app. Then: It stops and says why.

#### TEL-17 Collector engine (Done)

Runs the connected packs on a schedule or by hand, from files or vendor APIs: checkpoints, retries, back-off, one run at a time, run history, and each organization's collectors kept apart.

- Priority: P1 (Important) | Sprint: S3 | Layer: Backend | Module: Ingestion
- Problems addressed: P12, P13
- Depends on: TEL-16, FND-15
- Acceptance tests:
  - [x] **TEL-17-T01** (Integration) Files become events once. Given: Files in the inbox, one of them twice. When: Run. Then: Events stored once; files moved to processed.
  - [x] **TEL-17-T02** (Integration) One bad file. Given: A bad file among good ones. When: Run. Then: The good ones are read; the run is partial and the file is kept.
  - [x] **TEL-17-T03** (Security) Compressed files have a limit. Given: A gzip that expands past the limit. When: Run. Then: Refused, without filling memory.
  - [x] **TEL-17-T04** (Security) Half-written, linked and hidden files. Given: A link to a file outside the inbox. When: Run. Then: Left alone.
  - [x] **TEL-17-T05** (Integration) A crash loses nothing. Given: A failure before the save. When: Run again. Then: Every event is there, once.
  - [x] **TEL-17-T06** (Integration) The checkpoint moves only when saved. Given: An API collector whose save fails. When: Look at the checkpoint. Then: Unchanged.
  - [x] **TEL-17-T07** (Security) Offline by default. Given: Outbound calls off. When: Run an API collector. Then: Blocked; nothing is contacted.
  - [x] **TEL-17-T08** (Integration) Back-off. Given: A collector that keeps failing. When: Look at the next run. Then: Later each time, at most 6 hours.
  - [x] **TEL-17-T09** (Integration) One run at a time. Given: Two workers. When: Run the same collector. Then: One runs; the other is told it is busy.
  - [x] **TEL-17-T10** (API) Roles and organizations. Given: Every role; a collector of another organization. When: Use the endpoints. Then: Only what the matrix allows; another organization's is a 404.
  - [x] **TEL-17-T11** (E2E) Connect, upload, repeat, remove. Given: An enterprise administrator. When: Use the Collectors page. Then: New events, then none the second time, then the collector is gone.

### Machine-Speed Response

#### RSP-01 Playbook engine

YAML playbooks with ordered steps, conditions, dry-run and timeouts.

- Priority: P0 (MVP) | Sprint: S5 | Layer: Backend | Module: Playbooks
- Problems addressed: P6
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **RSP-01-T01** (Unit) Steps run in order. Given: 3-step playbook. When: Execute. Then: Order preserved, results recorded.
  - [ ] **RSP-01-T02** (Unit) Dry-run changes nothing. Given: Playbook with write steps. When: Execute with dry_run. Then: No adapter state change; plan returned.
  - [ ] **RSP-01-T03** (Unit) Step failure policy. Given: Step 2 fails. When: Execute. Then: on_error policy applied (stop or continue).
  - [ ] **RSP-01-T04** (Unit) Conditional step. Given: Condition evaluates false. When: Execute. Then: Step skipped with a reason.
  - [ ] **RSP-01-T05** (Unit) Step timeout. Given: Step exceeds its timeout. When: Execute. Then: Marked timed out.

#### RSP-02 Containment adapter interface & mock adapters

Adapter interface (disable account, revoke token, rotate key, isolate host, block IP) with mock adapters used by tests and demos. Real adapters (RSP-10) implement the same interface.

- Priority: P0 (MVP) | Sprint: S5 | Layer: Backend | Module: Playbooks
- Problems addressed: P2, P6
- Depends on: RSP-01
- Acceptance tests:
  - [ ] **RSP-02-T01** (Unit) Disable account. Given: Active account in the mock directory. When: Run. Then: Account disabled.
  - [ ] **RSP-02-T02** (Unit) Revoke OAuth grant. Given: Active grant. When: Run. Then: Grant removed.
  - [ ] **RSP-02-T03** (Unit) Isolate host. Given: Active host. When: Run. Then: Host marked isolated.
  - [ ] **RSP-02-T04** (Unit) Idempotent. Given: Account already disabled. When: Run. Then: Success, no-op.
  - [ ] **RSP-02-T05** (Unit) Adapter contract. Given: Every adapter. When: Run contract tests. Then: All honour the same interface.
  - [ ] **RSP-02-T06** (Unit) Real adapters not loaded by default. Given: Default config. When: Load adapters. Then: Only mock adapters are registered.

#### RSP-03 Approval mode & guardrails

Manual-approve vs auto modes with protected accounts, blast-radius limit and rate limit.

- Priority: P0 (MVP) | Sprint: S5 | Layer: Backend | Module: Safety
- Problems addressed: P6
- Depends on: RSP-01
- Acceptance tests:
  - [ ] **RSP-03-T01** (Unit) Manual mode waits. Given: Mode is manual. When: Run. Then: Waits; nothing executes until approved.
  - [ ] **RSP-03-T02** (Unit) Protected account. Given: Executive or break-glass account. When: Run in auto mode. Then: Blocked and escalated.
  - [ ] **RSP-03-T03** (Unit) Blast-radius limit. Given: Action affects 500 accounts, limit 50. When: Run in auto mode. Then: Blocked.
  - [ ] **RSP-03-T04** (Unit) Rate limit. Given: Many actions in a short period. When: Run. Then: Excess queued or blocked.
  - [ ] **RSP-03-T05** (API) Reject path. Given: Pending run. When: Reject. Then: No action taken, reason logged.

#### RSP-04 Response audit & rollback

Log every action with before and after state and support undo where possible.

- Priority: P1 (Important) | Sprint: S5 | Layer: Backend | Module: Safety
- Problems addressed: P6
- Depends on: RSP-02
- Acceptance tests:
  - [ ] **RSP-04-T01** (Unit) Before and after captured. Given: Any action. When: Execute. Then: Audit has both states.
  - [ ] **RSP-04-T02** (Unit) Rollback re-enables. Given: Account disabled by a run. When: Roll back. Then: Account enabled and audited.
  - [ ] **RSP-04-T03** (Unit) Irreversible action flagged. Given: Key rotation. When: Roll back. Then: Marked irreversible.

#### RSP-05 MTTD / MTTR metrics

Detection and containment times per incident with trend.

- Priority: P1 (Important) | Sprint: S5 | Layer: Backend | Module: Metrics
- Problems addressed: P6
- Depends on: TEL-04, RSP-06
- Acceptance tests:
  - [ ] **RSP-05-T01** (Unit) MTTD. Given: Event at 10:00, alert at 10:04. When: Compute. Then: 4 minutes.
  - [ ] **RSP-05-T02** (Unit) MTTR. Given: Alert at 10:04, contained at 10:30. When: Compute. Then: 26 minutes.
  - [ ] **RSP-05-T03** (Unit) Weekly trend. Given: 4 weeks of incidents. When: Compute. Then: Weekly averages returned.

#### RSP-06 Incident case management

Create cases from alerts, assign, move through a status workflow, add notes and evidence.

- Priority: P0 (MVP) | Sprint: S5 | Layer: Backend | Module: Cases
- Problems addressed: P12
- Depends on: TEL-04
- Acceptance tests:
  - [ ] **RSP-06-T01** (API) Create from alert. Given: Existing alert. When: POST /incidents. Then: Case linked to the alert.
  - [ ] **RSP-06-T02** (API) Valid status transitions. Given: Open case. When: Move to investigating, contained, closed. Then: Each accepted in order.
  - [ ] **RSP-06-T03** (API) Invalid transition rejected. Given: Closed case. When: Move straight to contained. Then: 409.
  - [ ] **RSP-06-T04** (Unit) Evidence linking. Given: Case and events. When: Link. Then: Evidence listed on the case.

#### RSP-07 Exposure prioritization

Rank internet-facing assets by known-exploited status, exposure and compensating controls.

- Priority: P2 (Stretch) | Sprint: S5 | Layer: Backend | Module: Exposure
- Problems addressed: P6, P12
- Depends on: TRM-12
- Acceptance tests:
  - [ ] **RSP-07-T01** (Unit) Known-exploited asset first. Given: Exposed asset with a known-exploited vulnerability. When: Rank. Then: Ranked first.
  - [ ] **RSP-07-T02** (Unit) Compensating control lowers rank. Given: Virtual patch or WAF in place. When: Rank. Then: Lower than an unprotected twin.
  - [ ] **RSP-07-T03** (Unit) Internal asset deprioritized. Given: Not internet-facing. When: Rank. Then: Lower.

#### RSP-08 Out-of-band verification workflow

Sensitive requests (resets, remote hires) need second-channel verification before action.

- Priority: P2 (Stretch) | Sprint: S5 | Layer: Backend | Module: Workflows
- Problems addressed: P1, P2, P16
- Depends on: FND-05
- Acceptance tests:
  - [ ] **RSP-08-T01** (API) Create verification request. Given: Password reset request. When: POST /verifications. Then: Pending.
  - [ ] **RSP-08-T02** (Unit) Verified through second channel. Given: Pending request. When: Complete. Then: Verified; action allowed.
  - [ ] **RSP-08-T03** (Unit) Unverified blocks action. Given: Pending request. When: Attempt the action. Then: Blocked.
  - [ ] **RSP-08-T04** (Unit) Request expiry. Given: Request older than its TTL. When: Evaluate. Then: Expired.

#### RSP-09 Incident report generator

Markdown/PDF report with timeline, impact, actions and recommendations.

- Priority: P1 (Important) | Sprint: S6 | Layer: Backend | Module: Reporting
- Problems addressed: P12
- Depends on: RSP-06
- Acceptance tests:
  - [ ] **RSP-09-T01** (Unit) Report has required sections. Given: Closed incident. When: Generate. Then: Timeline, impact, actions, recommendations present.
  - [ ] **RSP-09-T02** (Unit) Markdown validity. Given: Generated report. When: Lint. Then: Passes.
  - [ ] **RSP-09-T03** (Integration) PDF export. Given: Generated report. When: Export. Then: File opens with at least 1 page.

#### RSP-10 Live containment adapters (opt-in)

Real adapters for directory, IdP and cloud APIs behind the same interface as the mocks. Off by default; dry-run first, approval required, protected accounts excluded.

- Priority: P2 (Stretch) | Sprint: S7 | Layer: Backend | Module: Playbooks
- Problems addressed: P6
- Depends on: RSP-02, RSP-03
- Acceptance tests:
  - [ ] **RSP-10-T01** (Security) Disabled by default. Given: Default config. When: Run a real action. Then: Refused with a message explaining how to enable.
  - [ ] **RSP-10-T02** (Unit) Dry-run required first. Given: Real adapter enabled. When: Run without a prior dry-run. Then: Refused.
  - [ ] **RSP-10-T03** (Security) Protected accounts untouched. Given: Break-glass account targeted. When: Run a real action. Then: Blocked even with approval.
  - [ ] **RSP-10-T04** (Integration) Rollback through a real adapter. Given: Account disabled via a test double of the real API. When: Roll back. Then: Account re-enabled and audited.

### Frontend

#### UI-01 Login & session handling (Done)

Login page, session expiry handling, secure token storage.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Frontend | Module: Access
- Problems addressed: P2
- Depends on: FND-04
- Acceptance tests:
  - [x] **UI-01-T01** (E2E) Successful login. Given: Valid credentials. When: Submit. Then: Dashboard shown.
  - [x] **UI-01-T02** (E2E) Invalid login. Given: Wrong password. When: Submit. Then: Error shown, no redirect.
  - [x] **UI-01-T03** (E2E) Session expiry. Given: Expired token. When: Navigate. Then: Redirected to login.
  - [x] **UI-01-T04** (Security) Token storage. Given: Logged in. When: Inspect browser storage. Then: Token not in localStorage (httpOnly cookie or memory).

#### UI-02 Executive dashboard

KPIs: identity risk, stale accounts, risky integrations, open incidents, MTTD/MTTR.

- Priority: P0 (MVP) | Sprint: S3 | Layer: Frontend | Module: Dashboards
- Problems addressed: P12
- Depends on: IDN-11
- Acceptance tests:
  - [ ] **UI-02-T01** (E2E) KPIs render. Given: Seeded data. When: Open the dashboard. Then: Tiles show the expected values.
  - [ ] **UI-02-T02** (Unit) Loading and empty states. Given: Data not yet loaded or empty. When: Render. Then: Skeleton or empty message.
  - [ ] **UI-02-T03** (Unit) Error state. Given: API returns 500. When: Render. Then: Error message with retry.

#### UI-03 Identity explorer (Done)

Searchable, filterable table with a detail drawer that explains risk.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Frontend | Module: Identity
- Problems addressed: P4, P5
- Depends on: IDN-01
- Acceptance tests:
  - [x] **UI-03-T01** (E2E) Search filter. Given: 1,000 identities. When: Type svc. Then: Only matching rows.
  - [x] **UI-03-T02** (E2E) Detail drawer. Given: Table loaded. When: Click a row. Then: Risk reasons shown.
  - [x] **UI-03-T03** (Unit) Sorting. Given: Table loaded. When: Sort by risk. Then: Descending order.
  - [x] **UI-03-T04** (E2E) Pagination. Given: More than one page. When: Click next. Then: Next page loads.

#### UI-04 Privilege path graph (Done)

Interactive graph of escalation paths.

- Priority: P1 (Important) | Sprint: S2 | Layer: Frontend | Module: Identity
- Problems addressed: P3
- Depends on: IDN-10
- Acceptance tests:
  - [x] **UI-04-T01** (E2E) Graph renders. Given: Seeded escalation path. When: Open. Then: Nodes and edges displayed.
  - [x] **UI-04-T02** (E2E) Path highlight. Given: Graph loaded. When: Select a user. Then: Shortest path highlighted.
  - [x] **UI-04-T03** (Unit) Large graph degrades gracefully. Given: 5,000 nodes. When: Render. Then: Clustered or limited with a notice.

#### UI-05 Trust map graph (Done)

Integrations, data and owners as a graph; click for blast radius.

- Priority: P1 (Important) | Sprint: S2 | Layer: Frontend | Module: Trust
- Problems addressed: P9, P10
- Depends on: TRM-05
- Acceptance tests:
  - [x] **UI-05-T01** (E2E) Blast radius panel. Given: Trust map loaded. When: Click an integration. Then: Panel lists reachable data.
  - [x] **UI-05-T02** (Unit) Orphans highlighted. Given: Ownerless integration. When: Render. Then: Styled distinctly.
- Notes: Built as: `GET /trust/map` returns owners, integrations and data as nodes and links; the riskiest integrations are kept when there are too many. See ADR 0022.

#### UI-06 Timeline viewer

Cross-source timeline with source and time filters.

- Priority: P0 (MVP) | Sprint: S4 | Layer: Frontend | Module: Telemetry
- Problems addressed: P13
- Depends on: TEL-03
- Acceptance tests:
  - [ ] **UI-06-T01** (E2E) Source filter. Given: Timeline loaded. When: Toggle a source. Then: Events filtered.
  - [ ] **UI-06-T02** (E2E) Time range. Given: Timeline loaded. When: Select a range. Then: Events update.
  - [ ] **UI-06-T03** (Unit) Keyboard access. Given: Timeline loaded. When: Tab through controls. Then: All controls reachable.

#### UI-07 Alerts & incidents views

List, detail, correlated surfaces and status changes.

- Priority: P0 (MVP) | Sprint: S5 | Layer: Frontend | Module: Response
- Problems addressed: P14
- Depends on: RSP-06
- Acceptance tests:
  - [ ] **UI-07-T01** (E2E) Alert triage. Given: Open alert. When: Set status. Then: Persisted after reload.
  - [ ] **UI-07-T02** (E2E) Correlated surfaces shown. Given: Multi-surface incident. When: Open. Then: Surface chips displayed.

#### UI-08 Playbook run & approval console

Approve or reject, live step status and rollback.

- Priority: P1 (Important) | Sprint: S5 | Layer: Frontend | Module: Response
- Problems addressed: P6
- Depends on: RSP-03, RSP-04
- Acceptance tests:
  - [ ] **UI-08-T01** (E2E) Approve runs playbook. Given: Pending run. When: Approve. Then: Steps progress to done.
  - [ ] **UI-08-T02** (E2E) Reject. Given: Pending run. When: Reject. Then: Nothing executes.
  - [ ] **UI-08-T03** (E2E) Rollback. Given: Completed run. When: Click rollback. Then: State restored.

#### UI-09 Problem coverage board

Shows the 17 report problem statements with feature and test status. Ties the report to the product.

- Priority: P1 (Important) | Sprint: S6 | Layer: Frontend | Module: Dashboards
- Problems addressed: P12
- Depends on: UI-02
- Acceptance tests:
  - [ ] **UI-09-T01** (E2E) Seventeen problems shown. Given: Data loaded. When: Open the board. Then: 17 rows with feature and test counts.
  - [ ] **UI-09-T02** (Unit) Status colours. Given: Mixed statuses. When: Render. Then: Colours match status.

#### UI-10 Import wizard (Done)

Upload, validate, preview errors and confirm.

- Priority: P0 (MVP) | Sprint: S1 | Layer: Frontend | Module: Data
- Problems addressed: P5
- Depends on: FND-09
- Acceptance tests:
  - [x] **UI-10-T01** (E2E) Valid upload. Given: Valid file. When: Upload. Then: Preview and success shown.
  - [x] **UI-10-T02** (E2E) Errors listed. Given: File with bad rows. When: Upload. Then: Row errors table shown.
  - [x] **UI-10-T03** (Unit) Wrong file type. Given: An .exe file. When: Upload. Then: Blocked.

#### UI-11 Reports & export

Download CSV, Markdown or PDF.

- Priority: P2 (Stretch) | Sprint: S6 | Layer: Frontend | Module: Data
- Problems addressed: none (enabling work)
- Depends on: RSP-09
- Acceptance tests:
  - [ ] **UI-11-T01** (E2E) CSV export. Given: Table loaded. When: Click export. Then: File downloads with the expected columns.
  - [ ] **UI-11-T02** (E2E) Report export. Given: Closed incident. When: Export. Then: Markdown or PDF downloads.

#### UI-12 Settings & rule management

Thresholds, rule enable/disable and allowlists.

- Priority: P1 (Important) | Sprint: S6 | Layer: Frontend | Module: Admin
- Problems addressed: P12
- Depends on: TEL-05
- Acceptance tests:
  - [ ] **UI-12-T01** (E2E) Toggle a rule. Given: Rules listed. When: Switch off. Then: Persisted and audited.
  - [ ] **UI-12-T02** (E2E) Threshold validation. Given: Negative days entered. When: Save. Then: Validation error.
  - [ ] **UI-12-T03** (E2E) Role gating. Given: Analyst role. When: Open settings. Then: Admin-only controls hidden.

#### UI-13 Responsive, accessible, dark/light

Keyboard navigation, WCAG AA basics, mobile layout and theme toggle.

- Priority: P2 (Stretch) | Sprint: S6 | Layer: Frontend | Module: Quality
- Problems addressed: none (enabling work)
- Depends on: UI-02
- Acceptance tests:
  - [ ] **UI-13-T01** (Unit) Accessibility scan. Given: Each page. When: Run axe. Then: No critical violations.
  - [x] **UI-13-T02** (E2E) Mobile layout. Given: 375 px viewport. When: Open pages. Then: No horizontal scroll.
  - [x] **UI-13-T03** (E2E) Theme toggle. Given: Light theme. When: Toggle dark. Then: Theme applied and remembered.

#### UI-14 Guided demo mode

One-click scenario replay walkthrough for reviewers and recruiters.

- Priority: P1 (Important) | Sprint: S7 | Layer: Frontend | Module: Demo
- Problems addressed: P6
- Depends on: PLT-04
- Acceptance tests:
  - [ ] **UI-14-T01** (E2E) Scenario replay. Given: Scenario SC-01 chosen. When: Start. Then: Steps animate; detections appear at the expected points.
  - [ ] **UI-14-T02** (E2E) Reset demo. Given: Demo finished. When: Reset. Then: Clean state.

#### UI-15 Users, roles and security screens (Done)

Admin screens to create users, change roles and disable accounts; the second login step; account security (change password, enrol an authenticator, recovery codes, sessions).

- Priority: P0 (MVP) | Sprint: S2 | Layer: Frontend | Module: Access
- Problems addressed: P2, P3
- Depends on: UI-01, FND-12, FND-13
- Acceptance tests:
  - [x] **UI-15-T01** (E2E) Admin creates a user. Given: An admin signed in. When: Fill in the new-user form. Then: The user appears in the list with the role; a one-time password dialog shows once.
  - [x] **UI-15-T02** (E2E) The second login step. Given: A user with MFA. When: Sign in. Then: A code field follows the password, with a recovery-code link; a wrong code shows a message with no detail.
  - [x] **UI-15-T03** (E2E) Enrol an authenticator. Given: A signed-in user. When: Open Account, Security. Then: The setup key is shown once; a code confirms it; recovery codes are shown once with a download.
  - [x] **UI-15-T04** (E2E) The last admin is protected on screen. Given: One admin. When: Try to demote or disable that admin. Then: The control is disabled with an explanation; a 409 from the API is handled.

#### UI-16 Role-aware app shell and customer view (Done)

The navigation and pages follow the user's role; a customer sees only their organization; platform staff can switch organization.

- Priority: P1 (Important) | Sprint: S3 | Layer: Frontend | Module: Access
- Problems addressed: P3
- Depends on: UI-15, FND-15
- Acceptance tests:
  - [x] **UI-16-T01** (E2E) Menus follow the role. Given: Each of the five roles. When: Open the app. Then: Only the permitted pages are in the menu; a direct URL to another page shows a not-allowed page.
  - [x] **UI-16-T02** (E2E) A customer sees only their organization. Given: A customer of A. When: Browse the app. Then: A's name is shown, there is no organization switcher, and only A's data appears.
  - [x] **UI-16-T03** (E2E) Platform staff switch organization. Given: An analyst. When: Use the organization switcher. Then: Every page shows the chosen organization's data.

#### UI-17 Sign-in portals and platform console (Done)

A page per portal at /login/admin, /login/enterprise and /login/customer, and a console for platform administrators.

- Priority: P1 (Important) | Sprint: S3 | Layer: Frontend | Module: Access
- Problems addressed: P3, P10
- Depends on: UI-16, FND-18, FND-19
- Acceptance tests:
  - [x] **UI-17-T01** (E2E) A portal per address. Given: /login/enterprise. When: Sign in. Then: The server is told the portal; the app opens.
  - [x] **UI-17-T02** (Unit) The shared sign-in names no portal. Given: /login. When: Sign in. Then: Any account gets in.
  - [x] **UI-17-T03** (E2E) Wrong door. Given: A customer at the admin page. When: Sign in. Then: The message links to the customer page and keeps the email.
  - [x] **UI-17-T04** (E2E) The console opens for administrators only. Given: An administrator, then a viewer, at the admin page. When: Sign in. Then: The console; the overview.
  - [x] **UI-17-T05** (Unit) An unknown portal. Given: /login/anything. When: Open it. Then: The shared sign-in.
  - [x] **UI-17-T06** (Unit) The console. Given: Organizations with a failing collector. When: Open /platform. Then: Accounts, data, collectors and failures; no axe violations.
  - [x] **UI-17-T07** (E2E) Open an organization. Given: The console. When: Choose Open. Then: The app switches to it.
  - [x] **UI-17-T08** (E2E) Add an enterprise. Given: The console. When: Fill in the dialog. Then: A password shown once; the new administrator signs in and must change it.
  - [x] **UI-17-T09** (Unit) Not for others. Given: A viewer, an enterprise administrator, a customer. When: Open /platform. Then: Not in the menu, and a not-allowed page.

#### UI-18 Collectors screen (Done)

Connect a pack, upload a file, run, pause, remove, read the run history, and see which sources are silent, late or missing.

- Priority: P1 (Important) | Sprint: S3 | Layer: Frontend | Module: Data
- Problems addressed: P12, P13
- Depends on: UI-16, TEL-12, TEL-17
- Acceptance tests:
  - [x] **UI-18-T01** (E2E) Those that need attention first. Given: A healthy and a silent collector. When: Open Collectors. Then: The silent one is first, with the reason.
  - [x] **UI-18-T02** (E2E) Connect a pack. Given: The Packs tab. When: Fill in the dialog. Then: The collector opens, ready for a file.
  - [x] **UI-18-T03** (Unit) A live connection. Given: A pack with an API. When: Choose it. Then: It says what access it needs and which hosts it contacts; a refused credential is cleared.
  - [x] **UI-18-T04** (E2E) Run, upload, pause, remove. Given: A collector. When: Use each button. Then: The result is shown; removing asks first.
  - [x] **UI-18-T05** (Unit) Source health. Given: Kinds of log with and without a source. When: Open Source health. Then: Blind spots and quiet sources are named.
  - [x] **UI-18-T06** (Unit) Only what the role may do. Given: Analyst, viewer, customer. When: Open Collectors. Then: No configuring; no running; no page.
  - [x] **UI-18-T07** (Unit) Staff name an organization first. Given: All organizations shown. When: Open Packs. Then: Connect is off until one is chosen.

### Platform & Quality

#### PLT-01 REST API & OpenAPI docs (Done)

Versioned REST API with generated OpenAPI documentation.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: API
- Problems addressed: none (enabling work)
- Depends on: none
- Acceptance tests:
  - [x] **PLT-01-T01** (API) OpenAPI served. Given: App running. When: GET /openapi.json. Then: Valid schema.
  - [x] **PLT-01-T02** (Contract) Schema matches behaviour. Given: OpenAPI schema. When: Run contract tests. Then: No violations.
  - [x] **PLT-01-T03** (API) Versioned prefix. Given: App running. When: Call /api/v1/.... Then: Routes respond under the prefix.
  - [x] **PLT-01-T04** (API) Every documented route is versioned. Given: OpenAPI document. When: List the paths. Then: All start with /api/v1/.
  - [x] **PLT-01-T05** (Security) Unavailable database reported without leaking details. Given: Database check raises a driver error. When: GET /api/v1/health. Then: 503 database_unavailable; hostnames and driver text absent from the response.
  - [x] **PLT-01-T06** (Security) CORS allows only configured origins. Given: Allowed origin configured. When: Send requests and a preflight from allowed and other origins. Then: Allowed origin echoed; others get no CORS header; X-Request-ID allowed and exposed.
  - [x] **PLT-01-T07** (Security) Docs hidden in production. Given: Environment is prod. When: GET /openapi.json and /docs. Then: 404; API itself still works.
  - [x] **PLT-01-T08** (Unit) App refuses to start without valid configuration. Given: No TRUSTGRID_* variables. When: Create the app. Then: ConfigError naming TRUSTGRID_JWT_SECRET.
  - [x] **PLT-01-T09** (Integration) Database released on shutdown. Given: App with a file database. When: Start, call health, stop. Then: Database file created; no connections left checked out.
  - [x] **PLT-01-T10** (Contract) Operations documented consistently. Given: OpenAPI document. When: Inspect every operation. Then: Unique operationId; summary, tag and a 2xx response on each.
  - [x] **PLT-01-T11** (Contract) Error responses use the error envelope. Given: OpenAPI document. When: Inspect every non-2xx response. Then: All reference ErrorResponse; no default validation-error model.

#### PLT-02 One-command local run

Backend and frontend start with one command (make run). Docker is optional.

- Priority: P1 (Important) | Sprint: S7 | Layer: Backend | Module: Delivery
- Problems addressed: none (enabling work)
- Depends on: PLT-01
- Acceptance tests:
  - [ ] **PLT-02-T01** (Integration) Local run starts healthy. Given: Clean setup. When: make run. Then: API and UI health checks pass in under 2 minutes.
  - [ ] **PLT-02-T02** (Integration) Seed command. Given: Stack running. When: Run the seed command. Then: Demo data loaded.

#### PLT-03 Local CI gate (make ci) (Done)

One command runs lint, type-check, tests, coverage gate and security scans. No remote CI is used.

- Priority: P0 (MVP) | Sprint: S0 | Layer: Backend | Module: Delivery
- Problems addressed: none (enabling work)
- Depends on: FND-01
- Acceptance tests:
  - [x] **PLT-03-T01** (Integration) make ci passes on a clean tree. Given: Clean working tree. When: make ci. Then: All gates run and pass.
  - [x] **PLT-03-T02** (Integration) Coverage gate fails make ci. Given: Coverage below threshold. When: make ci. Then: Non-zero exit.

#### PLT-04 Scenario replay & detection scoring harness

Replay scenarios SC-01 to SC-12 and compute detection precision and recall.

- Priority: P0 (MVP) | Sprint: S4 | Layer: Backend | Module: Quality
- Problems addressed: P6, P12
- Depends on: FND-10, TEL-05
- Acceptance tests:
  - [ ] **PLT-04-T01** (Integration) Replay SC-01. Given: Scenario fixture. When: Replay. Then: Expected detections fire at the expected times.
  - [ ] **PLT-04-T02** (Integration) Benign baseline. Given: Scenario SC-12. When: Replay. Then: No high-severity alerts.
  - [ ] **PLT-04-T03** (Unit) Precision and recall. Given: Labelled results. When: Score. Then: Values correct.
  - [ ] **PLT-04-T04** (Integration) Regression guard. Given: Recall drops by more than the allowed margin. When: Run scoring. Then: Fails the build.

#### PLT-05 Application security hardening

Input validation, rate limiting, secure headers, dependency and secret scanning.

- Priority: P1 (Important) | Sprint: S7 | Layer: Backend | Module: Security
- Problems addressed: none (enabling work)
- Depends on: PLT-01
- Acceptance tests:
  - [ ] **PLT-05-T01** (Security) SQL injection attempt. Given: Malicious query parameter. When: Call the API. Then: Rejected or neutralized.
  - [ ] **PLT-05-T02** (Security) Rate limiting. Given: 100 requests per second. When: Call the API. Then: 429 returned.
  - [ ] **PLT-05-T03** (Security) Security headers. Given: Any response. When: Inspect. Then: CSP, HSTS and X-Content-Type-Options present.
  - [ ] **PLT-05-T04** (Security) Dependency and secret scans. Given: make ci. When: Run scans. Then: Pass with no high findings or secrets.

#### PLT-06 Performance & scale tests

Ingest and query performance against defined targets.

- Priority: P2 (Stretch) | Sprint: S7 | Layer: Backend | Module: Quality
- Problems addressed: none (enabling work)
- Depends on: TEL-02
- Acceptance tests:
  - [ ] **PLT-06-T01** (Performance) Ingest 100k events. Given: Generated data. When: Ingest. Then: Within the target time.
  - [ ] **PLT-06-T02** (Performance) Query latency. Given: Seeded database. When: Run typical queries. Then: p95 under 500 ms.

#### PLT-07 Documentation & portfolio assets

README, architecture diagram, ADRs, demo GIF, contribution guide and resume bullets.

- Priority: P1 (Important) | Sprint: S7 | Layer: Backend | Module: Portfolio
- Problems addressed: none (enabling work)
- Depends on: none
- Acceptance tests:
  - [ ] **PLT-07-T01** (Unit) README steps verified. Given: README quick start. When: Run the steps in a script. Then: They succeed.
  - [ ] **PLT-07-T02** (Unit) Documentation links. Given: Docs folder. When: Run link check. Then: No broken links.

### Production roadmap

What the tech stack in section 5 needs. Not started.

#### FND-20 Database-level customer separation

PostgreSQL row-level security, as a second wall between organizations.

- Priority: P0 (MVP) | Phase 1 | Layer: Backend | Module: Data layer
- Depends on: FND-03, FND-15
- Acceptance tests: written when the phase starts

#### PLT-13 Version control and remote CI

The code is in Git and every push runs the same gates as make ci on a clean machine.

- Priority: P0 (MVP) | Phase 1 | Layer: Backend | Module: Delivery
- Depends on: PLT-03
- Acceptance tests:
  - [ ] **PLT-13-T01** (Integration) A clean checkout passes. Given: A fresh clone. When: Run the pipeline. Then: Every make ci gate passes.
  - [ ] **PLT-13-T02** (Security) No secret is committed. Given: The whole history. When: Scan it. Then: No credential, key, database or real log is found.

#### FND-28 PostgreSQL support

The product runs on PostgreSQL. SQLite stays for quick local tests. Includes the parts that only work on SQLite today: the append-only audit triggers, real-data mode and the single-writer lock.

- Priority: P0 (MVP) | Phase 1 | Layer: Backend | Module: Data layer
- Depends on: FND-03, FND-06, FND-11
- Acceptance tests:
  - [ ] **FND-28-T01** (Integration) Migrations run on PostgreSQL. Given: An empty PostgreSQL database. When: Upgrade, downgrade, upgrade. Then: The schema matches the models.
  - [ ] **FND-28-T02** (Security) The audit log stays append-only. Given: An audit row on PostgreSQL. When: UPDATE and DELETE it. Then: The database refuses both.
  - [ ] **FND-28-T03** (Integration) The whole suite on both databases. Given: SQLite and PostgreSQL. When: Run the backend tests. Then: Same results.
  - [ ] **FND-28-T04** (Integration) Existing data moves across. Given: A SQLite demo database. When: Run the copy command. Then: Every table has the same rows.

#### PLT-14 Basic backup and restore

One command makes a consistent backup and one restores it. Needed before any real customer data; PLT-08 adds encryption and a schedule.

- Priority: P0 (MVP) | Phase 1 | Layer: Backend | Module: Operations
- Depends on: FND-28
- Acceptance tests:
  - [ ] **PLT-14-T01** (Integration) A restore is complete. Given: A backup of the demo. When: Restore into an empty database. Then: Same rows, and sign-in works.
  - [ ] **PLT-14-T02** (Integration) A damaged backup is refused. Given: A truncated file. When: Restore. Then: A clear error and nothing changed.

#### PLT-09 Background workers

Imports, collectors and detection run in a separate worker process, so heavy work cannot slow the API.

- Priority: P0 (MVP) | Phase 1 | Layer: Backend | Module: Operations
- Depends on: FND-28, TEL-17
- Acceptance tests:
  - [ ] **PLT-09-T01** (Integration) A job runs once. Given: Two workers, one job. When: Run both. Then: It is done once.
  - [ ] **PLT-09-T02** (Integration) A worker that dies loses nothing. Given: A job cut off half way. When: Start another worker. Then: The job is finished, with nothing doubled.
  - [ ] **PLT-09-T03** (Performance) The API stays fast. Given: A 100,000-event import running. When: Call the API. Then: 95% of answers under 500 ms.

#### PLT-10 Stored findings and risk scores

Workers calculate findings and scores when data changes and store them, instead of on every request.

- Priority: P1 (Important) | Phase 1 | Layer: Backend | Module: Operations
- Depends on: PLT-09, IDN-11
- Acceptance tests:
  - [ ] **PLT-10-T01** (Integration) Stored equals calculated. Given: The demo estate. When: Compare both. Then: Identical.
  - [ ] **PLT-10-T02** (Integration) A change is picked up. Given: A stored score. When: Import a change. Then: The score is recalculated, and its age is shown until then.

#### PLT-11 Container images

Images for the API, worker and web app, and one compose file that starts them with PostgreSQL.

- Priority: P1 (Important) | Phase 1 | Layer: Backend | Module: Delivery
- Depends on: FND-28, PLT-09
- Acceptance tests:
  - [ ] **PLT-11-T01** (E2E) One command starts it. Given: A machine with Docker. When: Start the compose file. Then: Sign-in works.
  - [ ] **PLT-11-T02** (Security) Images are minimal. Given: The built images. When: Inspect and scan them. Then: Not root, no secret inside, no known critical vulnerability.

#### PLT-08 Backup and tested restore

Encrypted automatic backups, with restores checked.

- Priority: P0 (MVP) | Phase 2 | Layer: Backend | Module: Operations
- Depends on: FND-03
- Acceptance tests: written when the phase starts

#### FND-21 Key management

Encryption keys in Vault or a cloud KMS, with rotation.

- Priority: P0 (MVP) | Phase 2 | Layer: Backend | Module: App security
- Depends on: FND-13
- Acceptance tests: written when the phase starts

#### FND-22 SAML and SCIM

SAML sign-in; accounts added and removed automatically from the customer's directory.

- Priority: P1 (Important) | Phase 2 | Layer: Backend | Module: App security
- Depends on: FND-12, FND-16
- Acceptance tests: written when the phase starts

#### FND-23 Passkeys (FIDO2)

Phishing-resistant MFA.

- Priority: P1 (Important) | Phase 2 | Layer: Backend | Module: App security
- Depends on: FND-13
- Acceptance tests: written when the phase starts

#### FND-24 Access policies per organization

IP allowlist, session length, required MFA.

- Priority: P1 (Important) | Phase 2 | Layer: Backend | Module: App security
- Depends on: FND-13, FND-15
- Acceptance tests: written when the phase starts

#### FND-25 Audit log export

Sends the audit log to the customer's SIEM.

- Priority: P1 (Important) | Phase 2 | Layer: Backend | Module: App security
- Depends on: FND-06
- Acceptance tests: written when the phase starts

#### FND-26 Data retention and deletion

Each organization sets how long its data is kept.

- Priority: P1 (Important) | Phase 2 | Layer: Backend | Module: Data privacy
- Depends on: FND-11, FND-15
- Acceptance tests: written when the phase starts

#### PLT-12 Monitoring

Metrics, traces and alerts for the product itself.

- Priority: P1 (Important) | Phase 2 | Layer: Backend | Module: Operations
- Depends on: PLT-09
- Acceptance tests: written when the phase starts

#### FND-27 Scoped API keys

Limited, expiring keys for log push and integrations.

- Priority: P1 (Important) | Phase 3 | Layer: Backend | Module: App security
- Depends on: FND-14, FND-15
- Acceptance tests: written when the phase starts

#### TEL-18 Event store for large volumes

Events in ClickHouse, with every query limited to one customer inside the database: PostgreSQL row security (FND-20) does not reach it.

- Priority: P1 (Important) | Phase 3 | Layer: Backend | Module: Storage
- Depends on: FND-20, FND-28
- Acceptance tests:
  - [ ] **TEL-18-T01** (Security) Customers stay apart. Given: Events of A and B. When: Query as A, with the application filter removed. Then: Only A's events.

#### TEL-19 HTTPS log push

Log shippers send batches with a scoped key.

- Priority: P1 (Important) | Phase 3 | Layer: Backend | Module: Ingestion
- Depends on: FND-27, TEL-02
- Acceptance tests: written when the phase starts

#### PLT-15 Object storage for raw logs

Raw files in S3-compatible storage, with the same retention.

- Priority: P2 (Stretch) | Phase 3 | Layer: Backend | Module: Operations
- Depends on: TEL-17
- Acceptance tests: written when the phase starts

#### PLT-16 Queue and cluster

Redpanda or Kafka, and Kubernetes. Only when measured volume or an availability promise calls for it.

- Priority: P2 (Stretch) | Phase 4 | Layer: Backend | Module: Operations
- Depends on: PLT-11, TEL-19
- Acceptance tests: written when the phase starts

## 18. Sprint plan

Durations are planning estimates for two people working part-time. Adjust to your real pace.

| Sprint | Name | Goal | Weeks | Exit criteria | Demo outcome |
|---|---|---|---|---|---|
| S0 | Foundations | Repo, CI, config, DB, event schema, synthetic data generator, API skeleton. | 1 | make ci green with coverage gate; generator output deterministic. | Run generator and show a seeded dataset. |
| S1 | Identity core + first UI | Auth, RBAC, import, real-data handling and privacy controls, identity inventory, hygiene checks, MFA report, identity explorer, login. | 2 | All P0 IDN tests green; UI-01, UI-03, UI-10 working end to end. | Import identities and see risky ones with reasons. |
| S2 | Identity depth + Trust Map | Risk score, correlation, privilege paths, integration inventory, orphan, dormant and scope analysis, blast radius. Users and roles, account security (MFA), permission model. | 2 | IDN-11, TRM-01..TRM-05 green; graph views working. | Show the privilege path and the vendor blast radius. |
| S3 | Telemetry core | Parsers, normalization, timeline, rule engine, vendor-incident query, SBOM and package matching. Organizations and the customer role. | 2 | TEL-01..TEL-03, TEL-05 green; timeline view working. | Ingest mixed logs and see one timeline. |
| S4 | Detections & correlation | Rule library, correlation, extortion, browser, hypervisor indicators, source health, scenario harness. | 3 | Scenarios SC-01..SC-12 replay with target recall and zero high alerts on SC-12. | Replay SC-04 and watch one incident form. |
| S5 | Response | Playbooks, mock containment, approval and guardrails, rollback, cases, metrics, JIT, OOB verification. | 2 | RSP P0 and P1 green; approval console working. | Auto-contain SC-09 with approval and rollback. |
| S6 | Frontend polish & reporting | Reports, settings, problem coverage board, accessibility, responsive design. | 1 | axe shows no critical issues; E2E suite green. | Walk the coverage board from report problem to passing test. |
| S7 | Hardening & portfolio | One-command run, security hardening, performance, opt-in live connectors and adapters, demo mode, README, ADRs, demo GIF. | 1 | One-command run works from a clean machine; docs complete. | Guided demo and project walkthrough. |

- **S0 Foundations** (8 features, 70 tests): FND-01, FND-02, FND-03, FND-07, FND-08, FND-10, PLT-01, PLT-03
- **S1 Identity core + first UI** (15 features, 116 tests): FND-04, FND-05, FND-06, FND-09, FND-11, IDN-01, IDN-02, IDN-03, IDN-04, IDN-05, IDN-06, IDN-07, UI-01, UI-03, UI-10
- **S2 Identity depth + Trust Map** (18 features, 79 tests): FND-12, FND-13, FND-14, FND-15, UI-15, IDN-08, IDN-09, IDN-10, IDN-11, IDN-12, IDN-15, TRM-01, TRM-02, TRM-03, TRM-04, TRM-05, UI-04, UI-05
- **S3 Telemetry core** (17 features, 87 tests): FND-17, FND-18, FND-19, TEL-16, TEL-17, UI-17, UI-18, UI-16, TRM-06, TRM-07, TRM-08, TRM-10, TEL-01, TEL-02, TEL-03, TEL-05, UI-02
- **S4 Detections & correlation** (15 features, 47 tests): IDN-13, TRM-09, TRM-11, TRM-12, TEL-04, TEL-06, TEL-07, TEL-08, TEL-09, TEL-10, TEL-11, TEL-12, TEL-13, UI-06, PLT-04
- **S5 Response** (12 features, 46 tests): IDN-14, TEL-14, RSP-01, RSP-02, RSP-03, RSP-04, RSP-05, RSP-06, RSP-07, RSP-08, UI-07, UI-08
- **S6 Frontend polish & reporting** (5 features, 13 tests): RSP-09, UI-09, UI-11, UI-12, UI-13
- **S7 Hardening & portfolio** (8 features, 24 tests): FND-16, TEL-15, RSP-10, UI-14, PLT-02, PLT-05, PLT-06, PLT-07
- **Phase 1 Base for the first customer**: FND-20, PLT-13, FND-28, PLT-14, PLT-09, PLT-10, PLT-11
- **Phase 2 Enterprise readiness**: PLT-08, FND-21, FND-22, FND-23, FND-24, FND-25, FND-26, PLT-12
- **Phase 3 Large log volumes**: FND-27, TEL-18, TEL-19, PLT-15
- **Phase 4 Only if needed**: PLT-16

## 19. Decisions and open items

| ID | Decision | Why |
|---|---|---|
| D-01 | Python (FastAPI) backend and React + TypeScript frontend | Security tooling fits Python; React is widely recognized; both have strong test tooling. |
| D-02 | PostgreSQL is the main database from Phase 1; SQLite stays for local tests and until then (changed 2026-12-25) | Many writers at once and row-level security between customers. |
| D-03 | Git with a private remote from Phase 1 (changed 2026-12-25; before: local only) | Releases, containers and a second developer depend on it. |
| D-04 | Real data supported locally; synthetic data for tests and demos | The product must work on real environments, while tests stay repeatable and committable. |
| D-05 | Real containment is opt-in: dry-run first, approval required, protected accounts excluded | Real actions are valuable but can cause outages; safe defaults prevent accidents. |
| D-06 | Hiring risk is advisory, human review only | Avoids automated decisions about people. |
| D-07 | `make ci` stays the one gate; from Phase 1 a remote pipeline runs it on every push (changed 2026-12-25) | The same checks on a clean machine. |
| D-08 | Application roles become a permission matrix (FND-14): admin, analyst, viewer, auditor, customer. The three existing roles keep their behaviour. | A ladder cannot express an auditor (read-only plus audit log) or a customer (own organization only). Unknown roles fail closed. |
| D-09 | A customer is a user of an outside organization who sees only that organization's data, read-only (FND-15). Platform staff work across organizations. | Lets one deployment serve several customers (problem P10) without mixing their data. Confirmed by the owner on 2026-11-18; built in FND-15 (ADR 0010). |
| D-10 | Platform login hardening: authenticator-app MFA for application users, required for admins by default; single sign-on (OIDC) is a stretch feature (FND-16). Passwords stay local and the product stays offline by default. | The tool that audits MFA must not itself run without it. |
| D-11 | The product is built to be demonstrated on synthetic data: `make demo` loads three organizations dated to today, so every finding shows. Real-data checks stay possible but are not the priority (ADR 0015). | The owner wants a complete demo with competitor-level coverage before any real estate is connected. |
| D-12 | The web app keeps the access token in memory and the refresh token in an httpOnly SameSite=Strict cookie; the dev server proxies the API so no cross-origin rules are needed (ADR 0014). | No token is readable by a script that finds a cross-site scripting hole. |
| D-13 | The identity risk score is worked out from the findings of the identity checks only, as independent risks (score = 100 x (1 - product of (1 - share))), one finding per check at its worst, with weights from a setting and the levels low, medium, high, critical at 1, 25, 50 and 70 (ADR 0016). | Every point traces to a finding a person can read; the weights are a judgement, so they are visible and changeable. |
| D-14 | An HR roster is imported as personal data with only eight columns kept, matched to accounts by exact email or login (never by name), judged per organization, and never read as bad when missing or ambiguous (ADR 0017). The risk score has an `orphaned` category of weight 40. | A leaver's live account is the worst thing a roster can show, but a wrong match or a missing roster must not accuse anyone. |
| D-15 | Privilege escalation paths are found by the fewest steps from an identity to administrator access through groups, roles and permissions, in a graph built on request and never stored (ADR 0018). Equal paths are broken the same way every time. An identity with no known roles, permissions or groups is unknown, never "no path". Group and role links come from a new `access_links` import. | An analyst needs the shortest way in, the same answer twice, and to know when the data was too thin to say. |
| D-16 | One product, three doors: platform staff, enterprise administrators and customers use the same sign-in service and app, each with a portal of its own (ADR 0026). An enterprise administrator runs one organization and holds no platform permission. | One place to run, patch and audit; the server, not the page, decides what an account may do. |
| D-17 | Logs come in through collector packs run by one engine inside the API process (ADR 0027). Files work offline; vendor APIs are read-only, opt-in and limited to the vendor's hosts. | No extra service to install, and offline stays the default. |
| D-18 | The product grows in phases after the demo: 1 a base for the first customer, 2 enterprise readiness, 3 large log volumes, 4 queue and cluster only if measured need calls for them | Each part is added when someone needs it, not before. |

Open items:

- Choose where the private Git repository and its CI run (PLT-13). Nothing is pushed anywhere until the owner decides.
- Starlette's test client warns that `httpx` is deprecated in favour of `httpx2`. Verify that `httpx2` is the legitimate, maintained successor (not a look-alike package) before switching.

## 20. Portfolio notes

What to show a reviewer: the problem-to-feature-to-test mapping (UI-09), the scenario replay demo (UI-14), the coverage and CI results, and the architecture diagram.

Resume bullet templates (fill in real numbers only after you measure them):

- Built TRUSTGRID, a test-driven security analytics platform (Python, FastAPI, React, TypeScript) that turns findings from the Unit 42 2026 IR report into [N] tested features and [N] detection rules.
- Designed a YAML-based detection and correlation engine that groups cross-surface events into incidents; validated against [N] synthetic attack scenarios with [X]% recall and zero high-severity false positives on a benign baseline.
- Implemented identity and SaaS-integration risk analysis (stale accounts, excessive permissions, privilege-escalation paths, blast radius) with [X]% test coverage.

Demos use synthetic data and mock adapters so they are safe to show and share. Never put real company data in a demo or screenshots.
