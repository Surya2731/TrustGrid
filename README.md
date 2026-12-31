# TRUSTGRID

**T**rust **R**eduction & **U**nified **S**ecurity **T**elemetry for **G**aps in **I**dentity & **D**efense

TRUSTGRID is an end-to-end identity security, trust-surface mapping, unified telemetry, and human-approved containment platform. It discovers excessive trust across human, machine, AI, and shadow accounts; maps third-party integrations, packages, and supply-chain blast radius; normalizes and correlates telemetry from multiple sources onto a single timeline; and executes safe, reversible containment playbooks with strict multi-tenant isolation.

The platform is built test-first around the operational findings of the *Global Incident Response Report 2026* by Palo Alto Networks Unit 42 (with which it has no affiliation). **All bundled demo data is 100% synthetic** — no real person, organization, or incident appears in the repository.

![A tour of the demo in half a minute: a guided attack, the incident it makes, a playbook that waits for approval, the report and the coverage board](docs/portfolio/demo.gif)

---

## Table of Contents

- [Core Capabilities](#core-capabilities)
- [Architecture & Tech Stack](#architecture--tech-stack)
- [Quick start](#quick-start)
- [Sign in](#sign-in)
- [Deployment (Docker Compose & Kubernetes)](#deployment-docker-compose--kubernetes)
- [Security Model & Multi-Tenancy](#security-model--multi-tenancy)
- [Testing & Continuous Integration](#testing--continuous-integration)
- [Project Layout](#project-layout)
- [Commands](#commands)
- [Documentation](#documentation)

---

## Core Capabilities

### 1. Identity Fabric
- **Unified Inventory & Classification**: Ingests accounts from directories, cloud IAM, SaaS, and CSV/JSON imports, classifying each identity as `human`, `machine`, `ai_agent`, or `shadow` with explainable rules.
- **Hygiene & Over-Privilege Analysis**: Detects stale and never-used accounts, granted vs. used permission drift, wildcard and sensitive-service grants (`*`, `iam:*`), standing administrators, overdue API keys/credentials, weak or missing MFA, shared accounts, and reused secrets.
- **Correlation, Orphans & Privilege Paths**: Correlates the same person across directories with analyst confirmation workflows, matches accounts against HR rosters to flag active leaver/orphan accounts, and maps multi-hop privilege escalation paths to admin.
- **Explainable Risk Scoring & Snapshots**: Computes transparent 0–100 identity and organization risk scores traceable to every underlying finding, with precomputed database snapshots (`identity_risk_snapshots` / `organization_risk_snapshots`) and automatic staleness tracking.
- **Just-in-Time Elevation & People Risk**: Supports time-bound access elevation requests with two-person approval, automatic expiry, and people-risk review workflows.

### 2. Trust Map & Supply Chain
- **Integration & OAuth Blast Radius**: Inventories third-party applications, scopes, and credentials; flags ownerless apps and apps whose owner departed; calculates downstream blast radius; and generates ordered Markdown revocation plans.
- **Software Supply Chain**: Parses CycloneDX SBOMs, `package-lock.json`, and Python `requirements.txt` manifests to track packages, versions, advisories, and exposure paths.
- **"Are We Affected?" Advisory Lookup**: Answers vendor and package exposure queries in seconds with clear `affected`, `not_affected`, or `cannot_say` verdicts.
- **Exposure Management**: Tracks remote management tools and internet-facing infrastructure assets alongside risk ranking and remediation records.

### 3. Unified Telemetry & Detection
- **Collectors & Normalization**: Built-in collector packs (Okta, Entra ID, AWS, Active Directory, SaaS, AI platform prompts with secret-safe snippet redaction) supporting folder drop, scheduled API polling with checkpoints and exponential backoff, and quarantine for malformed records.
- **High-Volume Ingestion & Raw Log Archival**: Scoped API-key HTTPS log push (`/api/v1/ingest/push`), raw log archival to S3-compatible (MinIO/AWS S3) or local object storage, optional ClickHouse event store with database-enforced `ROW POLICY` tenant isolation, and optional Redpanda/Kafka streaming queue.
- **Detection Rules, ATT&CK Coverage & Correlation**: YAML detection rule engine with validation and live toggles, reference lists, MITRE ATT&CK coverage matrix, deterministic attack scenario replay, unified entity timelines, and automated alert-to-incident grouping.

### 4. Machine-Speed Response & Reporting
- **Safe Containment Playbooks**: Dry-run by default; in approval mode, analysts propose containment runs and approvers review every step before execution. Includes simulated targets for demos and optional live connectors for Entra ID, Okta, and AWS.
- **Guardrails & Reversibility**: Hard break-glass/protected-account exclusions, global emergency response stop switch, out-of-band verification for sensitive resets, full step rollback, and dataset purge accounting for remaining live changes.
- **Exports & Auditability**: Generates PDF, CSV, JSON, and Markdown reports; maintains a tamper-evident hash-chained audit log across all state-changing routes with SIEM export targets.

### 5. Enterprise Authentication, Operations & Observability
- **Authentication & Provisioning**: Argon2id password hashing, HttpOnly refresh cookies, TOTP MFA with recovery codes, Passkeys / FIDO2 WebAuthn, OIDC SSO, SAML 2.0, SCIM 2.0 user provisioning, scoped API keys with rotation, and per-organization access/IP/session policies.
- **Cryptography, Backups & Retention**: Pluggable envelope key management (`KeyManager`) with rotation and re-wrap, encrypted automated database backups with tested restore verification, and per-organization data retention policies with purge/scrub execution.
- **Observability & Workers**: Prometheus `/api/v1/metrics` text exposition, W3C `traceparent` distributed tracing with optional OTLP/HTTP export, self-health alerting rules (`deploy/prometheus-alerts.yaml`), and out-of-process background workers.

---

## Architecture & Tech Stack

```text
+-----------------------------------------------------------------------------+
|  Web App (React 19 + TypeScript + Vite + Nginx reverse proxy)               |
+--------------------------------------+--------------------------------------+
                                       | HTTPS / REST (/api/v1, HttpOnly cookies)
                                       v
+-----------------------------------------------------------------------------+
|  API Server (FastAPI + Pydantic v2 + SQLAlchemy 2 + Alembic)                |
|  - Fail-closed startup guards: auth, RBAC permissions, audit coverage       |
|  - Middleware: security headers, CORS, sliding-window rate limits,          |
|    body limits, Prometheus metrics, W3C Trace Context                       |
+-------------------+---------------------------+-----------------------------+
                    |                           |
                    v                           v
+-----------------------------------+   +-------------------------------------+
|  Primary Database                 |   |  Background Worker (PLT-09 / PLT-16)|
|  - PostgreSQL 17 with RLS         |   |  - Ingestion, detection, risk       |
|    (43 Alembic migrations)        |   |    snapshots, backups, retention    |
|  - SQLite for local dev & demos   |   |  - Optional Redpanda/Kafka consumer |
+-----------------------------------+   +-------------------------------------+
                    |
                    +---> Optional Scale Profile (--profile scale)
                          - ClickHouse event store (DB-enforced ROW POLICY)
                          - S3 / MinIO object storage for raw log archives
                          - Redpanda / Kafka streaming ingestion queue
```

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, Argon2id, PyJWT, Cryptography, ReportLab, Structlog, HTTPX |
| Primary Storage | PostgreSQL 17 (with Row-Level Security), SQLite (local/dev) |
| Optional Scale Storage & Queue | ClickHouse, S3 / MinIO, Redpanda / Kafka |
| Frontend | React 19, TypeScript, Vite, TanStack Query, Vitest, Playwright |
| Containers & Orchestration | Multi-stage non-root Dockerfiles (`api`, `worker`, `web`), Docker Compose, Kubernetes Kustomize (`deploy/k8s/`) |

---

## Quick start

Linux or macOS with [uv](https://docs.astral.sh/uv/), [Node.js](https://nodejs.org/) 22.12 or later, and `make`:

```bash
make setup
make run DEMO=1
```

`make setup` downloads backend and frontend packages (requires internet once); afterward, the application runs completely offline. `make run DEMO=1` runs all database migrations, loads three synthetic demo organizations on first start, launches both the API and web UI, and prints the local URL when ready. Press `Ctrl-C` to stop both.

Windows, or environments without `make`:

```bash
uv run scripts/trustgrid.py setup
uv run scripts/trustgrid.py run --demo
```

For full machine setup and troubleshooting, see [docs/LAPTOP-SETUP.md](docs/LAPTOP-SETUP.md).

---

## Sign in

Open <http://localhost:5173>. Every synthetic demo account uses the password `Demo-Passw0rd!2026`.

| Account | Role | Scope |
|---|---|---|
| `admin@demo.test` | Administrator | Full platform access across all three demo organizations |
| `analyst@demo.test` | Analyst | Alerts, incidents, detection, and playbook requests (cannot approve own runs or administer users) |
| `viewer@demo.test` | Viewer | Read-only across security views |
| `auditor@demo.test` | Auditor | Read-only plus full audit log visibility |
| `admin@northwind.demo`, `admin@contoso.demo` | Enterprise Administrator | Administers a single organization only |
| `customer@northwind.demo`, `customer@contoso.demo` | Customer | Read-only access to a single organization |

Because this demo password is published here, the server refuses to start in production (`TRUSTGRID_ENV=prod`) or real-data mode if any account still holds it. To start with an empty database and your own administrator account:

```bash
make run
# In a second terminal:
make create-user EMAIL=you@example.com ROLE=admin
```

---

## Deployment (Docker Compose & Kubernetes)

### Docker Compose (Production-Style 5-Service Stack)
Copy `.env.compose.example` to `.env`, populate strong secrets (`POSTGRES_PASSWORD`, `TRUSTGRID_JWT_SECRET`, `TRUSTGRID_MFA_ENCRYPTION_KEY`), and start PostgreSQL 17, one-shot Alembic migration job, API, external background worker, and Nginx web proxy:

```bash
cp .env.compose.example .env
# Edit .env with generated secrets
make compose-up
```

All application containers run as non-root users (`UID 10001` for `api`/`worker`, `UID 101` for `web`), with `read_only: true` root filesystems and `no-new-privileges:true`.

To include optional high-volume scale services (ClickHouse, MinIO, Redpanda):

```bash
docker compose --profile scale up --build -d
```

### Kubernetes
Production-ready Kustomize manifests live in `deploy/k8s/` (Namespace, ConfigMap, Secret template, Alembic Migration Job, API/Worker/Web Deployments, Ingress, and NetworkPolicy):

```bash
kubectl apply -k deploy/k8s/
```

---

## Security Model & Multi-Tenancy

- **Fail-Closed Startup Guards**: On process boot, the API refuses to start if any non-public route lacks authentication, explicit RBAC permission metadata, or declared audit-log coverage.
- **Defense-in-Depth Tenant Isolation**: Every tenant-scoped SQLAlchemy query receives automatic `organization_id` loader criteria, backed by database-enforced PostgreSQL 17 Row-Level Security (`FORCE ROW LEVEL SECURITY`) policies across all tenant tables and ClickHouse `ROW POLICY` rules when enabled.
- **Safe Defaults**: Playbook containment defaults to `dry_run`, external network calls are disabled unless explicitly enabled (`TRUSTGRID_ALLOW_EXTERNAL_CALLS`), Swagger/OpenAPI docs are disabled in `prod`, and account lockout/timing behavior prevents email enumeration.
- **Zero Secrets in Source**: Repository secret scanning (`scripts/scan_secrets.py`) and Bandit static analysis run as mandatory CI gates.

---

## Testing & Continuous Integration

Run the entire CI pipeline locally with a single command:

```bash
make ci
```

The CI pipeline ([.github/workflows/ci.yml](.github/workflows/ci.yml) and [Makefile](Makefile)) enforces every gate:

| Gate | Command | Scope & Threshold |
|---|---|---|
| Backend lint & types | `make lint` | `ruff check .`, `ruff format --check .`, `mypy src` (`strict = true`) |
| Documentation integrity | `make docs-check` | Offline verification of every Markdown link and heading anchor |
| Backend tests & coverage | `make coverage` | Full unit, API, integration, contract, security & PostgreSQL RLS suite (`>= 85%` branch + line coverage) |
| Performance & scale | `make perf` | 100,000-event ingestion throughput, p95 `< 500 ms` across 35 endpoints, ReDoS bounds |
| Static & secret security | `make security` | `bandit -q -r src` + `scripts/scan_secrets.py` |
| Frontend lint & types | `make fe-lint` | `eslint`, `prettier --check`, `tsc -b --noEmit` |
| Frontend tests & coverage | `make fe-test` | Vitest unit & component suite (`>= 80%` coverage) |
| Browser E2E | `make e2e` | Playwright tests against a real migrated & seeded backend (including light/dark accessibility checks) |
| Containers & Compose | `test_plt_11_containers.py` | Live multi-stage image builds, non-root & secret-free inspection, full PostgreSQL 17 Compose boot & sign-in |

---

## Project Layout

```text
TrustGrid/
├── backend/                  # FastAPI backend, SQLAlchemy models, 43 Alembic migrations, pytest suites
│   ├── src/trustgrid/        # Domain packages (api, auth, audit, collect, crypto, db, detect, identity,
│   │                         # incidents, ingest, monitoring, response, storage, supply, trustmap, worker)
│   └── tests/                # unit, api, integration, security, performance, contract tests
├── frontend/                 # React 19 + TypeScript + Vite web app, Vitest & Playwright E2E suites
├── deploy/                   # Kubernetes Kustomize manifests, ClickHouse init SQL, Prometheus alert rules
├── docs/                     # Architecture, setup guide, specification, 57 ADRs, manual test plan & tracker
├── scripts/                  # Cross-platform runner, docs link checker, secret scanner, packaging helpers
├── .github/workflows/ci.yml  # GitHub Actions CI mirroring make ci + PostgreSQL 17 + container smoke test
├── Dockerfile.{api,worker,web}
├── compose.yaml
└── Makefile
```

---

## Commands

| Command | Description |
|---|---|
| `make setup` | Install backend (`uv sync --locked`) and frontend + Playwright dependencies |
| `make run DEMO=1` | Migrate, seed synthetic demo data, and launch API + web app |
| `make migrate` | Apply all Alembic migrations to `TRUSTGRID_DB_URL` |
| `make copy-db FROM=... TO=...` | Copy data between SQLite and PostgreSQL |
| `make backup OUT=...` / `make restore IN=...` | Create or restore a verified (and optionally encrypted) database backup |
| `make worker` | Run the out-of-process background worker |
| `make compose-up` / `make compose-down` | Build and start/stop the Docker Compose stack |
| `make test`, `make fe-test`, `make e2e` | Run backend, frontend, and Playwright browser test suites |
| `make ci` | Run every required quality, coverage, performance, security, and E2E gate |
| `make help` | List all available Make targets |

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md): system design, module boundaries, and data flow
- [Laptop & New Machine Setup](docs/LAPTOP-SETUP.md): step-by-step installation and troubleshooting
- [Contributing](CONTRIBUTING.md): coding standards, testing rules, and CI expectations
- [Demo Walkthrough](docs/portfolio/README.md): guided walkthrough of the synthetic demo estate
- [Specification](docs/PROJECT.md) and [Architecture Decision Records](docs/adr)
- [Manual Test Plan](docs/MANUAL-TEST-PLAN.md) and [Feature & Test Tracker](docs/TRUSTGRID-Feature-and-Test-Plan.xlsx)
- [Security Policy](SECURITY.md)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
