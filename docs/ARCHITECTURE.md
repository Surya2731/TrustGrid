# Architecture

One Python process serves the API and does the background work. One web app talks to it. One SQLite file holds everything. Nothing else has to be installed, and by default nothing leaves the computer.

The [specification](PROJECT.md#4-architecture) has the full detail, and the [decision records](adr) say why things are as they are.

## The parts

```mermaid
flowchart LR
  subgraph IN[What comes in]
    F[Files: identities, integrations,<br/>dependency lists, HR roster]
    L[Log exports and<br/>read-only vendor APIs, opt-in]
    G[Synthetic generator<br/>for the demo and tests]
  end
  subgraph API[API process: FastAPI]
    IMP[Import and checks]
    COL[Collectors, parsers,<br/>normalizer, quarantine]
    ANA[Identity, trust map and<br/>supply chain analysis]
    DET[Rules engine<br/>YAML files]
    INC[Alerts and incidents]
    RES[Playbooks:<br/>guardrails, approval, undo]
    REP[Reports and exports]
    AUD[Audit log, append-only]
  end
  DB[(SQLite)]
  SIM[Simulated systems]
  REAL[Real systems<br/>off by default]
  UI[Web app: React]

  F --> IMP --> DB
  L --> COL --> DB
  G --> IMP & COL
  DB --> ANA
  DB --> DET --> INC --> DB
  DB --> REP
  INC --> RES
  RES --> SIM
  RES -.->|only when switched on<br/>and approved| REAL
  RES --> AUD
  ANA & INC & REP -->|/api/v1| UI
  UI -->|a person decides| RES
```

## Where things are

The backend is `backend/src/trustgrid`:

| Package | What it does |
|---|---|
| `api` | Routes, request limits, error answers. No business logic |
| `auth`, `audit`, `core`, `crypto`, `monitoring`, `settings` | Sign-in with a password, MFA, passkeys, OIDC/SAML SSO, and SCIM directory sync; the audit log and SIEM export; configuration and logging; envelope encryption, KMS/Vault providers and key rotation; Prometheus metrics, W3C/OpenTelemetry tracing and self-health alerts; runtime settings |
| `db` | Tables, migrations, repositories, PostgreSQL dialect/RLS, copy, backup/restore, and the separation of organizations |
| `ingest`, `collect`, `storage`, `worker` | File import; log parsers and normalizer; scheduled collectors; S3-compatible and local object storage for raw logs; out-of-process background workers |
| `identity`, `elevation`, `verification` | Account inventory, checks, privilege paths, risk score; temporary access; second-channel checks |
| `trustmap`, `supply`, `exposure` | Integrations and blast radius; dependency lists and advisories; remote tools, devices and contractor risk |
| `detect`, `timeline`, `incidents` | Detection rules; one timeline; alerts grouped into incidents, with their metrics |
| `response` | Playbooks, guardrails, approval, undo, and the simulated systems they act on. `response/live` holds the connections to Entra ID, Okta and AWS, which are off by default |
| `reporting` | Incident reports as PDF and Markdown, lists as CSV, and the board that traces each problem to its tests |
| `datagen`, `scenarios`, `guided` | Synthetic data; attack scenarios with their scores; the guided demo, which plays them in an organization of its own |

The web app is `frontend/src`: `pages` has one folder or file per screen, `auth` the session, `api` the client with types generated from the API's own description.

## From a log line to a contained account

1. A parser reads the vendor's format, and the normalizer turns each record into the [common event schema](PROJECT.md#11-common-event-schema). A record that cannot be read goes to quarantine with the reason. Nothing is dropped silently ([ADR 0023](adr/0023-log-normalization-pipeline.md)).
2. Rules are YAML files: a count in a window, a sequence of steps, or far above the usual ([ADR 0024](adr/0024-detection-rule-engine.md)). A value that is missing is never read as good or bad.
3. Alerts that share a person, device, address or session within a time window become one incident ([ADR 0028](adr/0028-alerts-incidents-and-time-to-exfiltration.md)).
4. A playbook plans its steps and shows them as a dry run. Guardrails keep protected accounts out and block automatic runs that are too large. A person approves, and what was approved is what runs ([ADR 0033](adr/0033-playbooks-guardrails-and-undo.md)).
5. Each change is written to the audit log in the same transaction ([ADR 0019](adr/0019-immutable-audit-log.md)), and what a step changed can be undone where that is possible.
6. The report of an incident is written from what is stored: what happened, what was done, what to do next, and what is **not** known ([ADR 0036](adr/0036-reports-and-exports.md)).

## Real systems

Playbooks act on simulated systems. A run on a real one needs all of this: the settings `TRUSTGRID_ENABLE_LIVE_ACTIONS` and `TRUSTGRID_ALLOW_EXTERNAL_CALLS`, a `TRUSTGRID_ACTION_MODE` other than `dry_run`, a connection that an administrator added and switched on, a dry run on the same real systems first, and a person who approves. It never starts by itself, and protected accounts are left alone whatever anybody approves ([RSP-10](PROJECT.md#rsp-10-live-containment-adapters-opt-in)).

## Decisions that shape everything

| Decision | Why | Record |
|---|---|---|
| Organizations are kept apart in one place, on the database session | A query cannot forget the filter | [ADR 0010](adr/0010-organizations-and-tenant-scoping.md) |
| The app does not start if a route has no access rule, or changes something and is not on the audit list | A new route cannot forget either | [ADR 0009](adr/0009-role-and-permission-model.md), [ADR 0019](adr/0019-immutable-audit-log.md) |
| The access token stays in memory; the refresh token is in a cookie that scripts cannot read | A script injected into the page finds no token in storage | [ADR 0014](adr/0014-web-app-and-session-handling.md) |
| Single sign-on is off until it is set up; a group gives staff roles only, and no known group means no access | A provider must not hand out more than was agreed | [ADR 0035](adr/0035-single-sign-on.md) |
| Only some settings can be changed in the app. Real actions, outside calls and secrets stay in the environment | Whoever takes over an administrator's session must not be able to switch the safeguards off | [ADR 0037](adr/0037-settings-guided-demo-and-hardening.md) |
| No outside call unless a setting allows it | Safe to try with real exports | [ADR 0002](adr/0002-real-data-mode-and-purge.md) |
| The demo is dated to today and marked synthetic, row by row | Findings stay true on any day, and the demo can be removed completely | [ADR 0015](adr/0015-demo-data-layer.md) |

## What `make run` starts

```mermaid
flowchart LR
  B[Browser] -->|localhost:5173| V[Web app server]
  V -->|/api| A[API on 127.0.0.1:8000]
  A --> D[(data/trustgrid.db)]
  R[scripts/trustgrid.py] -->|starts, checks, stops| V & A
```

Both servers listen on this computer only. The browser sees one address, so the session cookie needs no exception. On the first start the script creates `data/jwt-secret`, readable by its owner only, and the tables. That key signs the sessions and protects the authenticator secrets and the fingerprints of contractor data: without it, people sign in and enrol again, and old fingerprints no longer match new ones.

## Known limits

- In single-process SQLite mode, SQLite allows one writer at a time. Production deployments use PostgreSQL 17 with Row-Level Security ([ADR 0039](adr/0039-postgresql-support.md), [ADR 0040](adr/0040-postgresql-row-level-security.md)), out-of-process workers (`TRUSTGRID_WORKER_MODE=external`, [ADR 0042](adr/0042-background-workers.md)), stored risk snapshots ([ADR 0043](adr/0043-stored-findings-and-risk-scores.md)), and the Compose container stack ([ADR 0044](adr/0044-container-images.md)).
- The detection scores come from scenarios written by the same people as the rules. They guard against breakage and do not measure detection of real attacks ([ADR 0031](adr/0031-attack-scenarios-and-scoring.md)).
- Log sources, single sign-on and live connections were tested against stand-ins, **never against a real tenant** ([ADR 0027](adr/0027-collector-packs-and-engine.md), [ADR 0035](adr/0035-single-sign-on.md)).

Each decision record has its own list of limits.
