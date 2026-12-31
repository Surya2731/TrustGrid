# ADR-0044: Minimal, non-root container images and Compose stack

- **Status:** accepted, 2026-12-30
- **Feature:** PLT-11 — Container images

## Context

To deploy TRUSTGRID cleanly for the first customer, the API, background worker, and React web
app need reproducible, minimal container images that run without root privileges, bake no secrets
or local data into layers, and can be brought up together with PostgreSQL via a single Compose file.

## Decision

1. **Three multi-stage Dockerfiles**
   - `Dockerfile.api`: `python:3.12-slim-bookworm` builder using `uv sync --locked --no-dev
     --no-editable` -> minimal `python:3.12-slim-bookworm` runtime copying only `/app/.venv`. Runs
     as dedicated non-root user `10001:10001`, owns `/data` (`0700`), exposes port `8000`, and
     health-checks `GET /api/v1/health`.
   - `Dockerfile.worker`: same minimal Python 3.12-slim runtime as `10001:10001`, runs
     `python -m trustgrid.worker`, health-checks database connectivity.
   - `Dockerfile.web`: `node:22-alpine` builder runs `npm ci --legacy-peer-deps && npm run build`
     -> `nginxinc/nginx-unprivileged:1.27-alpine` runtime running as UID `101` on unprivileged port
     `8080`, serving the static SPA and proxying `/api/` to `http://api:8000` (`deploy/nginx.conf`).

2. **Strict `.dockerignore`**
   - Excludes `.env*`, `data/`, `backups/`, `.tools/`, `.venv/`, `node_modules/`, test artifacts,
     database files (`*.db`, `*.sqlite*`, `*.tgbackup`), and private key files so no local secrets
     or development data can ever enter a build context.

3. **Hardened `compose.yaml`**
   - Runs `db` (`postgres:17-alpine` with `pg_isready` healthcheck and persistent `pgdata` volume),
     one-shot `migrate`, `api` (`TRUSTGRID_WORKER_MODE=external`), `worker` (sharing `tgdata:/data`
     for staged job files), and `web` (exposing port `8080`).
   - All application containers run with `read_only: true`, ephemeral `/tmp` tmpfs, and
     `security_opt: ["no-new-privileges:true"]`.
   - Zero hardcoded secrets: `POSTGRES_PASSWORD`, `TRUSTGRID_JWT_SECRET`, and
     `TRUSTGRID_MFA_ENCRYPTION_KEY` use `${VAR:?...}` fail-fast substitution, documented in
     `.env.compose.example`.

## Consequences

- Operators can start the full PostgreSQL + API + Worker + Web stack with a single command
  (`docker compose up --build`) once secrets are provided in the environment.
- No application container runs as UID 0, no build toolchains remain in runtime images, and
  read-only root filesystems limit post-compromise persistence.
