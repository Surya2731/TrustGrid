# TRUSTGRID task runner. Uses the tools installed in .tools/ (never the system Python or Node).
TG := $(CURDIR)/.tools
export PATH := $(TG)/bin:$(TG)/node/bin:$(PATH)
export UV_PYTHON_INSTALL_DIR := $(TG)/python
export UV_CACHE_DIR := $(TG)/uv-cache
export UV_PYTHON_PREFERENCE := only-managed
# Without this a new computer gets the newest Python.
export UV_PYTHON := 3.12
export UV_PYTHON_INSTALL_BIN := 0
export UV_PYTHON_BIN_DIR := $(TG)/bin
# Keep the database in TrustGrid/data no matter which folder uv runs from (override with the env var).
export TRUSTGRID_DATA_DIR ?= $(CURDIR)/data
export TRUSTGRID_DB_URL ?= sqlite:///$(TRUSTGRID_DATA_DIR)/trustgrid.db

BACKEND := backend
UVRUN := cd $(BACKEND) && uv run
LAUNCH := uv run --quiet scripts/trustgrid.py

.DEFAULT_GOAL := help
.PHONY: help versions setup migrate copy-db backup restore worker compose-up compose-down create-user unlock-user set-password test test-unit seed demo fe-lint fe-test e2e fe-audit dev-ui api demo-api lint format typecheck coverage security audit ci run docs-check zip snapshot clean

help: ## List commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

versions: ## Show the tool versions in use
	@echo "python: $$(cd $(BACKEND) && uv run python --version 2>&1)"
	@echo "uv:     $$(uv --version)"
	@echo "node:   $$(node --version)"
	@echo "npm:    $$(npm --version)"

setup: ## Install backend dependencies (and frontend once it exists)
	cd $(BACKEND) && uv sync --locked
	cd frontend && npm ci --legacy-peer-deps && npx playwright install chromium-headless-shell

migrate: ## Create or update the database tables
	@mkdir -p "$(TRUSTGRID_DATA_DIR)" && chmod 700 "$(TRUSTGRID_DATA_DIR)"
	$(UVRUN) python -m trustgrid.db.migrate upgrade

copy-db: ## Copy a database (e.g. SQLite -> PostgreSQL). Example: make copy-db FROM=sqlite:///data/trustgrid.db TO=postgresql://...
	@test -n "$(FROM)" && test -n "$(TO)" || { echo "usage: make copy-db FROM=<url> TO=<url>"; exit 2; }
	$(UVRUN) python -m trustgrid.db.copy --from "$(FROM)" --to "$(TO)"

backup: ## Create a verified database backup archive. Example: make backup OUT=backups/db.tgbackup
	@test -n "$(OUT)" || { echo "usage: make backup OUT=backups/db.tgbackup"; exit 2; }
	$(UVRUN) python -m trustgrid.db.backup create --out "$(OUT)"

restore: ## Restore a database backup archive into a clean target. Example: make restore IN=backups/db.tgbackup
	@test -n "$(IN)" || { echo "usage: make restore IN=backups/db.tgbackup"; exit 2; }
	$(UVRUN) python -m trustgrid.db.backup restore --in "$(IN)"

worker: ## Run the out-of-process background worker (PLT-09)
	$(UVRUN) python -m trustgrid.worker

compose-up: ## Build and start PostgreSQL + API + Worker + Web via compose.yaml (PLT-11)
	docker compose up --build -d

compose-down: ## Stop the Compose stack (keeps named volumes)
	docker compose down

create-user: ## Create a user (asks for the password). Example: make create-user EMAIL=me@example.com ROLE=admin
	@test -n "$(EMAIL)" || { echo "usage: make create-user EMAIL=you@example.com ROLE=admin"; exit 2; }
	$(UVRUN) python -m trustgrid.cli create-user --email "$(EMAIL)" --role "$(or $(ROLE),viewer)"

unlock-user: ## Let somebody sign in again after too many wrong passwords. Example: make unlock-user EMAIL=me@example.com
	@test -n "$(EMAIL)" || { echo "usage: make unlock-user EMAIL=you@example.com"; exit 2; }
	$(UVRUN) python -m trustgrid.cli unlock-user --email "$(EMAIL)"

set-password: ## Give an account a new password (asks for it). Example: make set-password EMAIL=me@example.com
	@test -n "$(EMAIL)" || { echo "usage: make set-password EMAIL=you@example.com"; exit 2; }
	$(UVRUN) python -m trustgrid.cli set-password --email "$(EMAIL)"

seed: migrate ## Load synthetic demo data (seed 42, medium, scenario SC-01). Example: make seed SCENARIO=SC-12
	$(UVRUN) python -m trustgrid.datagen --seed $(or $(SEED),42) --profile $(or $(PROFILE),medium) --scenario $(or $(SCENARIO),SC-01) --load

demo: ## Load the demo: 3 organizations of synthetic data and a login per role (dev only)
	@$(LAUNCH) demo --seed $(or $(SEED),42) --profile $(or $(PROFILE),medium)

test: ## Run all backend tests
	$(UVRUN) pytest

test-unit: ## Run fast unit tests only
	$(UVRUN) pytest tests/unit

lint: ## ruff (lint + format check) and mypy
	$(UVRUN) ruff check .
	$(UVRUN) ruff format --check .
	$(UVRUN) mypy src

format: ## Auto-format the code
	$(UVRUN) ruff check --fix .
	$(UVRUN) ruff format .

typecheck: ## mypy only
	$(UVRUN) mypy src

# COV_MIN overrides the threshold in pyproject.toml (85); PYTEST_ARGS narrows the run (both for tests of the gate).
coverage: ## Tests with the coverage gate (fails below 85%); speed tests run in `perf`, not here
	$(UVRUN) pytest --cov --cov-report=term-missing -m "not performance" $(if $(COV_MIN),--cov-fail-under=$(COV_MIN)) $(PYTEST_ARGS)

# Coverage tracing slows Python by about a third, so a speed floor measured under it fails code that is fast.
perf: ## Speed tests (throughput floors), run without coverage tracing
	$(UVRUN) pytest -m performance --no-cov

security: ## bandit static security scan and a search for secrets (offline)
	$(UVRUN) bandit -q -r src
	@uv run --quiet scripts/scan_secrets.py

audit: fe-audit ## pip-audit and npm audit dependency vulnerability checks (need internet)
	$(UVRUN) pip-audit

fe-audit:
	cd frontend && npm audit --omit=dev

fe-lint: ## Frontend: eslint, prettier check and the TypeScript compiler
	cd frontend && npx eslint .
	cd frontend && npx prettier --check .
	cd frontend && npx tsc -b --noEmit

fe-test: ## Frontend: unit and component tests with the coverage gate (80%)
	cd frontend && npx vitest run --coverage

e2e: ## Frontend: browser tests against a real backend on a throwaway demo database
	cd frontend && npx playwright test

api: ## Run the API on http://localhost:8000 (docs at /docs). Needs TRUSTGRID_JWT_SECRET
	$(UVRUN) uvicorn --factory trustgrid.api.app:create_app --host 127.0.0.1 --port 8000 --no-proxy-headers --no-server-header

demo-api: ## Run the API for the demo: playbooks act on the simulated systems once a person approves
	TRUSTGRID_ACTION_MODE=approval $(MAKE) api

dev-ui: ## Run the web app on http://localhost:5173 (start the API first: make api)
	cd frontend && npx vite --host 127.0.0.1 --port 5173

ci: lint docs-check coverage perf security fe-lint fe-test e2e ## Every gate that must pass before a feature is Done
	@echo "CI gates passed"

run: ## Start the API and the web app together (Ctrl-C stops both). DEMO=1 loads the demo data first
	@$(LAUNCH) run $(if $(DEMO),--demo)

docs-check: ## Check every link and heading in the documentation (offline)
	@uv run --quiet scripts/check_docs.py

zip: ## Make the .zip for another computer (no data, secrets or packages). Example: make zip OUT=/tmp/trustgrid.zip
	@uv run --quiet scripts/make_zip.py $(if $(OUT),--out "$(OUT)")

snapshot: ## Save a dated .zip of the project into backups/
	@umask 077 && mkdir -p backups && chmod 700 backups && uv run --quiet scripts/make_zip.py $(if $(OUT),--out "$(OUT)")

clean: ## Remove caches and coverage output
	find . -name __pycache__ -not -path './.tools/*' -prune -exec rm -rf {} +
	rm -rf $(BACKEND)/.hypothesis $(BACKEND)/.pytest_cache $(BACKEND)/.mypy_cache $(BACKEND)/.ruff_cache $(BACKEND)/.coverage
