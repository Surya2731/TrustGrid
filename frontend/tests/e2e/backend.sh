#!/usr/bin/env bash
# Starts a real backend on a throwaway database holding the demo estate, for the browser tests.
set -e
cd "$(dirname "$0")/../../../backend"
DIR="$(mktemp -d)"
export TRUSTGRID_DB_URL="sqlite:///$DIR/e2e.db" TRUSTGRID_DATA_DIR="$DIR" TRUSTGRID_ENV=dev
export TRUSTGRID_ACTION_MODE=approval  # the default changes nothing, so no run could be tested
# Every test signs in from one address, which the normal limit is there to stop.
export TRUSTGRID_RATE_LIMIT_PER_SECOND=1000
export TRUSTGRID_JWT_SECRET="e2e-secret-e2e-secret-e2e-secret-e2e-12345"
.venv/bin/python -m trustgrid.db.migrate upgrade >/dev/null 2>&1
.venv/bin/python -m trustgrid.datagen demo --profile small >/dev/null
exec .venv/bin/uvicorn --factory trustgrid.api.app:create_app --port "${E2E_API_PORT:-8791}" --log-level warning
