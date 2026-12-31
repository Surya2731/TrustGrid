"""PostgreSQL Row-Level Security on every tenant table (FND-20)

Revision ID: 0032_postgresql_rls
Revises: 0031_postgresql_support
Create Date: 2026-12-30
"""

from collections.abc import Sequence

from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0032_postgresql_rls"
down_revision: str | None = "0031_postgresql_support"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DIRECT_TABLES = (
    "identities",
    "imports",
    "events",
    "dataset_purges",
    "hr_records",
    "access_links",
    "integrations",
    "correlation_decisions",
    "quarantined_events",
    "collectors",
    "collector_runs",
    "alerts",
    "incident_activity",
    "incident_evidence",
    "incidents",
    "supply_packages",
    "supply_projects",
    "infra_assets",
    "people",
    "reference_entries",
    "supply_changes",
    "simulated_targets",
    "playbook_runs",
    "run_actions",
    "elevations",
    "verifications",
    "live_connections",
)
_IDENTITY_TABLES = (
    "permission_grants",
    "role_grants",
    "credentials",
    "mfa_methods",
)


def upgrade() -> None:
    apply_rls(op.get_bind(), _DIRECT_TABLES, _IDENTITY_TABLES)


def downgrade() -> None:
    remove_rls(op.get_bind(), _DIRECT_TABLES, _IDENTITY_TABLES)
