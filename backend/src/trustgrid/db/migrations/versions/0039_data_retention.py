"""Per-organization data retention policies with PostgreSQL Row-Level Security (FND-26).

Revision ID: 0039_data_retention
Revises: 0038_audit_exports
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0039_data_retention"
down_revision: str | Sequence[str] | None = "0038_audit_exports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "retention_policies",
        sa.Column(
            "organization_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("events_days", sa.Integer(), nullable=True),
        sa.Column("alerts_days", sa.Integer(), nullable=True),
        sa.Column("incidents_days", sa.Integer(), nullable=True),
        sa.Column("quarantine_days", sa.Integer(), nullable=True),
        sa.Column("jobs_days", sa.Integer(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("last_run_at", sa.DateTime(), nullable=True),
        sa.Column("last_deleted", sa.JSON(), nullable=True),
        sa.Column("updated_by", sa.String(length=254), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    apply_rls(op.get_bind(), ("retention_policies",), ())


def downgrade() -> None:
    remove_rls(op.get_bind(), ("retention_policies",), ())
    op.drop_table("retention_policies")
