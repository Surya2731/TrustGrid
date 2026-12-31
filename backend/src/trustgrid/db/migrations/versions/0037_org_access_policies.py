"""Per-organization access policies with PostgreSQL Row-Level Security (FND-24).

Revision ID: 0037_org_access_policies
Revises: 0036_backup_runs
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0037_org_access_policies"
down_revision: str | Sequence[str] | None = "0036_backup_runs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "organization_policies",
        sa.Column(
            "organization_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("ip_allowlist", sa.JSON(), nullable=False),
        sa.Column("session_max_hours", sa.Integer(), nullable=True),
        sa.Column("access_token_minutes", sa.Integer(), nullable=True),
        sa.Column("require_mfa", sa.Boolean(), nullable=False),
        sa.Column("updated_by", sa.String(length=254), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    apply_rls(op.get_bind(), ("organization_policies",), ())


def downgrade() -> None:
    remove_rls(op.get_bind(), ("organization_policies",), ())
    op.drop_table("organization_policies")
