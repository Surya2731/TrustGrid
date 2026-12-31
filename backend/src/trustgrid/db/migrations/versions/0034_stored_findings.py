"""Stored identity findings and risk score snapshots with PostgreSQL RLS (PLT-10)

Revision ID: 0034_stored_findings
Revises: 0033_background_jobs
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0034_stored_findings"
down_revision: str | None = "0033_background_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("identity_risk_snapshots", "organization_risk_snapshots")


def upgrade() -> None:
    op.create_table(
        "identity_risk_snapshots",
        sa.Column("identity_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("level", sa.String(length=16), nullable=False),
        sa.Column("top_category", sa.String(length=32), nullable=True),
        sa.Column("top_reason", sa.String(length=500), nullable=True),
        sa.Column("contributions", sa.JSON(), nullable=False),
        sa.Column("no_data", sa.JSON(), nullable=False),
        sa.Column("weights_hash", sa.String(length=64), nullable=False),
        sa.Column("computed_at", sa.DateTime(), nullable=False),
        sa.Column("stale", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["identity_id"], ["identities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("identity_id"),
    )
    op.create_index(
        "ix_identity_risk_snapshots_organization_id",
        "identity_risk_snapshots",
        ["organization_id"],
    )
    op.create_index(
        "ix_identity_risk_snapshots_org_score",
        "identity_risk_snapshots",
        ["organization_id", "score"],
    )

    op.create_table(
        "organization_risk_snapshots",
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("identities", sa.Integer(), nullable=False),
        sa.Column("score", sa.Integer(), nullable=True),
        sa.Column("by_level", sa.JSON(), nullable=False),
        sa.Column("at_risk", sa.Integer(), nullable=False),
        sa.Column("at_risk_percent", sa.Float(), nullable=True),
        sa.Column("by_category", sa.JSON(), nullable=False),
        sa.Column("weights_hash", sa.String(length=64), nullable=False),
        sa.Column("computed_at", sa.DateTime(), nullable=False),
        sa.Column("stale", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("organization_id"),
    )
    apply_rls(op.get_bind(), _TABLES, ())


def downgrade() -> None:
    remove_rls(op.get_bind(), _TABLES, ())
    op.drop_table("organization_risk_snapshots")
    op.drop_index("ix_identity_risk_snapshots_org_score", table_name="identity_risk_snapshots")
    op.drop_index(
        "ix_identity_risk_snapshots_organization_id", table_name="identity_risk_snapshots"
    )
    op.drop_table("identity_risk_snapshots")
