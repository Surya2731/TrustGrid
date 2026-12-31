"""Audit log SIEM export targets with PostgreSQL Row-Level Security (FND-25).

Revision ID: 0038_audit_exports
Revises: 0037_org_access_policies
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0038_audit_exports"
down_revision: str | Sequence[str] | None = "0037_org_access_policies"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_export_targets",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=24), nullable=False),
        sa.Column("url", sa.String(length=512), nullable=False),
        sa.Column("secret_sealed", sa.String(length=4096), nullable=True),
        sa.Column("format", sa.String(length=16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("last_seq", sa.BigInteger(), nullable=False),
        sa.Column("last_exported_at", sa.DateTime(), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("created_by", sa.String(length=254), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("organization_id", "name", name="uq_audit_export_targets_org_name"),
    )
    op.create_index(
        "ix_audit_export_targets_organization_id",
        "audit_export_targets",
        ["organization_id"],
    )
    apply_rls(op.get_bind(), ("audit_export_targets",), ())


def downgrade() -> None:
    remove_rls(op.get_bind(), ("audit_export_targets",), ())
    op.drop_index("ix_audit_export_targets_organization_id", table_name="audit_export_targets")
    op.drop_table("audit_export_targets")
