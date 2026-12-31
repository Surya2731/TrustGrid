"""create the correlation_decisions table (IDN-09)

Revision ID: 0020_correlation_decisions
Revises: 0019_credential_fingerprints
Create Date: 2026-11-24
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020_correlation_decisions"
down_revision: str | None = "0019_credential_fingerprints"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "correlation_decisions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("identity_a", sa.String(36), nullable=False),
        sa.Column("identity_b", sa.String(36), nullable=False),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("decided_by", sa.String(36), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["identity_a"], ["identities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["identity_b"], ["identities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("identity_a", "identity_b", name="uq_correlation_pair"),
    )
    op.create_index(
        "ix_correlation_decisions_organization_id", "correlation_decisions", ["organization_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_correlation_decisions_organization_id", table_name="correlation_decisions")
    op.drop_table("correlation_decisions")
