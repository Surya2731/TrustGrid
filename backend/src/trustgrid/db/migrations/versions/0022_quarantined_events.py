"""create the quarantined_events table (TEL-02)

Revision ID: 0022_quarantined_events
Revises: 0021_audit_log
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0022_quarantined_events"
down_revision: str | None = "0021_audit_log"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "quarantined_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("quarantined_at", sa.DateTime(), nullable=False),
        sa.Column("parser", sa.String(32), nullable=False),
        sa.Column("source_id", sa.String(128), nullable=False),
        sa.Column("line", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("field", sa.String(128), nullable=True),
        sa.Column("record", sa.JSON(), nullable=True),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_quarantined_events_organization_id", "quarantined_events", ["organization_id"]
    )
    op.create_index("ix_quarantined_events_source_id", "quarantined_events", ["source_id"])
    op.create_index(
        "ix_quarantined_events_quarantined_at", "quarantined_events", ["quarantined_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_quarantined_events_quarantined_at", table_name="quarantined_events")
    op.drop_index("ix_quarantined_events_source_id", table_name="quarantined_events")
    op.drop_index("ix_quarantined_events_organization_id", table_name="quarantined_events")
    op.drop_table("quarantined_events")
