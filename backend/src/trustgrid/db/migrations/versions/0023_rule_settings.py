"""create the rule_settings table (TEL-05)

Revision ID: 0023_rule_settings
Revises: 0022_quarantined_events
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023_rule_settings"
down_revision: str | None = "0022_quarantined_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "rule_settings",
        sa.Column("rule_id", sa.String(40), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=True),
        sa.Column("params", sa.JSON(), nullable=True),
        sa.Column("updated_by", sa.String(36), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("rule_id"),
    )


def downgrade() -> None:
    op.drop_table("rule_settings")
