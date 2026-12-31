"""create the access_links table (privilege graph edges, IDN-10)

Revision ID: 0016_create_access_links
Revises: 0015_create_hr_records
Create Date: 2026-11-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016_create_access_links"
down_revision: str | None = "0015_create_hr_records"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "access_links",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("from_type", sa.String(16), nullable=False),
        sa.Column("identity_id", sa.String(36), nullable=True),
        sa.Column("from_key", sa.String(255), nullable=False),
        sa.Column("from_ref", sa.String(255), nullable=False),
        sa.Column("to_key", sa.String(255), nullable=False),
        sa.Column("to_ref", sa.String(255), nullable=False),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["identity_id"], ["identities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id",
            "kind",
            "from_type",
            "from_key",
            "to_key",
            name="uq_access_links_edge",
        ),
    )
    op.create_index("ix_access_links_organization_id", "access_links", ["organization_id"])
    op.create_index("ix_access_links_identity_id", "access_links", ["identity_id"])


def downgrade() -> None:
    op.drop_index("ix_access_links_identity_id", table_name="access_links")
    op.drop_index("ix_access_links_organization_id", table_name="access_links")
    op.drop_table("access_links")
