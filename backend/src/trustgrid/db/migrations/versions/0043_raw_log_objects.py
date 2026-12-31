"""Raw log object storage metadata table with PostgreSQL Row-Level Security (PLT-15).

Revision ID: 0043_raw_log_objects
Revises: 0042_api_keys
Create Date: 2026-12-31
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0043_raw_log_objects"
down_revision: str | Sequence[str] | None = "0042_api_keys"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "raw_log_objects",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column("source_id", sa.String(length=128), nullable=False),
        sa.Column("parser", sa.String(length=32), nullable=False),
        sa.Column("object_key", sa.String(length=512), nullable=False),
        sa.Column("backend", sa.String(length=16), nullable=False),
        sa.Column("bucket", sa.String(length=128), nullable=True),
        sa.Column("encrypted", sa.Boolean(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=True),
        sa.Column("raw_bytes", sa.BigInteger(), nullable=False),
        sa.Column("stored_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("created_by", sa.String(length=254), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("object_key", name="uq_raw_log_objects_object_key"),
    )
    op.create_index("ix_raw_log_objects_organization_id", "raw_log_objects", ["organization_id"])
    op.create_index("ix_raw_log_objects_source_id", "raw_log_objects", ["source_id"])
    op.create_index(
        "ix_raw_log_objects_org_created", "raw_log_objects", ["organization_id", "created_at"]
    )
    apply_rls(op.get_bind(), ("raw_log_objects",), ())


def downgrade() -> None:
    remove_rls(op.get_bind(), ("raw_log_objects",), ())
    op.drop_index("ix_raw_log_objects_org_created", table_name="raw_log_objects")
    op.drop_index("ix_raw_log_objects_source_id", table_name="raw_log_objects")
    op.drop_index("ix_raw_log_objects_organization_id", table_name="raw_log_objects")
    op.drop_table("raw_log_objects")
