"""Versioned wrapped encryption keys table for key management & rotation (FND-21)

Revision ID: 0035_key_management
Revises: 0034_stored_findings
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0035_key_management"
down_revision: str | None = "0034_stored_findings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "encryption_keys",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("kek_ref", sa.String(length=255), nullable=False),
        sa.Column("wrapped_key", sa.String(length=4096), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("rotated_at", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.String(length=254), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("purpose", "version", name="uq_encryption_keys_purpose_version"),
    )
    op.create_index("ix_encryption_keys_purpose", "encryption_keys", ["purpose"])
    op.create_index("ix_encryption_keys_status", "encryption_keys", ["status"])


def downgrade() -> None:
    op.drop_index("ix_encryption_keys_status", table_name="encryption_keys")
    op.drop_index("ix_encryption_keys_purpose", table_name="encryption_keys")
    op.drop_table("encryption_keys")
