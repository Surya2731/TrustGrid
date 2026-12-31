"""Encrypted managed backups and automated restore verification history (PLT-08).

Revision ID: 0036_backup_runs
Revises: 0035_key_management
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0036_backup_runs"
down_revision: str | Sequence[str] | None = "0035_key_management"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "backup_runs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("archive_path", sa.String(length=512), nullable=False),
        sa.Column("encrypted", sa.Boolean(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("dialect", sa.String(length=32), nullable=False),
        sa.Column("alembic_revision", sa.String(length=64), nullable=True),
        sa.Column("row_counts", sa.JSON(), nullable=False),
        sa.Column("total_rows", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("restore_tested", sa.Boolean(), nullable=False),
        sa.Column("restore_tested_at", sa.DateTime(), nullable=True),
        sa.Column("restore_status", sa.String(length=16), nullable=True),
        sa.Column("restore_error", sa.String(length=500), nullable=True),
        sa.Column("created_by", sa.String(length=254), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_backup_runs_created_at", "backup_runs", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_backup_runs_created_at", table_name="backup_runs")
    op.drop_table("backup_runs")
