"""record the source format and source tag on imports

Revision ID: 0005_imports_source_format
Revises: 0004_create_imports
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_imports_source_format"
down_revision: str | None = "0004_create_imports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("imports") as batch:
        batch.add_column(
            sa.Column("source_format", sa.String(24), nullable=False, server_default="generic")
        )
        batch.add_column(sa.Column("source", sa.String(64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("imports") as batch:
        batch.drop_column("source")
        batch.drop_column("source_format")
