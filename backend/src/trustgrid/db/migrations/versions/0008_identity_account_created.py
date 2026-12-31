"""record when each account was created in its source system

Revision ID: 0008_identity_account_created
Revises: 0007_identity_class_reason
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_identity_account_created"
down_revision: str | None = "0007_identity_class_reason"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("identities") as batch:
        batch.add_column(sa.Column("account_created", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("identities") as batch:
        batch.drop_column("account_created")
