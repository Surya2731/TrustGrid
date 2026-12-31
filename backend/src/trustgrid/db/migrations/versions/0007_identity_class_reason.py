"""record how each identity's class was decided

Revision ID: 0007_identity_class_reason
Revises: 0006_create_dataset_purges
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_identity_class_reason"
down_revision: str | None = "0006_create_dataset_purges"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("identities") as batch:
        batch.add_column(sa.Column("class_source", sa.String(8), nullable=True))
        batch.add_column(sa.Column("class_rule", sa.String(48), nullable=True))
        batch.add_column(sa.Column("class_reason", sa.String(255), nullable=True))
    # Every class stored before this point was given by the source (or the data generator).
    op.execute("UPDATE identities SET class_source = 'source' WHERE identity_class IS NOT NULL")


def downgrade() -> None:
    with op.batch_alter_table("identities") as batch:
        batch.drop_column("class_reason")
        batch.drop_column("class_rule")
        batch.drop_column("class_source")
