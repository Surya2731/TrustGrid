"""integrations: observed scopes, authorising users and what an integration can create (TRM-04/05)

Revision ID: 0018_integration_use_and_reach
Revises: 0017_create_integrations
Create Date: 2026-11-24
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018_integration_use_and_reach"
down_revision: str | None = "0017_create_integrations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("integrations") as batch:
        batch.add_column(sa.Column("used_scopes", sa.JSON(none_as_null=True), nullable=True))
        batch.add_column(
            sa.Column("users", sa.JSON(), nullable=False, server_default=sa.text("'[]'"))
        )
        batch.add_column(
            sa.Column("can_create", sa.JSON(), nullable=False, server_default=sa.text("'[]'"))
        )


def downgrade() -> None:
    with op.batch_alter_table("integrations") as batch:
        batch.drop_column("can_create")
        batch.drop_column("users")
        batch.drop_column("used_scopes")
