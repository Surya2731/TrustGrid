"""credentials: fingerprint (a hash, never a secret) and environment (IDN-15)

Revision ID: 0019_credential_fingerprints
Revises: 0018_integration_use_and_reach
Create Date: 2026-11-24
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019_credential_fingerprints"
down_revision: str | None = "0018_integration_use_and_reach"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("credentials") as batch:
        batch.add_column(sa.Column("fingerprint", sa.String(128), nullable=True))
        batch.add_column(sa.Column("environment", sa.String(32), nullable=True))
    op.create_index("ix_credentials_fingerprint", "credentials", ["fingerprint"])


def downgrade() -> None:
    op.drop_index("ix_credentials_fingerprint", table_name="credentials")
    with op.batch_alter_table("credentials") as batch:
        batch.drop_column("environment")
        batch.drop_column("fingerprint")
