"""Failed sign-ins for addresses without an account (FND-04)

Revision ID: 0030_unknown_sign_ins
Revises: 0029_platform
"""

import sqlalchemy as sa
from alembic import op

revision = "0030_unknown_sign_ins"
down_revision = "0029_platform"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "unknown_sign_ins",
        sa.Column("address_hash", sa.String(length=64), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False),
        sa.Column("locked_until", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("address_hash", name=op.f("pk_unknown_sign_ins")),
    )
    op.create_index(
        "ix_unknown_sign_ins_updated_at", "unknown_sign_ins", ["updated_at"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_unknown_sign_ins_updated_at", table_name="unknown_sign_ins")
    op.drop_table("unknown_sign_ins")
