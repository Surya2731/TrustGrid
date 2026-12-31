"""create the audit_log table, append-only (FND-06)

Revision ID: 0021_audit_log
Revises: 0020_correlation_decisions
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.dialect import PG_APPEND_ONLY_STATEMENTS, PG_DROP_APPEND_ONLY_STATEMENTS
from trustgrid.db.models import APPEND_ONLY_TRIGGERS

revision: str = "0021_audit_log"
down_revision: str | None = "0020_correlation_decisions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_log",
        sa.Column("seq", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("actor_id", sa.String(36), nullable=True),
        sa.Column("actor_email", sa.String(254), nullable=True),
        sa.Column("actor_role", sa.String(16), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target_type", sa.String(32), nullable=True),
        sa.Column("target_id", sa.String(64), nullable=True),
        sa.Column("before", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("after", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("request_id", sa.String(64), nullable=True),
        sa.Column("hash", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("seq"),
        sa.UniqueConstraint("id"),
        sqlite_autoincrement=True,
    )
    op.create_index("ix_audit_log_occurred_at", "audit_log", ["occurred_at"])
    op.create_index("ix_audit_log_organization_id", "audit_log", ["organization_id"])
    op.create_index("ix_audit_log_actor_id", "audit_log", ["actor_id"])
    op.create_index("ix_audit_log_action", "audit_log", ["action"])
    op.create_index("ix_audit_log_target_id", "audit_log", ["target_id"])
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        for statement in APPEND_ONLY_TRIGGERS:
            op.execute(sa.text(statement))
    elif dialect == "postgresql":
        for statement in PG_APPEND_ONLY_STATEMENTS:
            op.execute(sa.text(statement))


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute(sa.text("DROP TRIGGER IF EXISTS audit_log_no_update"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS audit_log_no_delete"))
    elif dialect == "postgresql":
        for statement in PG_DROP_APPEND_ONLY_STATEMENTS:
            op.execute(sa.text(statement))
    op.drop_table("audit_log")
