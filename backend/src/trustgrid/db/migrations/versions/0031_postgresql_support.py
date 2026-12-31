"""PostgreSQL support: events.seq arrival column, sequence/triggers and audit triggers (FND-28)

Revision ID: 0031_postgresql_support
Revises: 0030_unknown_sign_ins
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.dialect import (
    PG_APPEND_ONLY_STATEMENTS,
    PG_DROP_EVENTS_SEQ_STATEMENTS,
    PG_EVENTS_SEQ_STATEMENTS,
)

revision: str = "0031_postgresql_support"
down_revision: str | None = "0030_unknown_sign_ins"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("events", sa.Column("seq", sa.BigInteger(), nullable=True))
    op.create_index("ix_events_org_seq", "events", ["organization_id", "seq"], unique=False)

    if op.get_bind().dialect.name == "postgresql":
        for statement in PG_EVENTS_SEQ_STATEMENTS:
            op.execute(sa.text(statement))
        op.execute(sa.text("UPDATE events SET seq = nextval('events_seq_seq') WHERE seq IS NULL"))
        # Idempotent: ensures databases upgraded from 0030 also hold the PG append-only triggers.
        for statement in PG_APPEND_ONLY_STATEMENTS:
            op.execute(sa.text(statement))


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for statement in PG_DROP_EVENTS_SEQ_STATEMENTS:
            op.execute(sa.text(statement))
    op.drop_index("ix_events_org_seq", table_name="events")
    op.drop_column("events", "seq")
