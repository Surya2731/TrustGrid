"""add settings, live connections and single sign-on (UI-12, RSP-10, FND-16),
and five indexes on events (PLT-06)

Revision ID: 0029_platform
Revises: 0028_response
Create Date: 2026-12-26
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029_platform"
down_revision: str | None = "0028_response"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "ix_events_org_ip",
        "events",
        ["organization_id", "src_ip", "ts"],
        unique=False,
        sqlite_where=sa.text("src_ip IS NOT NULL"),
        postgresql_where=sa.text("src_ip IS NOT NULL"),
    )
    op.create_index(
        "ix_events_org_actor_lower",
        "events",
        ["organization_id", sa.text("lower(actor_id)"), "ts"],
        unique=False,
    )
    op.create_index(
        "ix_events_org_name_lower",
        "events",
        ["organization_id", sa.text("lower(actor_name)"), "ts"],
        unique=False,
    )
    op.create_index(
        "ix_events_org_ts_device",
        "events",
        ["organization_id", "ts", "actor_id", "device_id"],
        unique=False,
        sqlite_where=sa.text("device_id IS NOT NULL"),
        postgresql_where=sa.text("device_id IS NOT NULL"),
    )
    op.create_index(
        "ix_events_org_surface",
        "events",
        ["organization_id", "surface", "source_type", "source_id", "ts"],
        unique=False,
    )
    op.create_table(
        "platform_settings",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("updated_by", sa.String(length=254), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_platform_settings")),
    )
    op.create_table(
        "live_connections",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("settings", sa.JSON(), nullable=False),
        sa.Column("credential_sealed", sa.String(length=8192), nullable=False),
        sa.Column("checked_at", sa.DateTime(), nullable=True),
        sa.Column("problem", sa.String(length=500), nullable=True),
        sa.Column("created_by", sa.String(length=254), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_live_connections_organization_id_organizations"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_live_connections")),
        sa.UniqueConstraint("organization_id", "kind", name="uq_live_connections_org_kind"),
    )
    op.create_index(
        "ix_live_connections_organization_id",
        "live_connections",
        ["organization_id"],
        unique=False,
    )
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("sso_subject", sa.String(length=600), nullable=True))
        batch.create_unique_constraint(op.f("uq_users_sso_subject"), ["sso_subject"])
    with op.batch_alter_table("playbook_runs") as batch:
        batch.add_column(sa.Column("live", sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table("playbook_runs") as batch:
        batch.alter_column("live", server_default=None)
    with op.batch_alter_table("auth_sessions") as batch:
        batch.add_column(sa.Column("sso", sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table("auth_sessions") as batch:
        batch.alter_column("sso", server_default=None)


def downgrade() -> None:
    op.drop_index("ix_events_org_ip", table_name="events")
    op.drop_index("ix_events_org_name_lower", table_name="events")
    op.drop_index("ix_events_org_actor_lower", table_name="events")
    op.drop_index("ix_events_org_surface", table_name="events")
    op.drop_index("ix_events_org_ts_device", table_name="events")
    with op.batch_alter_table("auth_sessions") as batch:
        batch.drop_column("sso")
    with op.batch_alter_table("playbook_runs") as batch:
        batch.drop_column("live")
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint(op.f("uq_users_sso_subject"), type_="unique")
        batch.drop_column("sso_subject")
    op.drop_table("live_connections")
    op.drop_table("platform_settings")
