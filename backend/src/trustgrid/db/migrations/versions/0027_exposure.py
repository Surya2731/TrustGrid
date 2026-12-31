"""add dependency changes, reference lists, infrastructure and people (TRM-09, TRM-12, IDN-13)

Revision ID: 0027_exposure
Revises: 0026_supply_chain
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027_exposure"
down_revision: str | None = "0026_supply_chain"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "supply_changes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("ecosystem", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=214), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("from_version", sa.String(length=64), nullable=True),
        sa.Column("to_version", sa.String(length=64), nullable=True),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_supply_changes_organization_id_organizations"),
        ),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["supply_projects.id"],
            name=op.f("fk_supply_changes_project_id_supply_projects"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_supply_changes")),
    )
    op.create_index(
        "ix_supply_changes_organization_id", "supply_changes", ["organization_id"], unique=False
    )
    op.create_index("ix_supply_changes_project_id", "supply_changes", ["project_id"], unique=False)
    op.create_table(
        "reference_entries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("list_name", sa.String(length=40), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("scope", sa.String(length=255), nullable=True),
        sa.Column("starts_at", sa.DateTime(), nullable=True),
        sa.Column("ends_at", sa.DateTime(), nullable=True),
        sa.Column("note", sa.String(length=500), nullable=True),
        sa.Column("created_by", sa.String(length=254), nullable=True),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_reference_entries_organization_id_organizations"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reference_entries")),
    )
    op.create_index(
        "ix_reference_entries_org_list",
        "reference_entries",
        ["organization_id", "list_name"],
        unique=False,
    )
    op.create_index(
        "ix_reference_entries_organization_id",
        "reference_entries",
        ["organization_id"],
        unique=False,
    )
    op.create_table(
        "infra_assets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("vendor", sa.String(length=120), nullable=True),
        sa.Column("product", sa.String(length=120), nullable=True),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("address", sa.String(length=255), nullable=True),
        sa.Column("owner", sa.String(length=255), nullable=True),
        sa.Column("environment", sa.String(length=64), nullable=True),
        sa.Column("internet_facing", sa.Boolean(), nullable=False),
        sa.Column("log_source_id", sa.String(length=128), nullable=True),
        sa.Column("known_exploited", sa.JSON(), nullable=False),
        sa.Column("controls", sa.JSON(), nullable=False),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_infra_assets_organization_id_organizations"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_infra_assets")),
        sa.UniqueConstraint("organization_id", "name", name="uq_infra_assets_org_name"),
    )
    op.create_index(
        "ix_infra_assets_organization_id", "infra_assets", ["organization_id"], unique=False
    )
    op.create_table(
        "people",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("reference", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("claimed_country", sa.String(length=2), nullable=True),
        sa.Column("seen_country", sa.String(length=2), nullable=True),
        sa.Column("timezone", sa.String(length=64), nullable=True),
        sa.Column("uses_vpn", sa.Boolean(), nullable=True),
        sa.Column("device_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("phone_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("payment_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("resume_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("review", sa.String(length=16), nullable=False),
        sa.Column("review_note", sa.String(length=500), nullable=True),
        sa.Column("reviewed_by", sa.String(length=254), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(), nullable=True),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_people_organization_id_organizations"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_people")),
        sa.UniqueConstraint("organization_id", "reference", name="uq_people_org_ref"),
    )
    op.create_index("ix_people_device_fingerprint", "people", ["device_fingerprint"], unique=False)
    op.create_index("ix_people_organization_id", "people", ["organization_id"], unique=False)
    op.create_index(
        "ix_people_payment_fingerprint", "people", ["payment_fingerprint"], unique=False
    )
    op.create_index("ix_people_phone_fingerprint", "people", ["phone_fingerprint"], unique=False)
    op.create_index("ix_people_resume_fingerprint", "people", ["resume_fingerprint"], unique=False)


def downgrade() -> None:
    op.drop_table("people")
    op.drop_table("infra_assets")
    op.drop_table("reference_entries")
    op.drop_table("supply_changes")
