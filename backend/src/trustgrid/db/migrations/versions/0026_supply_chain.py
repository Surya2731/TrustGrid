"""create the supply chain tables (TRM-07)

Revision ID: 0026_supply_chain
Revises: 0025_alerts_incidents
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0026_supply_chain"
down_revision: str | None = "0025_alerts_incidents"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "supply_projects",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("manifest", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("owner", sa.String(length=255), nullable=True),
        sa.Column("problems", sa.JSON(), nullable=False),
        sa.Column("problem_count", sa.Integer(), nullable=False),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_supply_projects_organization_id_organizations"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_supply_projects")),
        sa.UniqueConstraint("organization_id", "name", name="uq_supply_projects_name"),
    )
    op.create_index(
        op.f("ix_supply_projects_organization_id"),
        "supply_projects",
        ["organization_id"],
        unique=False,
    )
    op.create_table(
        "supply_packages",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("ecosystem", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=214), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("requirement", sa.String(length=255), nullable=False),
        sa.Column("pinned", sa.Boolean(), nullable=False),
        sa.Column("direct", sa.Boolean(), nullable=False),
        sa.Column("dev", sa.Boolean(), nullable=False),
        sa.Column("depth", sa.Integer(), nullable=False),
        sa.Column("path", sa.JSON(), nullable=False),
        sa.Column("install_script", sa.Boolean(), nullable=False),
        sa.Column("package_host", sa.String(length=255), nullable=True),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_supply_packages_organization_id_organizations"),
        ),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["supply_projects.id"],
            name=op.f("fk_supply_packages_project_id_supply_projects"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_supply_packages")),
    )
    op.create_index(
        "ix_supply_packages_name", "supply_packages", ["ecosystem", "name"], unique=False
    )
    op.create_index(
        op.f("ix_supply_packages_organization_id"),
        "supply_packages",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_supply_packages_project_id"), "supply_packages", ["project_id"], unique=False
    )


def downgrade() -> None:
    op.drop_table("supply_packages")
    op.drop_table("supply_projects")
