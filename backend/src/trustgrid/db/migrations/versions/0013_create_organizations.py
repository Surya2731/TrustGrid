"""create organizations and give every data row an organization

Revision ID: 0013_create_organizations
Revises: 0012_create_mfa_methods
Create Date: 2026-11-18

Everything that exists already goes to the default organization. Permissions, roles, credentials
and MFA methods follow their identity, so only the root tables get the column.
"""

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "0013_create_organizations"
down_revision: str | None = "0012_create_mfa_methods"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DEFAULT_ID = "00000000-0000-4000-8000-000000000001"
TABLES = ("identities", "imports", "events", "dataset_purges")


def upgrade() -> None:
    organizations = op.create_table(
        "organizations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_organizations_name"),
    )
    now = datetime.now(UTC).replace(tzinfo=None)
    op.bulk_insert(
        organizations,
        [
            {
                "id": DEFAULT_ID,
                "name": "Default",
                "active": True,
                "created_at": now,
                "updated_at": now,
            }
        ],
    )

    for table in TABLES:
        with op.batch_alter_table(table) as batch:
            batch.add_column(sa.Column("organization_id", sa.String(36), nullable=True))
        row = sa.table(table, sa.column("organization_id", sa.String))
        op.execute(row.update().values(organization_id=DEFAULT_ID))
        with op.batch_alter_table(table) as batch:
            batch.alter_column("organization_id", existing_type=sa.String(36), nullable=False)
            batch.create_foreign_key(
                f"fk_{table}_organization_id", "organizations", ["organization_id"], ["id"]
            )
            batch.create_index(f"ix_{table}_organization_id", ["organization_id"])
            if table == "identities":
                batch.drop_constraint("uq_identities_source_external_id", type_="unique")
                batch.create_unique_constraint(
                    "uq_identities_org_source_external_id",
                    ["organization_id", "source", "external_id"],
                )

    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(36), nullable=True))
        batch.create_foreign_key(
            "fk_users_organization_id", "organizations", ["organization_id"], ["id"]
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("fk_users_organization_id", type_="foreignkey")
        batch.drop_column("organization_id")
    for table in reversed(TABLES):
        with op.batch_alter_table(table) as batch:
            if table == "identities":
                batch.drop_constraint("uq_identities_org_source_external_id", type_="unique")
                batch.create_unique_constraint(
                    "uq_identities_source_external_id", ["source", "external_id"]
                )
            batch.drop_index(f"ix_{table}_organization_id")
            batch.drop_constraint(f"fk_{table}_organization_id", type_="foreignkey")
            batch.drop_column("organization_id")
    op.drop_table("organizations")
