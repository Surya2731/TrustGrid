"""SAML 2.0 Identity Providers, assertion replay cache, and SCIM 2.0 tokens with PG RLS (FND-22).

Revision ID: 0041_saml_scim
Revises: 0040_passkeys
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from trustgrid.db.rls import apply_rls, remove_rls

revision: str = "0041_saml_scim"
down_revision: str | Sequence[str] | None = "0040_passkeys"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "saml_providers",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column("entity_id", sa.String(length=512), nullable=False),
        sa.Column("sso_url", sa.String(length=512), nullable=False),
        sa.Column("idp_cert_pem", sa.String(length=4096), nullable=False),
        sa.Column("sp_entity_id", sa.String(length=512), nullable=False),
        sa.Column("acs_url", sa.String(length=512), nullable=False),
        sa.Column("attribute_email", sa.String(length=120), nullable=False),
        sa.Column("attribute_groups", sa.String(length=120), nullable=False),
        sa.Column("role_map", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("organization_id", name="uq_saml_providers_organization_id"),
    )
    op.create_index("ix_saml_providers_organization_id", "saml_providers", ["organization_id"])

    op.create_table(
        "saml_assertions_used",
        sa.Column("assertion_id", sa.String(length=255), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
    )
    op.create_index(
        "ix_saml_assertions_used_organization_id", "saml_assertions_used", ["organization_id"]
    )
    op.create_index("ix_saml_assertions_used_expires_at", "saml_assertions_used", ["expires_at"])

    op.create_table(
        "scim_tokens",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.String(length=254), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("token_hash", name="uq_scim_tokens_token_hash"),
    )
    op.create_index("ix_scim_tokens_organization_id", "scim_tokens", ["organization_id"])

    apply_rls(op.get_bind(), ("saml_providers", "saml_assertions_used", "scim_tokens"), ())


def downgrade() -> None:
    remove_rls(op.get_bind(), ("saml_providers", "saml_assertions_used", "scim_tokens"), ())
    op.drop_index("ix_scim_tokens_organization_id", table_name="scim_tokens")
    op.drop_table("scim_tokens")
    op.drop_index("ix_saml_assertions_used_expires_at", table_name="saml_assertions_used")
    op.drop_index("ix_saml_assertions_used_organization_id", table_name="saml_assertions_used")
    op.drop_table("saml_assertions_used")
    op.drop_index("ix_saml_providers_organization_id", table_name="saml_providers")
    op.drop_table("saml_providers")
