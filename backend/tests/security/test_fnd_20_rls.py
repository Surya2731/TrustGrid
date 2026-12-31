"""FND-20: PostgreSQL Row-Level Security enforces tenant separation inside the database."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import uuid4

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from pg_helpers import pg_url_as_role, temporary_pg_database
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import CredentialRecord, IdentityRecord, OrganizationRecord
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.db.tenancy import (
    direct_tenant_table_names,
    identity_tenant_table_names,
    scope_session,
)

ORG_A = "00000000-0000-4000-8000-0000000000aa"
ORG_B = "00000000-0000-4000-8000-0000000000bb"
APP_PASS = "rls-test-role-pass-2026"  # noqa: S105


@contextmanager
def _pg_with_app_role() -> Iterator[tuple[str, str]]:
    """Create a migrated PG DB with two organizations and a non-superuser NOBYPASSRLS role."""
    with temporary_pg_database("fnd20_rls") as (db_name, admin_url):
        upgrade(admin_url)
        role = f"tg_app_{uuid4().hex[:8]}"
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f"CREATE ROLE {role} LOGIN NOBYPASSRLS PASSWORD '{APP_PASS}'")
            conn.execute(f'GRANT CONNECT ON DATABASE "{db_name}" TO {role}')
            conn.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
            conn.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}"
            )
            conn.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}")

        now = datetime.now(UTC)
        admin_engine = create_db_engine(admin_url)
        try:
            admin_factory = make_session_factory(admin_engine)
            with session_scope(admin_factory) as session:
                session.add_all(
                    [
                        OrganizationRecord(
                            id=ORG_A, name="Alpha Corp", active=True, created_at=now, updated_at=now
                        ),
                        OrganizationRecord(
                            id=ORG_B, name="Beta Corp", active=True, created_at=now, updated_at=now
                        ),
                    ]
                )
                session.flush()
                session.add_all(
                    [
                        IdentityRecord(
                            id="id-a1",
                            organization_id=ORG_A,
                            source="okta",
                            external_id="alice@alpha.test",
                            name="Alice Alpha",
                            enabled=True,
                            raw_attributes={},
                            synthetic=True,
                            created_at=now,
                            updated_at=now,
                        ),
                        IdentityRecord(
                            id="id-b1",
                            organization_id=ORG_B,
                            source="okta",
                            external_id="bob@beta.test",
                            name="Bob Beta",
                            enabled=True,
                            raw_attributes={},
                            synthetic=True,
                            created_at=now,
                            updated_at=now,
                        ),
                    ]
                )
                session.flush()
                session.add_all(
                    [
                        CredentialRecord(
                            id="cred-a1",
                            identity_id="id-a1",
                            credential_id="key-a",
                            type="api_key",
                            active=True,
                            usage_known=True,
                            synthetic=True,
                            created_at=now,
                            updated_at=now,
                        ),
                        CredentialRecord(
                            id="cred-b1",
                            identity_id="id-b1",
                            credential_id="key-b",
                            type="api_key",
                            active=True,
                            usage_known=True,
                            synthetic=True,
                            created_at=now,
                            updated_at=now,
                        ),
                    ]
                )
        finally:
            admin_engine.dispose()

        app_url = pg_url_as_role(db_name, role, APP_PASS)
        try:
            yield admin_url, app_url
        finally:
            with psycopg.connect(admin_url, autocommit=True) as conn:
                conn.execute(f"REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {role}")
                conn.execute(f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {role}")
                conn.execute(f"REVOKE USAGE ON SCHEMA public FROM {role}")
                conn.execute(f'REVOKE CONNECT ON DATABASE "{db_name}" FROM {role}')
                conn.execute(f"DROP ROLE IF EXISTS {role}")


def test_fnd_20_t01_raw_sql_sees_only_scoped_organization_even_without_orm_filter() -> None:
    with _pg_with_app_role() as (_admin_url, app_url):
        engine = create_db_engine(app_url)
        try:
            factory = make_session_factory(engine)
            # Scope to Org A, then run RAW SQL (completely bypassing ORM tenancy filter).
            with session_scope(factory) as session:
                scope_session(session, ORG_A)
                ident_ids = list(session.scalars(text("SELECT id FROM identities ORDER BY id")))
                cred_ids = list(session.scalars(text("SELECT id FROM credentials ORDER BY id")))
            assert ident_ids == ["id-a1"]
            assert cred_ids == ["cred-a1"]

            # Unscoped platform staff (None -> '__all__') sees both organizations.
            with session_scope(factory) as session:
                ident_ids = list(session.scalars(text("SELECT id FROM identities ORDER BY id")))
                cred_ids = list(session.scalars(text("SELECT id FROM credentials ORDER BY id")))
            assert ident_ids == ["id-a1", "id-b1"]
            assert cred_ids == ["cred-a1", "cred-b1"]
        finally:
            engine.dispose()


def test_fnd_20_t02_unset_context_fails_closed_for_reads_and_writes() -> None:
    with _pg_with_app_role() as (_admin_url, app_url):
        engine = create_db_engine(app_url)
        try:
            # Direct DB connection with no trustgrid.organization_id set -> 0 rows visible.
            with engine.connect() as conn:
                rows = conn.execute(text("SELECT id FROM identities")).all()
                creds = conn.execute(text("SELECT id FROM credentials")).all()
            assert rows == []
            assert creds == []

            # Inserting without a tenant setting is refused by RLS WITH CHECK.
            with pytest.raises(DBAPIError), engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO identities (id, organization_id, source, external_id, name, "
                        "enabled, raw_attributes, synthetic, created_at, updated_at) "
                        "VALUES ('id-x', :org, 'okta', 'x@test', 'X', true, '{}', true, "
                        "NOW(), NOW())"
                    ),
                    {"org": ORG_A},
                )
        finally:
            engine.dispose()


def test_fnd_20_t03_cross_tenant_writes_are_blocked_by_database() -> None:
    with _pg_with_app_role() as (_admin_url, app_url):
        engine = create_db_engine(app_url)
        try:
            factory = make_session_factory(engine)
            # Scoped to Org A: UPDATE and DELETE targeting Org B affect 0 rows.
            with session_scope(factory) as session:
                scope_session(session, ORG_A)
                upd = session.execute(
                    text("UPDATE identities SET name = 'Hacked' WHERE id = 'id-b1'")
                )
                dele = session.execute(text("DELETE FROM identities WHERE id = 'id-b1'"))
                assert upd.rowcount == 0
                assert dele.rowcount == 0

            # Scoped to Org A: INSERT claiming organization_id = ORG_B is refused by RLS.
            evil_insert = text(
                "INSERT INTO identities (id, organization_id, source, external_id, name, "
                "enabled, raw_attributes, synthetic, created_at, updated_at) "
                "VALUES ('id-evil', :org, 'okta', 'e@beta', 'Evil', true, '{}', true, "
                "NOW(), NOW())"
            )
            with session_scope(factory) as session:
                scope_session(session, ORG_A)
                with pytest.raises(DBAPIError):
                    session.execute(evil_insert, {"org": ORG_B})
        finally:
            engine.dispose()


def test_fnd_20_t04_every_tenant_table_has_forced_rls_and_pool_never_leaks_scope() -> None:
    with _pg_with_app_role() as (admin_url, app_url):
        admin_engine = create_db_engine(admin_url)
        try:
            expected = set(direct_tenant_table_names()) | set(identity_tenant_table_names())
            with admin_engine.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT relname, relrowsecurity, relforcerowsecurity "
                        "FROM pg_class "
                        "WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'"
                    )
                ).all()
            by_name = {name: (rls, force) for name, rls, force in rows}
            for table in sorted(expected):
                assert by_name.get(table) == (True, True), f"RLS not forced on {table}"
        finally:
            admin_engine.dispose()

        # Pooled connection does not leak previous transaction's tenant setting (is_local=true).
        app_engine = create_db_engine(app_url)
        try:
            with app_engine.begin() as conn:
                conn.execute(
                    text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
                    {"org": ALL_ORGANIZATIONS},
                )
                assert len(conn.execute(text("SELECT id FROM identities")).all()) == 2
            with app_engine.connect() as conn:
                # Fresh transaction on the same pool: setting is gone -> fails closed (0 rows).
                assert conn.execute(text("SELECT id FROM identities")).all() == []
        finally:
            app_engine.dispose()
