"""FND-15: the organization migration keeps existing data, in the default organization."""

from pathlib import Path

import pytest
from sqlalchemy import text

from trustgrid.db.migrate import current_revision, downgrade, upgrade
from trustgrid.db.session import create_db_engine
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

BEFORE = "0012_create_mfa_methods"


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    return f"sqlite:///{tmp_path / 'data folder' / 'trustgrid.db'}"


def run(url: str, sql: str, **params: object) -> list[tuple[object, ...]]:
    engine = create_db_engine(url)
    try:
        with engine.begin() as connection:
            result = connection.execute(text(sql), params)
            return [tuple(row) for row in result] if result.returns_rows else []
    finally:
        engine.dispose()


def seed_old_schema(url: str) -> None:
    upgrade(url, BEFORE)
    run(
        url,
        "INSERT INTO identities (id, source, external_id, name, enabled, raw_attributes, synthetic,"
        " created_at, updated_at) VALUES ('i-1', 'ad', 'alice', 'Alice', 1, '{}', 0,"
        " '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    run(
        url,
        "INSERT INTO imports (id, import_type, format, source_format, status, file_sha256,"
        " size_bytes, rows_total, created, updated, unchanged, failed, neutralized_cells, strict,"
        " synthetic, errors, errors_truncated, created_by, created_at, finished_at) VALUES"
        " ('imp-1', 'identities', 'csv', 'generic', 'completed', 'x', 1, 1, 1, 0, 0, 0, 0, 0, 0,"
        " '[]', 0, 'u-1', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )


def test_fnd_15_existing_rows_go_to_the_default_organization(db_url: str) -> None:
    seed_old_schema(db_url)

    upgrade(db_url)

    assert run(db_url, "SELECT id, name, active FROM organizations") == [
        (DEFAULT_ORGANIZATION_ID, "Default", 1)
    ]
    assert run(db_url, "SELECT organization_id FROM identities") == [(DEFAULT_ORGANIZATION_ID,)]
    assert run(db_url, "SELECT organization_id FROM imports") == [(DEFAULT_ORGANIZATION_ID,)]


def test_fnd_15_the_same_login_can_exist_in_two_organizations_but_not_twice_in_one(
    db_url: str,
) -> None:
    seed_old_schema(db_url)
    upgrade(db_url)
    run(
        db_url,
        "INSERT INTO organizations (id, name, active, created_at, updated_at) VALUES"
        " ('org-b', 'B', 1, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    insert = (
        "INSERT INTO identities (id, organization_id, source, external_id, name, enabled,"
        " raw_attributes, synthetic, created_at, updated_at) VALUES (:id, :org, 'ad', 'alice',"
        " 'Alice', 1, '{}', 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
    )
    run(db_url, insert, id="i-2", org="org-b")  # same source and external_id, other organization
    with pytest.raises(Exception, match="UNIQUE"):
        run(db_url, insert, id="i-3", org=DEFAULT_ORGANIZATION_ID)


def test_fnd_15_an_organization_with_data_cannot_be_deleted(db_url: str) -> None:
    seed_old_schema(db_url)
    upgrade(db_url)
    with pytest.raises(Exception, match="FOREIGN KEY"):
        run(db_url, "DELETE FROM organizations")


def test_fnd_15_rollback_restores_the_old_schema_and_keeps_the_data(db_url: str) -> None:
    seed_old_schema(db_url)
    upgrade(db_url)

    downgrade(db_url, BEFORE)  # back to just before organizations, past later changes

    assert current_revision(db_url) == BEFORE
    assert run(db_url, "SELECT external_id FROM identities") == [("alice",)]
    columns = {row[1] for row in run(db_url, "PRAGMA table_info(identities)")}
    assert "organization_id" not in columns
