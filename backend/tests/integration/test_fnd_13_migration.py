"""FND-13: the account-security migration keeps existing users and starts them with no MFA."""

from pathlib import Path

import pytest
from sqlalchemy import text

from trustgrid.db.migrate import current_revision, downgrade, upgrade
from trustgrid.db.session import create_db_engine

BEFORE = "0013_create_organizations"


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    return f"sqlite:///{tmp_path / 'data folder' / 'trustgrid.db'}"


def run(url: str, sql: str) -> list[tuple[object, ...]]:
    engine = create_db_engine(url)
    try:
        with engine.begin() as connection:
            result = connection.execute(text(sql))
            return [tuple(row) for row in result] if result.returns_rows else []
    finally:
        engine.dispose()


def seed_user(url: str) -> None:
    upgrade(url, BEFORE)
    run(
        url,
        "INSERT INTO users (id, email, password_hash, role, is_active, failed_attempts,"
        " created_at, updated_at) VALUES ('u-1', 'a@example.com', 'x', 'admin', 1, 0,"
        " '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )


def test_fnd_13_existing_users_start_with_no_mfa_and_no_forced_change(db_url: str) -> None:
    seed_user(db_url)

    upgrade(db_url)

    assert run(db_url, "SELECT mfa_enabled, must_change_password FROM users") == [(0, 0)]


def test_fnd_13_deleting_a_user_removes_their_mfa_rows(db_url: str) -> None:
    seed_user(db_url)
    upgrade(db_url)
    run(
        db_url,
        "INSERT INTO user_mfa (user_id, secret_encrypted, created_at) VALUES ('u-1', 's',"
        " '2026-01-01 00:00:00')",
    )
    run(
        db_url, "INSERT INTO mfa_recovery_codes (id, user_id, code_hash) VALUES ('r-1', 'u-1', 'h')"
    )
    engine = create_db_engine(db_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM users WHERE id = 'u-1'"))
    finally:
        engine.dispose()
    assert run(db_url, "SELECT * FROM user_mfa") == []
    assert run(db_url, "SELECT * FROM mfa_recovery_codes") == []


def test_fnd_13_rollback_drops_the_new_tables_and_keeps_the_users(db_url: str) -> None:
    seed_user(db_url)
    upgrade(
        db_url, "0014_create_account_security"
    )  # this feature's migration, not whatever is newest

    downgrade(db_url)

    assert current_revision(db_url) == BEFORE
    assert run(db_url, "SELECT email FROM users") == [("a@example.com",)]
    tables = {r[0] for r in run(db_url, "SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert not {"user_mfa", "mfa_recovery_codes"} & tables
    columns = {row[1] for row in run(db_url, "PRAGMA table_info(users)")}
    assert not {"mfa_enabled", "must_change_password"} & columns
