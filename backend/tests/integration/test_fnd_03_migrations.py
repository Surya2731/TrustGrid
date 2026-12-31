"""FND-03: versioned schema migrations (apply, roll back, stay in sync with the models)."""

from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from trustgrid.core.config import DEFAULT_DB_URL
from trustgrid.db.base import Base
from trustgrid.db.migrate import (
    _config,
    current_revision,
    downgrade,
    head_revision,
    main,
    upgrade,
)
from trustgrid.db.repositories import IdentityRepository
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.schemas.identity import Identity


def previous_revision() -> str:
    """The revision just before head, read from the migration scripts themselves."""
    script = ScriptDirectory.from_config(_config(DEFAULT_DB_URL))
    head = script.get_revision(head_revision())
    assert head is not None
    assert isinstance(head.down_revision, str)
    return head.down_revision


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    # The folder does not exist yet and its name has a space, like the real project folder.
    return f"sqlite:///{tmp_path / 'data folder' / 'trustgrid.db'}"


def table_names(url: str) -> set[str]:
    engine = create_db_engine(url)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def test_fnd_03_migrations_apply_on_an_empty_database(db_url: str) -> None:
    upgrade(db_url)

    assert {"identities", "events", "alembic_version"} <= table_names(db_url)
    assert current_revision(db_url) == head_revision()


def test_fnd_03_rollback_reverts_only_the_last_change(db_url: str) -> None:
    upgrade(db_url, previous_revision())
    tables_before = table_names(db_url)
    upgrade(db_url)
    engine = create_db_engine(db_url)
    with session_scope(make_session_factory(engine)) as session:
        IdentityRepository(session).add(
            Identity(source="okta", external_id="u-1", name="Asha", synthetic=True)
        )
    engine.dispose()

    downgrade(db_url)

    assert table_names(db_url) == tables_before
    assert current_revision(db_url) == previous_revision()
    engine = create_db_engine(db_url)
    with session_scope(make_session_factory(engine)) as session:
        assert IdentityRepository(session).count() == 1  # earlier data is intact
    engine.dispose()


def test_fnd_03_upgrade_is_repeatable_and_can_go_back_to_empty(db_url: str) -> None:
    upgrade(db_url)
    upgrade(db_url)  # a second run changes nothing and does not fail
    assert current_revision(db_url) == head_revision()

    downgrade(db_url, "base")

    assert table_names(db_url) <= {"alembic_version"}
    assert current_revision(db_url) is None


def test_fnd_03_models_and_migrations_do_not_drift(db_url: str) -> None:
    upgrade(db_url)
    engine = create_db_engine(db_url)
    try:
        with engine.connect() as connection:
            differences = compare_metadata(MigrationContext.configure(connection), Base.metadata)
    finally:
        engine.dispose()

    assert differences == []


def test_fnd_03_data_folder_is_created_for_a_file_database(db_url: str) -> None:
    folder = Path(db_url.removeprefix("sqlite:///")).parent
    assert not folder.exists()

    upgrade(db_url)

    assert (folder / "trustgrid.db").is_file()


def test_fnd_03_command_line_runs_migrations(
    db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["upgrade", "--db-url", db_url]) == 0
    assert head_revision() in capsys.readouterr().out

    assert main(["downgrade", "--yes", "--db-url", db_url]) == 0
    assert main(["current", "--db-url", db_url]) == 0
    assert previous_revision() in capsys.readouterr().out
