"""FND-03: a downgrade removes tables with everything in them, so it says what goes and asks."""

import io
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import inspect

from trustgrid.db.migrate import current_revision, head_revision, main, upgrade
from trustgrid.db.models import OrganizationRecord, PlatformSettingRecord, UserRecord
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope

Said = pytest.CaptureFixture[str]
BEFORE_SETTINGS = "0028_response"  # the version before settings and single sign-on


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    url = f"sqlite:///{tmp_path / 'trustgrid.db'}"
    upgrade(url)
    engine = create_db_engine(url)
    from datetime import UTC, datetime

    now = datetime.now(UTC)
    with session_scope(make_session_factory(engine)) as session:
        for key in ("stale_days", "max_affected"):
            session.add(PlatformSettingRecord(key=key, value=30, updated_by="a", updated_at=now))
        for number, subject in enumerate(("someone", None)):
            session.add(
                UserRecord(
                    id=f"u-{number}", email=f"u{number}@example.com", password_hash="x",  # noqa: S106
                    role="viewer", is_active=True, sso_subject=subject, failed_attempts=0,
                    created_at=now, updated_at=now,
                )
            )  # fmt: skip
        assert session.query(OrganizationRecord).count() == 1
    engine.dispose()
    return url


def tables(url: str) -> set[str]:
    engine = create_db_engine(url)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def down(url: str, *more: str) -> int:
    return main(["downgrade", "--db-url", url, *more])


def test_fnd_03_a_downgrade_without_a_terminal_is_refused_and_says_what_would_go(
    db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: Said
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("yes\n"))  # piped in: nobody has read the list
    before = tables(db_url)
    assert down(db_url, "--to", BEFORE_SETTINGS) == 1
    said = capsys.readouterr().err
    assert "table platform_settings (2 rows)" in said
    assert "table live_connections (0 rows)" in said
    assert "column sso_subject of table users (1 value)" in said
    assert "table users" not in said.replace("of table users", "")
    assert "--yes" in said
    assert tables(db_url) == before
    assert current_revision(db_url) == head_revision()


@pytest.mark.parametrize("answer", ["", "\n", "y\n", "no\n", "yes please\n"])
def test_fnd_03_a_downgrade_goes_on_only_after_yes(
    db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: Said, answer: str
) -> None:
    monkeypatch.setattr("sys.stdin", Terminal(answer))
    assert down(db_url) == 1
    assert "Nothing was changed" in capsys.readouterr().err
    assert current_revision(db_url) == head_revision()


def test_fnd_03_yes_typed_in_a_terminal_downgrades(
    db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: Said
) -> None:
    monkeypatch.setattr("sys.stdin", Terminal("Yes\n"))
    assert down(db_url, "--to", BEFORE_SETTINGS) == 0
    assert "Type yes" in capsys.readouterr().err
    assert current_revision(db_url) == BEFORE_SETTINGS
    assert "platform_settings" not in tables(db_url)


def test_fnd_03_all_the_way_back_names_every_table(db_url: str, capsys: Said) -> None:
    assert down(db_url, "--to", "base") == 1
    said = capsys.readouterr().err
    for name in tables(db_url) - {"alembic_version"}:
        assert f"table {name} (" in said
    assert "table users (2 rows)" in said


def test_fnd_03_with_yes_nothing_is_asked(db_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", None)  # as for a service
    assert down(db_url, "--yes", "--to", "base") == 0
    assert tables(db_url) <= {"alembic_version"}


def test_fnd_03_a_version_that_does_not_exist_changes_nothing(db_url: str, capsys: Said) -> None:
    for more in ([], ["--yes"]):
        assert down(db_url, "--to", "9999_nonsense", *more) == 1
        assert "error: " in capsys.readouterr().err
        assert current_revision(db_url) == head_revision()


def test_fnd_03_the_command_itself_refuses_without_a_terminal(db_url: str) -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "trustgrid.db.migrate", "downgrade", "--db-url", db_url],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 1
    assert "It removes, with everything in them:" in done.stderr
    assert "Traceback" not in done.stderr
    assert current_revision(db_url) == head_revision()
