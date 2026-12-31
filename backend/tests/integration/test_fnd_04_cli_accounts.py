"""FND-04: a locked account and a lost or published password are put right at the command line."""

import io
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from helpers import GOOD_PASSWORD, make_settings
from script_helpers import PROJECT, load_script
from trustgrid.api.app import create_app
from trustgrid.auth.service import AuthService
from trustgrid.cli import main
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import AuditRecord, UserRecord
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.schemas.user import Role

ANN = "ann@example.com"
LOGIN = "/api/v1/auth/login"
Said = pytest.CaptureFixture[str]


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    url = f"sqlite:///{tmp_path / 'trustgrid.db'}"
    upgrade(url)
    engine = create_db_engine(url)
    with session_scope(make_session_factory(engine)) as session:
        for email in (ANN, "bob@example.com"):
            AuthService(session, make_settings()).create_user(email, GOOD_PASSWORD, Role.ANALYST)
    engine.dispose()
    return url


def change(db_url: str, **values: Any) -> None:
    engine = create_db_engine(db_url)
    with session_scope(make_session_factory(engine)) as session:
        session.execute(update(UserRecord).where(UserRecord.email == ANN).values(**values))
    engine.dispose()


def rows(db_url: str) -> dict[str, dict[str, Any]]:
    engine = create_db_engine(db_url)
    with session_scope(make_session_factory(engine)) as session:
        names = [c.name for c in UserRecord.__table__.columns]
        found = {
            u.email: {n: getattr(u, n) for n in names} for u in session.scalars(select(UserRecord))
        }
    engine.dispose()
    return found


def entries(db_url: str, action: str) -> list[AuditRecord]:
    engine = create_db_engine(db_url)
    with session_scope(make_session_factory(engine)) as session:
        found = list(session.scalars(select(AuditRecord).where(AuditRecord.action == action)))
    engine.dispose()
    return found


def unlock(db_url: str, email: str = ANN) -> int:
    return main(["unlock-user", "--db-url", db_url, "--email", email])


def test_fnd_04_unlock_user_lets_them_in_again(db_url: str, capsys: Said) -> None:
    with TestClient(create_app(make_settings(db_url=db_url))) as client:
        for _ in range(5):
            client.post(LOGIN, json={"email": ANN, "password": "wrong password!!"})
        right = {"email": ANN, "password": GOOD_PASSWORD}
        assert client.post(LOGIN, json=right).status_code == 429
        assert unlock(db_url, " Ann@Example.com ") == 0
        assert f"unlocked {ANN}" in capsys.readouterr().out
        assert client.post(LOGIN, json=right).status_code == 200


def test_fnd_04_unlock_user_changes_only_the_lock_and_is_audited(db_url: str) -> None:
    until = datetime.now(UTC) + timedelta(minutes=9)
    change(db_url, failed_attempts=5, locked_until=until, must_change_password=True)
    before = rows(db_url)
    assert unlock(db_url) == 0
    after = rows(db_url)
    assert after["bob@example.com"] == before["bob@example.com"]
    changed = {k for k, v in after[ANN].items() if v != before[ANN][k]}
    assert changed == {"failed_attempts", "locked_until"}
    assert (after[ANN]["failed_attempts"], after[ANN]["locked_until"]) == (0, None)
    [entry] = entries(db_url, "user.unlocked")
    assert (entry.target_type, entry.target_id) == ("user", before[ANN]["id"])
    assert (entry.actor_role, entry.actor_email) == ("system", None)
    assert entry.before == {
        "failed_attempts": 5, "locked_until": until.isoformat(timespec="seconds"),
    }  # fmt: skip
    assert entry.after == {"failed_attempts": 0, "locked_until": None}


def test_fnd_04_unlock_user_says_when_there_was_no_lock(db_url: str, capsys: Said) -> None:
    before = rows(db_url)
    assert unlock(db_url) == 0
    assert "was not locked; nothing was changed" in capsys.readouterr().out
    assert rows(db_url) == before
    assert entries(db_url, "user.unlocked") == []
    change(db_url, failed_attempts=3)
    assert unlock(db_url) == 0
    assert "was not locked; the count" in capsys.readouterr().out
    assert rows(db_url)[ANN]["failed_attempts"] == 0
    past = datetime.now(UTC) - timedelta(minutes=1)
    change(db_url, failed_attempts=5, locked_until=past, is_active=False)
    assert unlock(db_url) == 0
    said = capsys.readouterr().out
    assert "was not locked" in said
    assert "switched off" in said
    assert rows(db_url)[ANN]["is_active"] is False


@pytest.mark.parametrize(
    ("email", "said"),
    [
        ("nobody@example.com", "No account has the address nobody@example.com"),
        ("not an address", "Not a valid email address"),
    ],
)
def test_fnd_04_unlock_user_is_clear_about_an_unknown_address(
    db_url: str, capsys: Said, email: str, said: str
) -> None:
    before = rows(db_url)
    assert unlock(db_url, email) == 1
    output = capsys.readouterr()
    assert said in output.err
    assert "Traceback" not in output.err
    assert output.out == ""
    assert rows(db_url) == before
    assert entries(db_url, "user.unlocked") == []


def test_fnd_04_unlock_user_explains_when_there_are_no_tables(tmp_path: Path, capsys: Said) -> None:
    assert unlock(f"sqlite:///{tmp_path / 'empty.db'}") == 1
    assert "migrate upgrade" in capsys.readouterr().err


def test_fnd_04_set_password_replaces_it_and_ends_the_sessions(
    db_url: str, capsys: Said, monkeypatch: pytest.MonkeyPatch
) -> None:
    new = "another long passphrase"
    command = ["set-password", "--db-url", db_url, "--email", ANN, "--password-stdin"]
    with TestClient(create_app(make_settings(db_url=db_url))) as client:
        signed_in = client.post(LOGIN, json={"email": ANN, "password": GOOD_PASSWORD}).json()
        monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
        assert main(command) == 1
        assert "at least 12" in capsys.readouterr().err
        monkeypatch.setattr("sys.stdin", io.StringIO(new + "\n"))
        assert main(command) == 0
        output = capsys.readouterr()
        assert ANN in output.out
        assert new not in output.out + output.err
        headers = {"Authorization": f"Bearer {signed_in['access_token']}"}
        assert client.get("/api/v1/users/me", headers=headers).status_code == 401
        old = client.post(LOGIN, json={"email": ANN, "password": GOOD_PASSWORD})
        assert old.status_code == 401
        assert client.post(LOGIN, json={"email": ANN, "password": new}).status_code == 200
    [entry] = entries(db_url, "user.password_reset")
    assert entry.after == {"change_at_next_sign_in": False, "sessions_ended": True}
    monkeypatch.setattr("sys.stdin", io.StringIO(new + "\n"))
    assert main([*command[:3], "--email", "nobody@example.com", "--password-stdin"]) == 1
    assert "No account has the address" in capsys.readouterr().err


@pytest.mark.parametrize("environment", ["dev", "prod"])
def test_fnd_04_unlock_user_works_without_make(
    db_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, environment: str
) -> None:
    """In production too: no server is started, and there people get locked out as well."""
    change(db_url, failed_attempts=5, locked_until=datetime.now(UTC) + timedelta(minutes=9))
    script = load_script("trustgrid")
    monkeypatch.setenv("TRUSTGRID_DB_URL", db_url)
    monkeypatch.setenv("TRUSTGRID_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TRUSTGRID_ENV", environment)
    assert script.main(["unlock-user", "--email", ANN]) == 0
    assert rows(db_url)[ANN]["locked_until"] is None
    assert script.main(["unlock-user", "--email", "nobody@example.com"]) == 1


def test_fnd_04_make_has_the_commands_and_asks_for_the_address() -> None:
    env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/")}
    for command in ("unlock-user", "set-password"):
        asked = subprocess.run(  # noqa: S603
            ["make", "-s", command], cwd=PROJECT, env=env,  # noqa: S607
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert asked.returncode != 0
        assert f"usage: make {command} EMAIL=" in asked.stdout
        shown = subprocess.run(  # noqa: S603
            ["make", "-n", command, "EMAIL=a@example.com"], cwd=PROJECT, env=env,  # noqa: S607
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert f'trustgrid.cli {command} --email "a@example.com"' in shown.stdout
