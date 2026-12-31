"""FND-04: the command that creates the first (and later) user. No default password exists."""

import io
import runpy
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from helpers import make_settings
from trustgrid.api.app import create_app
from trustgrid.cli import main
from trustgrid.db.migrate import upgrade

PASSWORD = "a long passphrase for the cli"  # noqa: S105


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    url = f"sqlite:///{tmp_path / 'trustgrid.db'}"
    upgrade(url)
    return url


def run_cli(monkeypatch: pytest.MonkeyPatch, db_url: str, password: str, *extra: str) -> int:
    monkeypatch.setattr("sys.stdin", io.StringIO(password + "\n"))
    base = ["create-user", "--db-url", db_url, "--email", "admin@example.com", "--password-stdin"]
    return main([*base, *extra])


def test_fnd_04_cli_creates_a_user_who_can_log_in(
    monkeypatch: pytest.MonkeyPatch, db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(monkeypatch, db_url, PASSWORD, "--role", "admin") == 0

    output = capsys.readouterr()
    assert PASSWORD not in output.out + output.err
    assert "admin@example.com" in output.out
    app = create_app(make_settings(db_url=db_url))
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/auth/login", json={"email": "admin@example.com", "password": PASSWORD}
        )
        token = response.json()["access_token"]
        me = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["role"] == "admin"


def test_fnd_04_cli_refuses_a_weak_password(
    monkeypatch: pytest.MonkeyPatch, db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(monkeypatch, db_url, "short") == 1

    assert "at least 12" in capsys.readouterr().err


def test_fnd_04_cli_refuses_a_duplicate_email(
    monkeypatch: pytest.MonkeyPatch, db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(monkeypatch, db_url, PASSWORD) == 0
    capsys.readouterr()

    assert run_cli(monkeypatch, db_url, PASSWORD) == 1

    assert "already exists" in capsys.readouterr().err


def test_fnd_04_cli_explains_when_migrations_have_not_been_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = f"sqlite:///{tmp_path / 'empty.db'}"

    assert run_cli(monkeypatch, empty, PASSWORD) == 1

    assert "migrate upgrade" in capsys.readouterr().err


def test_fnd_04_cli_rejects_an_empty_password_from_stdin(
    monkeypatch: pytest.MonkeyPatch, db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    code = main(["create-user", "--db-url", db_url, "--email", "a@example.com", "--password-stdin"])

    assert code == 1
    assert "password" in capsys.readouterr().err.lower()


def test_fnd_04_cli_prompts_for_the_password_twice(
    monkeypatch: pytest.MonkeyPatch, db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(answers))

    code = main(["create-user", "--db-url", db_url, "--email", "p@example.com"])

    assert code == 0
    assert PASSWORD not in capsys.readouterr().out


def test_fnd_04_cli_refuses_when_the_two_prompts_differ(
    monkeypatch: pytest.MonkeyPatch, db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = iter([PASSWORD, PASSWORD + "different"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(answers))

    code = main(["create-user", "--db-url", db_url, "--email", "p@example.com"])

    assert code == 1
    assert "do not match" in capsys.readouterr().err


def test_fnd_04_cli_runs_as_a_module(
    db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "sys.argv",
        [
            "trustgrid.cli",
            "create-user",
            "--db-url",
            db_url,
            "--email",
            "m@example.com",
            "--password-stdin",
        ],
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    monkeypatch.delitem(sys.modules, "trustgrid.cli")  # run it fresh, as `python -m` does

    with pytest.raises(SystemExit) as stop:
        runpy.run_module("trustgrid.cli", run_name="__main__")

    assert stop.value.code == 0
    assert "m@example.com" in capsys.readouterr().out
