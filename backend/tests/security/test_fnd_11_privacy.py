"""FND-11: real data stays on this machine, in the data directory, and out of the logs."""

import io
import json
import os
import socket
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.core.logging import configure_logging
from trustgrid.schemas.user import Role

MARKER = "zz-marker-7f3a"
CSV = (
    "source,external_id,name,owner\n"
    f"hr,1,Alice {MARKER},alice.owner@corp.example\n"
    f"hr,2,Bob {MARKER},203.0.113.45\n"
    "hr,3,,carol@corp.example\n"  # a bad row: no name
)


def _files(root: Path) -> set[Path]:
    return {p for p in root.rglob("*") if p.is_file()}


def _login(client: TestClient, email: str) -> dict[str, str]:
    reply = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {reply.json()['access_token']}"}


@pytest.fixture
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """A data directory, an unrelated working directory and a private temp directory."""
    paths = {"data": tmp_path / "data", "cwd": tmp_path / "cwd", "tmp": tmp_path / "tmp"}
    for path in paths.values():
        path.mkdir()
    monkeypatch.chdir(paths["cwd"])
    monkeypatch.setenv("TMPDIR", str(paths["tmp"]))
    monkeypatch.setattr("tempfile.tempdir", str(paths["tmp"]))
    return paths


def test_fnd_11_t01_a_real_import_is_stored_only_under_the_data_directory(
    sandbox: dict[str, Path], tmp_path: Path
) -> None:
    data = sandbox["data"]
    app = make_app(real_data_mode=True, data_dir=data, db_url=f"sqlite:///{data / 'real.db'}")
    add_user(app, role=Role.ANALYST)
    with TestClient(app) as client:
        headers = {**_login(client, "analyst@example.com"), "Content-Type": "text/csv"}
        reply = client.post(
            "/api/v1/imports?import_type=identities&filename=hr-export.csv",
            content=CSV,
            headers=headers,
        )
        assert reply.status_code == 202
        assert reply.json()["created"] == 2
    app.state.engine.dispose()

    created = _files(tmp_path)
    outside = {p for p in created if data not in p.parents}
    assert outside == set(), f"files written outside the data directory: {outside}"
    assert (data / "real.db").exists()
    # The marker is in the database, and nowhere else (the raw upload is never kept).
    holders = {p for p in created if MARKER.encode() in p.read_bytes()}
    assert holders
    assert all(data in p.parents for p in holders)
    assert not list(sandbox["cwd"].iterdir())
    assert not list(sandbox["tmp"].iterdir())


def test_fnd_11_the_data_directory_is_private_to_the_owner(sandbox: dict[str, Path]) -> None:
    data = sandbox["data"] / "fresh"
    app = make_app(real_data_mode=True, data_dir=data, db_url=f"sqlite:///{data / 'real.db'}")
    app.state.engine.dispose()
    assert oct((data / "real.db").stat().st_mode & 0o777) == oct(0o600)
    assert oct(data.stat().st_mode & 0o777) == oct(0o700)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make every way of opening an outbound connection fail, and record the attempts."""
    attempts: list[str] = []

    def refuse(name: str) -> Any:
        def blocked(*args: object, **kwargs: object) -> Any:
            attempts.append(name)
            raise AssertionError(f"network call attempted: {name}")

        return blocked

    monkeypatch.setattr(socket.socket, "connect", refuse("connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", refuse("connect_ex"))
    monkeypatch.setattr(socket, "getaddrinfo", refuse("getaddrinfo"))
    monkeypatch.setattr(socket, "gethostbyname", refuse("gethostbyname"))
    monkeypatch.setattr(socket, "create_connection", refuse("create_connection"))
    return attempts


def test_fnd_11_t02_import_and_reads_make_no_network_calls(no_network: list[str]) -> None:
    app = make_app()
    assert app.state.settings.allow_external_calls is False
    add_user(app, role=Role.ADMIN)
    with TestClient(app) as client:
        headers = _login(client, "analyst@example.com")
        reply = client.post(
            "/api/v1/imports?import_type=identities",
            content=CSV,
            headers={**headers, "Content-Type": "text/csv"},
        )
        assert reply.status_code == 202
        assert client.get("/api/v1/identities", headers=headers).json()["total"] == 2
        assert client.get("/api/v1/datasets", headers=headers).status_code == 200
        purge = client.delete(
            "/api/v1/datasets",
            params={"kind": "real", "source": "hr", "confirm": "hr"},
            headers=headers,
        )
        assert purge.status_code == 200
        assert client.get("/api/v1/health").status_code == 200
    assert no_network == []


def test_fnd_11_the_sandbox_really_blocks_sockets(no_network: list[str]) -> None:
    """Guards the guard: if this passed without raising, the test above would prove nothing."""
    with pytest.raises(AssertionError, match="network call attempted"):
        socket.getaddrinfo("example.com", 80)
    assert no_network == ["getaddrinfo"]


def test_fnd_11_t03_an_import_with_personal_data_logs_none_of_it() -> None:
    app = make_app()  # building the app sets up logging, so capture only afterwards
    add_user(app, role=Role.ANALYST)
    stream = io.StringIO()
    configure_logging("DEBUG", stream)
    try:
        with TestClient(app) as client:
            headers = _login(client, "analyst@example.com")
            client.post(
                "/api/v1/imports?import_type=identities&filename=alice.owner@corp.example.csv",
                content=CSV,
                headers={**headers, "Content-Type": "text/csv"},
            )
            client.get("/api/v1/identities?search=alice.owner@corp.example", headers=headers)
    finally:
        configure_logging("INFO")
    logs = stream.getvalue()
    assert logs.strip(), "expected log output"
    for secret in ("alice.owner", "carol@", "203.0.113.45", MARKER):
        assert secret not in logs, secret
    json.loads(logs.splitlines()[0])  # still one JSON object per line


def test_fnd_11_the_login_email_is_not_logged_in_clear() -> None:
    app = make_app()
    stream = io.StringIO()
    configure_logging("DEBUG", stream)
    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/login",
                json={"email": "someone.real@corp.example", "password": "wrong-password-123"},
            )
    finally:
        configure_logging("INFO")
    logs = stream.getvalue()
    assert "login_failed" in logs  # the attempt was logged, just not the address
    assert "someone.real" not in logs
    assert (
        os.environ.get("TRUSTGRID_DEBUG_LOG_PII") is None
    )  # there is no switch to turn masking off
