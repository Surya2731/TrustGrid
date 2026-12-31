"""FND-16-T04: with single sign-on enforced, a password works only for the listed local admins."""

import io
import json
import time
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from helpers import GOOD_PASSWORD, add_user
from sso_helpers import SSO, FakeProvider, sign_in, sso_app
from trustgrid.auth import service as auth_service
from trustgrid.auth.service import AuthService
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import AuditRecord, UserRecord
from trustgrid.schemas.user import Role

API = "/api/v1"
GLASS = "break-glass@example.com"


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def app(provider: FakeProvider) -> FastAPI:
    return sso_app(provider, sso_enforced=True, sso_local_admins=f"{GLASS}, listed@example.com")


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running


def login(client: TestClient, email: str, password: str = GOOD_PASSWORD, **more: Any) -> Any:
    return client.post(f"{API}/auth/login", json={"email": email, "password": password, **more})


def failures(app: FastAPI) -> list[AuditRecord]:
    with app.state.session_factory() as session:
        return list(
            session.scalars(select(AuditRecord).where(AuditRecord.action == "auth.failed_attempt"))
        )


def said(response: Any) -> tuple[int, dict[str, Any], set[str]]:
    body = {k: v for k, v in response.json().items() if k != "request_id"}
    return response.status_code, body, {name.lower() for name in response.headers}


def test_fnd_16_t04_the_listed_local_admin_still_gets_in(app: FastAPI, client: TestClient) -> None:
    add_user(app, GLASS, role=Role.ADMIN)
    done = login(client, "Break-Glass@Example.com ")
    assert done.status_code == 200, done.text
    headers = {"Authorization": f"Bearer {done.json()['access_token']}"}
    assert client.get(f"{API}/users", headers=headers).status_code == 200
    assert login(client, GLASS, "a wrong password").status_code == 401  # as always


@pytest.mark.parametrize("role", [Role.ADMIN, Role.ANALYST, Role.VIEWER, Role.AUDITOR])
def test_fnd_16_t04_everyone_else_is_refused(app: FastAPI, client: TestClient, role: Role) -> None:
    add_user(app, "kim@example.com", role=role)
    got = login(client, "kim@example.com")  # the right password
    assert (got.status_code, got.json()["code"]) == (403, "password_sign_in_off")
    assert "set-cookie" not in got.headers


def test_fnd_16_t04_a_listed_account_must_be_an_administrator(
    app: FastAPI, client: TestClient
) -> None:
    add_user(app, "listed@example.com", role=Role.ANALYST)
    assert login(client, "listed@example.com").status_code == 403
    assert login(client, "listed@example.com", "a wrong password").status_code == 401
    assert [f.after["reason"] for f in failures(app)] == ["passwords_off", "bad_password"]  # type: ignore[index]


def test_fnd_16_t04_a_refusal_does_not_say_whether_the_account_exists(
    app: FastAPI, client: TestClient
) -> None:
    add_user(app, "real@example.com")
    with app.state.session_factory() as session:
        disabled = add_user(app, "disabled@example.com")
        session.get(UserRecord, disabled).is_active = False
        session.commit()
    attempts = [
        login(client, "real@example.com"),
        login(client, "real@example.com", "a wrong password"),
        login(client, "real@example.com", portal="customer"),
        login(client, "disabled@example.com"),
        login(client, "nobody@example.com"),
        login(client, "not an address"),
    ]
    assert attempts[0].status_code == 403
    assert all(said(a) == said(attempts[0]) for a in attempts)


def test_fnd_16_t04_nor_does_the_time_it_takes(
    app: FastAPI, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_user(app, "real@example.com")
    checked: list[str] = []
    monkeypatch.setattr(auth_service, "verify_password", lambda *a: checked.append("x"))
    for email in ("real@example.com", "nobody@example.com"):
        started = time.monotonic()
        login(client, email)
        assert time.monotonic() - started >= auth_service.REFUSAL_SECONDS
    assert checked == []  # and no password is checked, so none can be guessed

    waits: list[float] = []
    clock = iter([10.0, 10.1, 20.0, 20.0, 30.0, 99.0])
    monkeypatch.setattr(auth_service.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(auth_service.time, "sleep", waits.append)
    with app.state.session_factory() as session:
        for email in ("real@example.com", "nobody@example.com", "real@example.com"):
            with pytest.raises(auth_service.PasswordSignInOffError):
                AuthService(session, app.state.settings).login(email, GOOD_PASSWORD)
    # made up to the same length; never a negative wait
    assert waits == pytest.approx([auth_service.REFUSAL_SECONDS - 0.1, 0.25, 0.0])


def test_fnd_16_t04_a_busy_database_does_not_tell_either(
    app: FastAPI, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_user(app, "real@example.com")

    def busy(*_args: Any, **_kwargs: Any) -> None:
        raise OperationalError("x", {}, Exception("database is locked"))

    monkeypatch.setattr(AuthService, "record_refusal", busy)
    assert said(login(client, "real@example.com")) == said(login(client, "nobody@example.com"))


def test_fnd_16_t04_refusals_are_on_the_record_but_do_not_fill_it(
    app: FastAPI, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(auth_service, "REFUSAL_SECONDS", 0.0)
    user_id = add_user(app, "real@example.com")
    stream = io.StringIO()
    configure_logging("INFO", stream)
    for _ in range(8):
        login(client, "real@example.com")
    login(client, "nobody@example.com")
    found = failures(app)
    assert [f.target_id for f in found] == [user_id] * 5  # as many as before a lockout
    assert found[0].after == {"reason": "passwords_off", "locked": False}
    assert found[0].actor_role == "anonymous"
    lines = [json.loads(line) for line in stream.getvalue().splitlines()]
    refused = [line for line in lines if line["event"] == "login_failed"]
    assert len(refused) == 9
    assert len({frozenset(line) for line in refused}) == 1  # the log looks the same for both
    assert GOOD_PASSWORD not in stream.getvalue()
    with app.state.session_factory() as session:
        user = session.get(UserRecord, user_id)
        assert (user.failed_attempts, user.locked_until) == (0, None)  # nobody can lock them out


def test_fnd_16_t04_single_sign_on_is_the_way_in(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    assert client.get(SSO).json()["enforced"] is True
    add_user(app, "kim@corp.example")
    assert login(client, "kim@corp.example").status_code == 403
    assert sign_in(client, provider).status_code == 200


def test_fnd_16_t04_passwords_work_while_it_is_not_enforced(provider: FakeProvider) -> None:
    app = sso_app(provider, sso_local_admins=GLASS)
    add_user(app, "kim@example.com")
    assert login(TestClient(app), "kim@example.com").status_code == 200
