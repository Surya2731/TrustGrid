"""FND-04 and UI-14: the published demo password and the guided demo have no place in production."""

import base64
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, update

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from incident_helpers import API, sign_in
from trustgrid.auth import published
from trustgrid.auth.published import refuse_published_password
from trustgrid.core.errors import ConfigError
from trustgrid.datagen.demo import DEMO_PASSWORD, load_demo_staff
from trustgrid.db.models import EventRecord, OrganizationRecord, UserRecord
from trustgrid.db.session import make_session_factory, session_scope
from trustgrid.schemas.user import Role

PROD = {"env": "prod", "mfa_encryption_key": base64.urlsafe_b64encode(b"k" * 32).decode()}


def check(app: FastAPI, **settings: Any) -> None:
    refuse_published_password(app.state.session_factory, make_settings(**{**PROD, **settings}))


def test_fnd_04_production_does_not_start_with_the_published_password() -> None:
    app = make_app(**PROD)
    add_user(app, "own@example.com")
    with session_scope(app.state.session_factory) as session:
        load_demo_staff(session)
    with pytest.raises(ConfigError) as refused, TestClient(app):
        pass
    said = str(refused.value)
    assert "admin@demo.test, analyst@demo.test, auditor@demo.test, viewer@demo.test" in said
    assert "own@example.com" not in said
    assert "set-password" in said
    assert "TRUSTGRID_DB_URL" in said
    assert DEMO_PASSWORD not in said

    with session_scope(app.state.session_factory) as session:
        session.execute(update(UserRecord).values(is_active=False))
        session.execute(
            update(UserRecord).where(UserRecord.email == "own@example.com").values(is_active=True)
        )
    with TestClient(app) as client:  # switched off, they are no way in
        body = {"email": "own@example.com", "password": GOOD_PASSWORD}
        assert client.post(f"{API}/auth/login", json=body).status_code == 200


def test_fnd_04_any_account_with_the_published_password_counts() -> None:
    app = make_app()
    add_user(app, "renamed@corp.example", DEMO_PASSWORD, Role.ADMIN)
    with pytest.raises(ConfigError, match="renamed@corp.example"):
        check(app)


@pytest.mark.parametrize("env", ["dev", "test"])
def test_fnd_04_a_demo_install_starts_as_before(env: str, monkeypatch: pytest.MonkeyPatch) -> None:
    app = make_app(env=env)
    add_user(app, "admin@demo.test", DEMO_PASSWORD, Role.ADMIN)

    def never(*_: Any) -> bool:
        raise AssertionError("no time is spent on this outside production")

    monkeypatch.setattr(published, "verify_password", never)
    with TestClient(app) as client:
        body = {"email": "admin@demo.test", "password": DEMO_PASSWORD}
        assert client.post(f"{API}/auth/login", json=body).status_code == 200


def test_fnd_04_production_starts_before_there_are_tables_or_accounts() -> None:
    check(make_app())
    empty = make_session_factory(create_engine("sqlite://"))
    refuse_published_password(empty, make_settings(**PROD))


def test_fnd_04_production_does_not_start_when_it_cannot_look(tmp_path: Any) -> None:
    damaged = tmp_path / "t.db"
    damaged.write_bytes(b"this is not a database" * 100)
    sessions = make_session_factory(create_engine(f"sqlite:///{damaged}"))
    with pytest.raises(ConfigError, match="could not be read"):
        refuse_published_password(sessions, make_settings(**PROD))


def test_fnd_04_a_long_list_of_addresses_is_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    app = make_app()
    monkeypatch.setattr(published, "SHOWN", 2)
    for name in ("a", "b", "c", "d"):
        add_user(app, f"{name}@example.com", DEMO_PASSWORD)
    with pytest.raises(ConfigError, match=r"demo: a@example.com, b@example.com and 2 more\."):
        check(app)


def test_ui_14_the_guided_demo_is_refused_in_production() -> None:
    app = make_app(**PROD)
    with TestClient(app) as client:
        analyst = sign_in(client, app, Role.ANALYST)
        shown = client.get(f"{API}/demo", headers=analyst).json()
        assert shown["available"] is False
        assert "production" in shown["reason"]
        answer = client.post(f"{API}/demo/start", headers=analyst, json={"scenario_id": "SC-01"})
        assert (answer.status_code, answer.json()["code"]) == (409, "conflict")
        assert "production" in answer.json()["message"]
        with session_scope(app.state.session_factory) as session:
            assert session.scalar(select(func.count()).select_from(EventRecord)) == 0


def test_ui_14_a_demo_from_before_production_can_be_removed() -> None:
    app = make_app(env="test")
    with TestClient(app) as client:
        analyst = sign_in(client, app, Role.ANALYST)
        body = {"scenario_id": "SC-01"}
        assert client.post(f"{API}/demo/start", headers=analyst, json=body).status_code == 200
        app.state.settings.env = "prod"
        assert client.post(f"{API}/demo/start", headers=analyst, json=body).status_code == 409
        assert client.post(f"{API}/demo/reset", headers=analyst).status_code == 200
        with session_scope(app.state.session_factory) as session:
            assert session.scalar(select(func.count()).select_from(EventRecord)) == 0
            names = set(session.scalars(select(OrganizationRecord.name)))
    assert "Guided demo" not in names
