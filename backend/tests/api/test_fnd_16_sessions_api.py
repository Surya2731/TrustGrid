"""FND-16: what single sign-on means for passwords, for how long a session lasts, and for a sign-in
that still waits for its second factor."""

import io
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from helpers import GOOD_PASSWORD, add_user, make_app
from sso_helpers import FakeProvider, sign_in, sso_app, turn_on_mfa
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import AuditRecord, AuthSessionRecord, RefreshTokenRecord, UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

API = "/api/v1"
KIM = "kim@corp.example"
BOSS = "boss@corp.example"


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def app(provider: FakeProvider) -> FastAPI:
    app = sso_app(provider)
    add_user(app, KIM, role=Role.ANALYST)
    add_user(app, BOSS, role=Role.ADMIN)
    return app


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running


def login(client: TestClient, email: str = KIM, password: str = GOOD_PASSWORD) -> Any:
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def bearer(response: Any) -> dict[str, str]:
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def refresh(client: TestClient, response: Any) -> Any:
    body = {"refresh_token": response.json()["refresh_token"]}
    return client.post(f"{API}/auth/refresh", json=body)


def verify(client: TestClient, challenge: Any, code: str) -> Any:
    body = {"challenge_token": challenge.json()["challenge_token"], "code": code}
    return client.post(f"{API}/auth/mfa/verify", json=body)


def signed_in_ago(app: FastAPI, ago: timedelta) -> None:
    with session_scope(app.state.session_factory) as session:
        session.execute(update(AuthSessionRecord).values(created_at=datetime.now(UTC) - ago))


def audit(app: FastAPI, action: str) -> list[AuditRecord]:
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == action).order_by(AuditRecord.seq)
            )
        )


def kim(app: FastAPI) -> UserRecord:
    with app.state.session_factory() as session:
        found = session.scalar(select(UserRecord).where(UserRecord.email == KIM))
        assert found is not None
        return found  # type: ignore[no-any-return]


# The password of somebody who signs in through the provider --------------------------------------
def test_fnd_16_who_lost_their_group_does_not_get_in_with_an_old_password(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    assert login(client).status_code == 200  # until they are linked
    assert sign_in(client, provider).status_code == 200
    assert sign_in(client, provider, groups=["Nobody"]).status_code == 403

    right, wrong = login(client), login(client, password="a wrong password")

    assert (right.status_code, right.json()["code"]) == (403, "password_sign_in_off")
    assert "single sign-on" in right.json()["message"]
    assert (wrong.status_code, wrong.json()["code"]) == (401, "invalid_credentials")
    reasons = [entry.after["reason"] for entry in audit(app, "auth.failed_attempt")]  # type: ignore[index]
    assert reasons == ["sso_no_mapped_group", "uses_single_sign_on", "bad_password"]


def test_fnd_16_a_linked_accounts_second_factor_cannot_be_guessed_through_its_password(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    turn_on_mfa(app, KIM)
    sign_in(client, provider)
    for _ in range(5):
        assert login(client).status_code == 403
    assert login(client).status_code == 429  # the attempts stay spent, as at another portal


def test_fnd_16_a_listed_local_admin_keeps_their_password(provider: FakeProvider) -> None:
    app = sso_app(provider, sso_local_admins=KIM)
    user_id = add_user(app, KIM, role=Role.ADMIN)
    with session_scope(app.state.session_factory) as session:  # linked before they were listed
        session.execute(
            update(UserRecord).where(UserRecord.id == user_id).values(sso_subject="old link")
        )
    assert login(TestClient(app)).status_code == 200


def test_fnd_16_passwords_work_again_when_single_sign_on_is_switched_off() -> None:
    app = make_app()
    user_id = add_user(app, KIM)
    with session_scope(app.state.session_factory) as session:
        session.execute(
            update(UserRecord).where(UserRecord.id == user_id).values(sso_subject="old link")
        )
    assert login(TestClient(app)).status_code == 200


# How long a session lasts ------------------------------------------------------------------------
def test_fnd_16_a_session_ends_however_often_it_is_refreshed(
    app: FastAPI, client: TestClient
) -> None:
    first = login(client)
    signed_in_ago(app, timedelta(days=29, hours=23))
    second = refresh(client, first)
    assert second.status_code == 200
    signed_in_ago(app, timedelta(days=30, seconds=1))
    assert client.get(f"{API}/auth/sessions", headers=bearer(second)).status_code == 401
    ended = refresh(client, second)
    assert (ended.status_code, ended.json()["code"]) == (401, "unauthorized")
    assert "tg_refresh" in ended.headers["set-cookie"]  # taken away, like an expired one


def test_fnd_16_a_session_through_the_provider_ends_sooner(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    first = sign_in(client, provider)
    signed_in_ago(app, timedelta(hours=11))
    second = refresh(client, first)
    assert second.status_code == 200
    signed_in_ago(app, timedelta(hours=12, seconds=1))
    assert refresh(client, second).status_code == 401


@pytest.mark.parametrize("through_provider", [True, False])
def test_fnd_16_no_token_outlives_its_session(
    app: FastAPI, client: TestClient, provider: FakeProvider, through_provider: bool
) -> None:
    length = timedelta(hours=12) if through_provider else timedelta(days=30)
    first = sign_in(client, provider) if through_provider else login(client)
    assert first.json()["expires_in"] == 15 * 60
    signed_in_ago(app, length - timedelta(minutes=5))
    end = datetime.now(UTC) + timedelta(minutes=5)

    renewed = refresh(client, first).json()

    claims = jwt.decode(renewed["access_token"], options={"verify_signature": False})
    assert claims["exp"] <= end.timestamp()
    assert 0 < renewed["expires_in"] <= 300
    with app.state.session_factory() as session:
        kept = session.scalar(
            select(RefreshTokenRecord.expires_at).where(RefreshTokenRecord.used_at.is_(None))
        )
    assert kept <= end


def test_fnd_16_the_lengths_are_settings(provider: FakeProvider) -> None:
    app = sso_app(provider, session_max_days=1, sso_session_hours=1)
    add_user(app, BOSS)
    client = TestClient(app)
    by_password, by_provider = login(client, BOSS), sign_in(client, provider)
    signed_in_ago(app, timedelta(hours=2))
    assert refresh(client, by_provider).status_code == 401
    by_password = refresh(client, by_password)
    assert by_password.status_code == 200
    signed_in_ago(app, timedelta(hours=25))
    assert refresh(client, by_password).status_code == 401


def test_fnd_16_enforcing_ends_the_sessions_made_with_a_password(
    provider: FakeProvider, tmp_path: Path
) -> None:
    database = {"db_url": f"sqlite:///{tmp_path}/t.db"}
    before = sso_app(provider, **database)
    add_user(before, KIM)
    add_user(before, BOSS, role=Role.ADMIN)
    client = TestClient(before)
    kims, boss = login(client), login(client, BOSS)
    turn_on_mfa(before, KIM)
    waiting = login(client)
    assert waiting.json()["mfa_required"] is True

    after = sso_app(provider, sso_enforced=True, sso_local_admins=BOSS, **database)
    client = TestClient(after)
    assert refresh(client, kims).status_code == 401
    assert verify(client, waiting, "ABCD-EFGH").status_code == 401
    assert refresh(client, boss).status_code == 200
    through = sign_in(client, provider, amr=["mfa"])
    assert refresh(client, through).status_code == 200


def test_fnd_16_the_list_of_sessions_shows_only_those_that_still_work(
    app: FastAPI, client: TestClient
) -> None:
    def shown(headers: dict[str, str]) -> list[dict[str, Any]]:
        got = client.get(f"{API}/auth/sessions", headers=headers)
        assert got.status_code == 200
        return got.json()["items"]  # type: ignore[no-any-return]

    login(client)
    signed_in_ago(app, timedelta(days=31))
    unused = login(client)
    with session_scope(app.state.session_factory) as session:  # not used for over a week
        newest = select(AuthSessionRecord.id).order_by(AuthSessionRecord.created_at.desc()).limit(1)
        session.execute(
            update(RefreshTokenRecord)
            .where(RefreshTokenRecord.session_id == newest.scalar_subquery())
            .values(expires_at=datetime.now(UTC) - timedelta(days=1))
        )
    assert unused.status_code == 200
    started = datetime.now(UTC)
    mine = login(client)
    [only] = shown(bearer(mine))
    assert only["current"] is True
    renewed = refresh(client, mine)
    [same] = shown(bearer(renewed))
    assert same == only  # refreshing neither adds one nor changes when it began
    assert abs(datetime.fromisoformat(same["created_at"]) - started) < timedelta(seconds=30)

    turn_on_mfa(app, KIM)
    assert login(client).json()["mfa_required"] is True
    assert shown(bearer(renewed)) == [only]  # a sign-in that is not finished is no session


# A sign-in that waits for its second factor ------------------------------------------------------
def test_fnd_16_losing_the_group_also_stops_a_sign_in_that_waits_for_a_code(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    codes = turn_on_mfa(app, KIM)
    waiting = sign_in(client, provider)  # and there is no other session that could be ended
    assert sign_in(client, provider, groups=["Nobody"]).status_code == 403
    got = verify(client, waiting, codes[0])
    assert (got.status_code, got.json()["code"]) == (401, "unauthorized")
    assert audit(app, "auth.login") == []


@pytest.mark.parametrize("how", ["reset-password", "disabled and back"])
def test_fnd_16_so_does_an_administrator(app: FastAPI, client: TestClient, how: str) -> None:
    codes = turn_on_mfa(app, KIM)
    waiting = login(client)
    boss = bearer(login(client, BOSS))
    path = f"{API}/users/{kim(app).id}"
    if how == "reset-password":
        assert client.post(f"{path}/reset-password", headers=boss).status_code == 200
    else:
        for active in (False, True):
            changed = client.patch(path, json={"active": active}, headers=boss)
            assert changed.status_code == 200, changed.text
    assert verify(client, waiting, codes[0]).status_code == 401


def test_fnd_16_a_challenge_is_finished_once(app: FastAPI, client: TestClient) -> None:
    codes = turn_on_mfa(app, KIM)
    waiting = login(client)
    assert verify(client, waiting, "ABCD-EFGH").status_code == 401  # a wrong code may be corrected
    assert verify(client, waiting, codes[0]).status_code == 200
    assert verify(client, waiting, codes[1]).status_code == 401
    assert verify(client, login(client), codes[1]).status_code == 200  # which was not used up


def test_fnd_16_a_challenge_is_no_access_token(app: FastAPI, client: TestClient) -> None:
    turn_on_mfa(app, KIM)
    token = login(client).json()["challenge_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get(f"{API}/auth/sessions", headers=headers).status_code == 401


@pytest.mark.parametrize("through_provider", [True, False])
def test_fnd_16_the_way_of_signing_in_survives_the_second_step(
    app: FastAPI, client: TestClient, provider: FakeProvider, through_provider: bool
) -> None:
    codes = turn_on_mfa(app, KIM)
    waiting = sign_in(client, provider) if through_provider else login(client)
    signed_in_ago(app, timedelta(minutes=4))  # when it began does not count, only when it ended

    done = verify(client, waiting, codes[0])

    bearer(done)
    with app.state.session_factory() as session:
        [made] = session.scalars(select(AuthSessionRecord))
    assert made.sso is through_provider
    assert datetime.now(UTC) - made.created_at < timedelta(minutes=2)
    [entry] = audit(app, "auth.login")
    assert entry.after is not None
    assert entry.after["mfa"] is True
    assert entry.after.get("method") == ("single sign-on" if through_provider else None)
    signed_in_ago(app, timedelta(hours=13))
    assert refresh(client, done).status_code == (401 if through_provider else 200)


def test_fnd_16_our_own_second_factor_is_not_the_providers(provider: FakeProvider) -> None:
    app = sso_app(provider, require_mfa_for="analyst")
    add_user(app, KIM)
    codes = turn_on_mfa(app, KIM)
    client = TestClient(app)
    done = verify(client, sign_in(client, provider), codes[0])
    claims = jwt.decode(bearer(done)["Authorization"][7:], options={"verify_signature": False})
    assert "pmfa" not in claims


# A new account under an address nobody vouched for ------------------------------------------------
def test_fnd_16_a_new_account_with_an_unverified_address_is_noted(
    client: TestClient, provider: FakeProvider
) -> None:
    stream = io.StringIO()
    configure_logging("INFO", stream)
    sign_in(client, provider, sub="new-1", email="new1@corp.example", email_verified=True)
    sign_in(client, provider, sub="new-2", email="new2@corp.example", email_verified=None)
    lines = [json.loads(line) for line in stream.getvalue().splitlines()]
    made = [line["user_id"] for line in lines if line["event"] == "user_created"]
    noted = [line for line in lines if line["event"] == "sso_address_not_vouched_for"]
    assert [(n["user_id"], n["level"]) for n in noted] == [(made[1], "warning")]
