"""FND-16: who may use a password beside single sign-on, and taking a link to the provider away."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from helpers import GOOD_PASSWORD, add_user, make_app
from sso_helpers import FakeProvider, answer, sign_in, sso_app, turn_on_mfa
from trustgrid.db.models import AuditRecord, AuthSessionRecord, RefreshTokenRecord, UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

API = "/api/v1"
KIM = "kim@corp.example"
BOSS = "boss@corp.example"


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


def started(app: FastAPI) -> TestClient:
    add_user(app, KIM, role=Role.ANALYST)
    add_user(app, BOSS, role=Role.ADMIN)
    return TestClient(app, raise_server_exceptions=False)


def login(client: TestClient, email: str = KIM, password: str = GOOD_PASSWORD) -> Any:
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def bearer(response: Any) -> dict[str, str]:
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def user(app: FastAPI, email: str = KIM) -> UserRecord:
    with app.state.session_factory() as session:
        found = session.scalar(select(UserRecord).where(UserRecord.email == email))
        assert found is not None
        return found  # type: ignore[no-any-return]


def link(app: FastAPI, email: str, subject: str = "https://old.example someone") -> str:
    with session_scope(app.state.session_factory) as session:
        session.execute(
            update(UserRecord).where(UserRecord.email == email).values(sso_subject=subject)
        )
    return user(app, email).id


def audit(app: FastAPI, action: str) -> list[AuditRecord]:
    with app.state.session_factory() as session:
        return list(session.scalars(select(AuditRecord).where(AuditRecord.action == action)))


def act(client: TestClient, user_id: str, what: str, headers: dict[str, str]) -> Any:
    return client.post(f"{API}/users/{user_id}/{what}", headers=headers)


# A password reset leaves the link alone ----------------------------------------------------------
@pytest.mark.parametrize("enforced", [False, True])
def test_fnd_16_a_reset_that_could_not_help_is_refused_and_locks_nobody_out(
    provider: FakeProvider, enforced: bool
) -> None:
    app = sso_app(provider, sso_enforced=enforced, sso_local_admins=BOSS)
    add_user(app, BOSS, role=Role.ADMIN)
    client = TestClient(app)
    # like Entra ID, which never says whether an address is verified
    mine = bearer(sign_in(client, provider, email_verified=None))
    before = user(app)

    refused = act(client, before.id, "reset-password", bearer(login(client, BOSS)))

    assert (refused.status_code, refused.json()["code"]) == (409, "uses_single_sign_on")
    assert "single sign-on" in refused.json()["message"]
    after = user(app)
    assert (after.password_hash, after.sso_subject) == (before.password_hash, before.sso_subject)
    assert after.must_change_password is False
    assert client.get(f"{API}/auth/sessions", headers=mine).status_code == 200
    assert audit(app, "user.password_reset") == []
    assert sign_in(client, provider, email_verified=None).status_code == 200


def test_fnd_16_a_reset_that_helps_keeps_the_link(provider: FakeProvider) -> None:
    listed = sso_app(provider, sso_local_admins=f"{BOSS},{KIM}")
    switched_off = make_app()
    for app in (listed, switched_off):
        client = started(app)
        user_id = link(app, KIM)
        done = act(client, user_id, "reset-password", bearer(login(client, BOSS)))
        assert done.status_code == 200
        assert login(client, password=done.json()["temporary_password"]).status_code == 200
        assert user(app).sso_subject is not None
        [entry] = audit(app, "user.password_reset")
        assert entry.after == {"change_at_next_sign_in": True, "sessions_ended": True}


# Taking the link away ----------------------------------------------------------------------------
def test_fnd_16_removing_a_link(provider: FakeProvider) -> None:
    app = sso_app(provider)
    client = started(app)
    codes = turn_on_mfa(app, KIM)
    mine = bearer(sign_in(client, provider, amr=["mfa"]))
    waiting = sign_in(client, provider).json()["challenge_token"]
    boss = bearer(login(client, BOSS))
    user_id = user(app).id
    assert client.get(f"{API}/users/{user_id}", headers=boss).json()["sso_linked"] is True

    done = act(client, user_id, "remove-sso-link", boss)

    assert (done.status_code, done.json()["sso_linked"]) == (200, False)
    assert user(app).sso_subject is None
    assert client.get(f"{API}/auth/sessions", headers=mine).status_code == 401
    code = {"challenge_token": waiting, "code": codes[0]}
    assert client.post(f"{API}/auth/mfa/verify", json=code).status_code == 401
    [entry] = audit(app, "user.sso_link_removed")
    assert (entry.target_id, entry.actor_email) == (user_id, BOSS)
    assert entry.before == {"single_sign_on": True}
    assert entry.after == {"single_sign_on": False, "sessions_ended": True}

    again = act(client, user_id, "remove-sso-link", boss)
    assert (again.status_code, again.json()["code"]) == (409, "no_sso_link")
    assert len(audit(app, "user.sso_link_removed")) == 1
    # now it is a password account, and its password can be reset
    assert act(client, user_id, "reset-password", boss).status_code == 200
    # a provider that vouches for the address links it again, one that does not cannot
    assert sign_in(client, provider, email_verified=None, amr=["mfa"]).status_code == 403
    assert sign_in(client, provider, sub="at-the-new-issuer", amr=["mfa"]).status_code == 200


def test_fnd_16_the_subject_is_never_shown(provider: FakeProvider) -> None:
    app = sso_app(provider)
    client = started(app)
    sign_in(client, provider, sub="subject-of-kim")
    page = client.get(f"{API}/users", headers=bearer(login(client, BOSS)))
    assert {u["email"]: u["sso_linked"] for u in page.json()["items"]} == {KIM: True, BOSS: False}
    assert "subject-of-kim" not in page.text


def test_fnd_16_who_may_remove_a_link(provider: FakeProvider) -> None:
    app = sso_app(provider)
    client = started(app)
    boss = bearer(login(client, BOSS))
    orgs = [
        client.post(f"{API}/organizations", json={"name": name}, headers=boss).json()["id"]
        for name in ("Acme", "Beta")
    ]
    people = {
        "enterprise": (Role.ENTERPRISE, orgs[0]),
        "colleague": (Role.CUSTOMER, orgs[0]),
        "stranger": (Role.CUSTOMER, orgs[1]),
        "viewer": (Role.VIEWER, None),
        "auditor": (Role.AUDITOR, None),
    }
    for name, (role, organization) in people.items():
        add_user(app, f"{name}@corp.example", role=role, organization_id=organization)
    signed = {
        name: bearer(login(client, f"{name}@corp.example"))
        for name in ("enterprise", "colleague", "viewer", "auditor")
    }
    signed["analyst"] = bearer(login(client, KIM))
    kims = link(app, KIM, "issuer kim")
    for name in ("colleague", "viewer", "auditor", "analyst"):
        assert act(client, kims, "remove-sso-link", signed[name]).status_code == 403
    assert client.post(f"{API}/users/{kims}/remove-sso-link").status_code == 401

    enterprise = signed["enterprise"]
    for email in (KIM, BOSS, "stranger@corp.example"):  # staff, and another organization
        target = link(app, email, f"issuer {email}")
        assert act(client, target, "remove-sso-link", enterprise).status_code == 404
        assert user(app, email).sso_subject is not None
    own = link(app, "enterprise@corp.example", "issuer own")
    assert act(client, own, "remove-sso-link", enterprise).status_code == 409
    assert user(app, "enterprise@corp.example").sso_subject is not None
    theirs = link(app, "colleague@corp.example", "issuer colleague")
    assert act(client, theirs, "remove-sso-link", enterprise).status_code == 200
    [entry] = audit(app, "user.sso_link_removed")
    assert entry.organization_id == orgs[0]
    assert act(client, "nope", "remove-sso-link", boss).status_code == 404


# Administrators, when nobody is listed for emergencies -------------------------------------------
def test_fnd_16_an_administrator_has_a_way_in_when_the_provider_fails(
    provider: FakeProvider,
) -> None:
    app = sso_app(provider)
    client = started(app)
    done = sign_in(client, provider, email=BOSS, groups=["TG Admins"])
    assert done.status_code == 200
    provider.instead["token"] = lambda: answer({"error": "invalid_client"}, 401)
    assert sign_in(client, provider, email=BOSS).status_code == 400

    by_password = login(client, BOSS)

    assert by_password.status_code == 200
    renewed = client.post(
        f"{API}/auth/refresh", json={"refresh_token": by_password.json()["refresh_token"]}
    )
    assert renewed.status_code == 200
    link(app, KIM)
    assert login(client).status_code == 403  # only administrators


def test_fnd_16_once_somebody_is_listed_the_others_use_the_provider(
    provider: FakeProvider,
) -> None:
    app = sso_app(provider, sso_local_admins="emergency@corp.example")
    client = started(app)
    link(app, BOSS)
    assert login(client, BOSS).status_code == 403


def test_fnd_16_that_way_in_survives_a_temporary_password(provider: FakeProvider) -> None:
    app = sso_app(provider)
    client = started(app)
    add_user(app, "second@corp.example", role=Role.ADMIN)
    second = bearer(login(client, "second@corp.example"))
    reset = act(client, user(app, BOSS).id, "reset-password", second)
    temporary = reset.json()["temporary_password"]

    through = bearer(sign_in(client, provider, email=BOSS, groups=["TG Admins"]))

    # they did not use that password, so nothing stops them from working
    assert client.get(f"{API}/users", headers=through).status_code == 200
    by_password = bearer(login(client, BOSS, temporary))
    refused = client.get(f"{API}/users", headers=by_password)
    assert (refused.status_code, refused.json()["code"]) == (403, "password_change_required")


# Sign-ins nobody finished ------------------------------------------------------------------------
def test_fnd_16_unfinished_sign_ins_are_cleared_away(provider: FakeProvider) -> None:
    app = sso_app(provider)
    client = started(app)
    bearer(login(client))
    bearer(login(client, BOSS))
    codes = turn_on_mfa(app, KIM)
    turn_on_mfa(app, BOSS)

    def rows() -> tuple[int, int]:
        with app.state.session_factory() as session:
            ids = set(session.scalars(select(AuthSessionRecord.id)))
            used = set(session.scalars(select(RefreshTokenRecord.session_id)))
        return len(ids & used), len(ids - used)

    login(client, BOSS)
    for _ in range(3):
        sign_in(client, provider)
    assert rows() == (2, 4)
    with session_scope(app.state.session_factory) as session:
        session.execute(
            update(AuthSessionRecord).values(created_at=datetime.now(UTC) - timedelta(minutes=6))
        )
    first = sign_in(client, provider).json()["challenge_token"]
    second = sign_in(client, provider).json()["challenge_token"]
    # Kim's old ones are gone; real sessions, somebody else's and the ones that still wait are not
    assert rows() == (2, 3)
    for challenge, code in ((first, codes[0]), (second, codes[1])):
        body = {"challenge_token": challenge, "code": code}
        assert client.post(f"{API}/auth/mfa/verify", json=body).status_code == 200
