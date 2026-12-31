"""FND-16: signing in through an identity provider, over HTTP with a stand-in for the provider."""

import io
import json
import socket
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from freezegun import freeze_time
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user, make_app
from sso_helpers import (
    CLIENT_SECRET,
    ISSUER,
    SSO,
    SSO_SETTINGS,
    FakeProvider,
    answer,
    begin,
    rsa_key,
    sign_in,
    sso_app,
)
from trustgrid.auth.service import AuthService
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import (
    AuditRecord,
    AuthSessionRecord,
    OrganizationRecord,
    RefreshTokenRecord,
    UserMfaRecord,
    UserRecord,
)
from trustgrid.db.session import session_scope
from trustgrid.db.sso_repository import SsoAccountRepository
from trustgrid.schemas.user import Role

API = "/api/v1"
KIM = "kim@corp.example"
SUBJECT = f"{ISSUER} person-1"


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def app(provider: FakeProvider) -> FastAPI:
    return sso_app(provider)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as running:
        yield running


def users(app: FastAPI) -> list[UserRecord]:
    with app.state.session_factory() as session:
        return list(session.scalars(select(UserRecord).order_by(UserRecord.email)))


def sessions(app: FastAPI, live: bool = False) -> int:
    with app.state.session_factory() as session:
        query = select(func.count()).select_from(AuthSessionRecord)
        if live:
            query = query.where(AuthSessionRecord.revoked_at.is_(None))
        return int(session.scalar(query) or 0)


def tokens(app: FastAPI) -> int:
    with app.state.session_factory() as session:
        return int(session.scalar(select(func.count()).select_from(RefreshTokenRecord)) or 0)


def audit(app: FastAPI, action: str) -> list[AuditRecord]:
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == action).order_by(AuditRecord.seq)
            )
        )


def change(app: FastAPI, user_id: str, **values: Any) -> None:
    with session_scope(app.state.session_factory) as session:
        user = session.get(UserRecord, user_id)
        assert user is not None
        for name, value in values.items():
            setattr(user, name, value)


def bearer(response: Any) -> dict[str, str]:
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def no_access(response: Any) -> None:
    body = response.json()
    assert (response.status_code, body["code"]) == (403, "sso_no_access"), response.text
    assert body["message"] == "You have no access to TRUSTGRID. Ask an administrator."
    assert body["details"] is None


# T02: groups decide ----------------------------------------------------------------------------
def test_fnd_16_t02_the_admin_group_creates_an_administrator(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    done = sign_in(client, provider, groups=["Lunch club", "TG Admins"])

    headers = bearer(done)
    assert done.headers["cache-control"] == "no-store"
    assert client.get(f"{API}/users", headers=headers).status_code == 200  # only for admins
    [user] = users(app)
    assert (user.email, user.role, user.sso_subject) == (KIM, "admin", SUBJECT)
    assert user.last_login_at is not None
    [created], [entry] = audit(app, "user.created"), audit(app, "auth.login")
    assert (created.target_id, created.actor_role) == (user.id, "system")
    assert (entry.actor_id, entry.target_id) == (user.id, user.id)
    assert entry.after is not None
    assert entry.after["method"] == "single sign-on"
    assert client.post(f"{API}/auth/refresh").status_code == 200  # by the cookie it set


def test_fnd_16_t02_the_admin_group_updates_an_existing_user(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    bearer(sign_in(client, provider, groups=["Everyone"]))
    [before] = users(app)
    assert before.role == "viewer"

    bearer(sign_in(client, provider, groups=["Everyone", "TG Admins"]))

    [after] = users(app)
    assert (after.id, after.role) == (before.id, "admin")
    [entry] = audit(app, "user.updated")
    assert entry.before == {"role": "viewer"}
    assert entry.after == {"role": "admin", "by": "single sign-on"}


@pytest.mark.parametrize("groups", [None, [], ["Lunch club"], ["tg admins"], {"TG Admins": 1}])
def test_fnd_16_t02_no_mapped_group_no_access(
    app: FastAPI, client: TestClient, provider: FakeProvider, groups: Any
) -> None:
    no_access(sign_in(client, provider, groups=groups))
    assert users(app) == []
    assert sessions(app) == 0


def test_fnd_16_t02_losing_the_group_ends_access(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    add_user(app, "boss@example.com", role=Role.ADMIN)
    headers = bearer(sign_in(client, provider, groups=["TG Admins"]))

    no_access(sign_in(client, provider, groups=["Lunch club"]))

    assert client.get(f"{API}/users", headers=headers).status_code == 401
    assert client.post(f"{API}/auth/refresh").status_code == 401
    assert sessions(app, live=True) == 0
    [entry] = audit(app, "auth.failed_attempt")
    assert entry.after == {
        "reason": "sso_no_mapped_group",
        "locked": False,
        "sessions_ended": True,
    }


def test_fnd_16_t02_another_group_takes_administration_away(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    add_user(app, "boss@example.com", role=Role.ADMIN)
    headers = bearer(sign_in(client, provider, groups=["TG Admins"]))
    bearer(sign_in(client, provider, groups=["SOC"]))
    assert client.get(f"{API}/users", headers=headers).status_code == 403  # the old session too


def test_fnd_16_the_last_administrator_is_not_demoted(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    bearer(sign_in(client, provider, groups=["TG Admins"]))
    add_user(app, "former@example.com", role=Role.ADMIN)
    change(app, next(u.id for u in users(app) if u.email != KIM), is_active=False)

    no_access(sign_in(client, provider, groups=["SOC"]))

    assert [u.role for u in users(app) if u.email == KIM] == ["admin"]
    assert audit(app, "auth.failed_attempt")[-1].after["reason"] == "sso_last_admin"  # type: ignore[index]


# T03: state ------------------------------------------------------------------------------------
def test_fnd_16_t03_a_missing_or_wrong_state_is_refused(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    code, state = provider.approve(begin(client))
    asked = len(provider.requests)
    for wrong in (None, "", "wrong", state[:-1], state + "x", "é", state.swapcase()):
        params = {"code": code} | ({"state": wrong} if wrong is not None else {})
        got = client.get(f"{SSO}/callback", params=params)
        assert (got.status_code, got.json()["code"]) == (400, "sso_failed")
        assert code not in got.text
        assert "set-cookie" not in got.headers
    assert sessions(app) == 0
    assert users(app) == []
    assert len(provider.requests) == asked  # the code was not even looked at
    # and the sign-in that really was started still works
    bearer(client.get(f"{SSO}/callback", params={"code": code, "state": state}))


def test_fnd_16_t03_another_browser_cannot_finish_it(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    code, state = provider.approve(begin(client))
    other = TestClient(app)
    params = {"code": code, "state": state}
    assert other.get(f"{SSO}/callback", params=params).status_code == 400  # no cookie
    begin(other)
    assert other.get(f"{SSO}/callback", params=params).status_code == 400  # its own cookie
    for made_up in ("x", "gAAAAAB", '["a","b","c",9999999999]'):
        other.cookies.clear()
        other.cookies.set("tg_sso", made_up)
        assert other.get(f"{SSO}/callback", params=params).status_code == 400
    assert sessions(app) == 0


def test_fnd_16_a_callback_works_once(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    code, state = provider.approve(begin(client))
    cookie = client.cookies["tg_sso"]
    params = {"code": code, "state": state}
    first = client.get(f"{SSO}/callback", params=params)
    assert first.status_code == 200
    assert "tg_sso" not in client.cookies  # taken away again

    provider.codes[code] = provider.codes.get(code, {"nonce": "n", "code_challenge": "c"})
    asked = len(provider.requests)
    again = TestClient(app)
    again.cookies.set("tg_sso", cookie)
    assert again.get(f"{SSO}/callback", params=params).status_code == 400
    assert len(provider.requests) == asked  # stopped here, not only by the provider
    assert sessions(app) == 1


def test_fnd_16_a_sign_in_that_took_too_long(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    with freeze_time("2026-12-01 10:00:00") as clock:
        code, state = provider.approve(begin(client))
        cookie = client.cookies["tg_sso"]
        clock.tick(timedelta(minutes=10, seconds=1))
        late = TestClient(app)
        late.cookies.set("tg_sso", cookie)
        got = late.get(f"{SSO}/callback", params={"code": code, "state": state})
    assert got.status_code == 400
    assert sessions(app) == 0


def test_fnd_16_the_cookie_is_out_of_reach(
    client: TestClient, provider: FakeProvider, app: FastAPI
) -> None:
    started = client.get(f"{SSO}/login", follow_redirects=False)
    cookie = started.headers["set-cookie"].lower()
    for part in ("httponly", "samesite=strict", f"path={SSO}", "max-age=600"):
        assert part in cookie
    assert "secure" not in cookie  # http on this machine; in production it is, see below
    assert started.headers["cache-control"] == "no-store"
    code, state = provider.approve(started.headers["location"])
    assert state not in cookie  # sealed, so not readable in the browser's storage either

    live = sso_app(
        provider,
        env="prod",
        mfa_encryption_key="A" * 43 + "=",
        sso_redirect_uri="https://trustgrid.example/sso/callback",
    )
    sent = TestClient(live).get(f"{SSO}/login", follow_redirects=False)
    assert "secure" in sent.headers["set-cookie"].lower()


# What the provider or the address says ---------------------------------------------------------
def test_fnd_16_the_provider_says_no(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    _, state = provider.approve(begin(client))
    asked = len(provider.requests)
    params = {"state": state, "error": "<b>call 555-0100 now</b>", "code": "x"}
    got = client.get(f"{SSO}/callback", params=params)
    assert got.status_code == 400
    assert "555" not in got.text
    assert len(provider.requests) == asked
    assert "tg_sso" not in client.cookies


def test_fnd_16_a_callback_without_a_code(client: TestClient, provider: FakeProvider) -> None:
    _, state = provider.approve(begin(client))
    assert client.get(f"{SSO}/callback", params={"state": state}).status_code == 400


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://evil.example"},
        {"aud": "another-app"},
        {"nonce": "another"},
        {"exp": 1_000_000_000},
    ],
)
def test_fnd_16_t01_a_token_that_does_not_pass_gives_no_session(
    app: FastAPI, client: TestClient, provider: FakeProvider, claims: dict[str, Any]
) -> None:
    got = sign_in(client, provider, **claims)
    assert (got.status_code, got.json()["code"]) == (400, "sso_failed")
    assert (users(app), sessions(app)) == ([], 0)


def test_fnd_16_a_provider_that_is_down(client: TestClient, provider: FakeProvider) -> None:
    provider.instead["openid-configuration"] = lambda: answer({}, 500)
    got = client.get(f"{SSO}/login", follow_redirects=False)
    assert (got.status_code, got.json()["code"]) == (503, "sso_unavailable")
    assert "set-cookie" not in got.headers


# An account that exists already ----------------------------------------------------------------
def test_fnd_16_an_account_with_the_same_verified_address_is_linked(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    user_id = add_user(app, KIM, role=Role.ANALYST)
    bearer(sign_in(client, provider, email="Kim@Corp.example"))
    [user] = users(app)
    assert (user.id, user.sso_subject) == (user_id, SUBJECT)
    [entry] = audit(app, "user.updated")
    assert entry.after == {"single_sign_on": True, "by": "single sign-on"}
    # from now on the address does not matter, only who it is
    bearer(sign_in(client, provider, email="kim.new@corp.example", email_verified=False))
    assert [u.id for u in users(app)] == [user_id]


@pytest.mark.parametrize("verified", [None, False, "true", 1])
def test_fnd_16_an_address_nobody_vouches_for_links_nothing(
    app: FastAPI, client: TestClient, provider: FakeProvider, verified: Any
) -> None:
    add_user(app, KIM, role=Role.ANALYST)
    no_access(sign_in(client, provider, email_verified=verified, groups=["TG Admins"]))
    [user] = users(app)
    assert (user.sso_subject, user.role) == (None, "analyst")
    assert audit(app, "auth.failed_attempt")[0].after == {
        "reason": "sso_address_not_verified",
        "locked": False,
    }


def test_fnd_16_a_new_person_and_their_address(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    no_access(sign_in(client, provider, email_verified=False))
    no_access(sign_in(client, provider, email=None))
    assert users(app) == []
    bearer(sign_in(client, provider, email_verified=None))  # Entra ID does not say
    assert [u.email for u in users(app)] == [KIM]


@pytest.mark.parametrize("role", [Role.ENTERPRISE, Role.CUSTOMER])
def test_fnd_16_an_account_of_an_organization_is_never_touched(
    app: FastAPI, client: TestClient, provider: FakeProvider, role: Role
) -> None:
    with app.state.session_factory() as session:
        organization = session.scalar(select(OrganizationRecord.id))
    if organization is None:
        add_user(app, "boss@example.com", role=Role.ADMIN)
        boss = client.post(
            f"{API}/auth/login", json={"email": "boss@example.com", "password": GOOD_PASSWORD}
        )
        made = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=bearer(boss))
        assert made.status_code == 201, made.text
        organization = made.json()["id"]
    user_id = add_user(app, KIM, role=role, organization_id=organization)

    no_access(sign_in(client, provider, groups=["TG Admins"]))
    change(app, user_id, sso_subject=SUBJECT)  # even if it was linked before it moved there
    no_access(sign_in(client, provider, groups=["TG Admins"]))

    [user] = [u for u in users(app) if u.id == user_id]
    assert (user.role, user.organization_id) == (role.value, organization)


def test_fnd_16_a_disabled_user_stays_out(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    bearer(sign_in(client, provider))
    [user] = users(app)
    change(app, user.id, is_active=False)
    no_access(sign_in(client, provider, groups=["TG Admins"]))
    [after] = users(app)
    assert (after.is_active, after.role) == (False, "analyst")
    assert audit(app, "auth.failed_attempt")[0].after["reason"] == "sso_inactive_user"  # type: ignore[index]


def test_fnd_16_an_account_belongs_to_one_person(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    bearer(sign_in(client, provider))
    no_access(sign_in(client, provider, sub="person-2", groups=["TG Admins"]))
    [user] = users(app)
    assert (user.sso_subject, user.role) == (SUBJECT, "analyst")


def test_fnd_16_a_listed_local_administrator_does_not_depend_on_the_provider(
    provider: FakeProvider,
) -> None:
    app = sso_app(provider, sso_local_admins=[KIM])
    client = TestClient(app)
    no_access(sign_in(client, provider, groups=["TG Admins"]))  # nor is one made up
    assert users(app) == []
    add_user(app, KIM, role=Role.ADMIN)
    no_access(sign_in(client, provider, groups=["Everyone"]))
    assert [(u.role, u.sso_subject) for u in users(app)] == [("admin", None)]


def test_fnd_16_the_same_person_twice_at_the_same_moment(
    app: FastAPI,
    client: TestClient,
    provider: FakeProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bearer(sign_in(client, provider))
    real, asked = SsoAccountRepository.by_subject, []

    def late(self: SsoAccountRepository, subject: str) -> Any:
        """The other sign-in is not finished yet when this one looks."""
        asked.append(subject)
        return None if len(asked) == 1 else real(self, subject)

    monkeypatch.setattr(SsoAccountRepository, "by_subject", late)
    monkeypatch.setattr("trustgrid.auth.sso.SsoAccounts._by_address", lambda *_a: None)
    bearer(sign_in(client, provider))
    assert len(users(app)) == 1


def test_fnd_16_a_temporary_password_stops_working(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    change(app, add_user(app, KIM), must_change_password=True)
    headers = bearer(sign_in(client, provider))
    assert client.get(f"{API}/identities", headers=headers).status_code == 200
    body = {"email": KIM, "password": GOOD_PASSWORD}
    assert client.post(f"{API}/auth/login", json=body).status_code == 401


# MFA -------------------------------------------------------------------------------------------
def enrol(app: FastAPI, client: TestClient, headers: dict[str, str]) -> str:
    """Turn MFA on without waiting for a code. Returns a recovery code to sign in with."""
    setup = client.post(f"{API}/auth/mfa/setup", headers=headers).json()
    with app.state.session_factory() as session:
        user = AuthService(session, app.state.settings).authenticate(headers["Authorization"][7:])
    change(app, user.user.id, mfa_enabled=True)
    with session_scope(app.state.session_factory) as session:
        stored = session.get(UserMfaRecord, user.user.id)
        assert stored is not None
        stored.confirmed_at = stored.created_at
    return str(setup["recovery_codes"][0])


def test_fnd_16_our_own_second_factor_still_applies(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    recovery = enrol(app, client, bearer(sign_in(client, provider)))
    before = tokens(app)

    for amr in (None, ["pwd"], "mfa"):
        got = sign_in(client, provider, amr=amr)
        body = got.json()
        assert got.status_code == 200
        assert (body["mfa_required"], body["access_token"]) == (True, None)
        assert got.headers["cache-control"] == "no-store"
    assert tokens(app) == before  # the session that waits for the code can do nothing yet

    verified = client.post(
        f"{API}/auth/mfa/verify",
        json={"challenge_token": body["challenge_token"], "code": recovery},
    )
    bearer(verified)


def test_fnd_16_unless_the_provider_asked_for_one(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    enrol(app, client, bearer(sign_in(client, provider)))
    bearer(sign_in(client, provider, amr=["pwd", "mfa"]))
    last = audit(app, "auth.login")[-1].after
    assert last is not None
    assert last["mfa"] is True


def test_fnd_16_a_role_that_needs_mfa(provider: FakeProvider) -> None:
    app = sso_app(provider, require_mfa_for="admin")
    client = TestClient(app)

    without = bearer(sign_in(client, provider, groups=["TG Admins"]))
    refused = client.get(f"{API}/users", headers=without)
    assert (refused.status_code, refused.json()["code"]) == (403, "mfa_enrolment_required")

    done = sign_in(client, provider, groups=["TG Admins"], amr=["mfa"])
    assert client.get(f"{API}/users", headers=bearer(done)).status_code == 200
    renewed = client.post(f"{API}/auth/refresh")  # and it stays so when the token is renewed
    assert client.get(f"{API}/users", headers=bearer(renewed)).status_code == 200
    again = client.post(f"{API}/auth/refresh")
    assert client.get(f"{API}/users", headers=bearer(again)).status_code == 200


def test_fnd_16_nobody_can_claim_the_providers_mfa_for_their_own_session(
    provider: FakeProvider,
) -> None:
    client = TestClient(sso_app(provider, require_mfa_for="admin"))
    done = sign_in(client, provider, groups=["TG Admins"])
    client.cookies.clear()
    forged = "pmfa." + done.json()["refresh_token"]
    got = client.post(f"{API}/auth/refresh", json={"refresh_token": forged})
    assert got.status_code == 401


# Off -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "off",
    [
        {"allow_external_calls": False},
        {"sso_issuer": None},
        {"sso_client_id": None},
        {"sso_client_secret": None},
    ],
)
def test_fnd_16_switched_off(off: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(make_app(**(SSO_SETTINGS | off)))
    calls = no_way_out(monkeypatch)
    for path in ("login", "callback?code=a&state=b"):
        got = client.get(f"{SSO}/{path}", follow_redirects=False)
        assert (got.status_code, got.json()["code"]) == (409, "sso_off")
    assert client.get(SSO).json()["enabled"] is False
    assert calls == []


def test_fnd_16_real_data_mode_keeps_it_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local = {"data_dir": tmp_path, "db_url": f"sqlite:///{tmp_path}/t.db", "real_data_mode": True}
    with pytest.raises(ValueError, match="real-data mode"):
        make_app(**(SSO_SETTINGS | local))
    client = TestClient(make_app(**(SSO_SETTINGS | local | {"allow_external_calls": False})))
    calls = no_way_out(monkeypatch)
    assert client.get(f"{SSO}/login", follow_redirects=False).status_code == 409
    assert calls == []


def no_way_out(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        calls.append("call")
        raise OSError("no network in this test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    return calls


def test_fnd_16_what_the_sign_in_page_may_know(provider: FakeProvider) -> None:
    assert TestClient(make_app()).get(SSO).json() == {
        "enabled": False,
        "label": "Sign in with single sign-on",
        "enforced": False,
    }
    app = sso_app(provider, sso_label="Sign in with Entra ID")
    got = TestClient(app).get(SSO)
    assert got.json() == {"enabled": True, "label": "Sign in with Entra ID", "enforced": False}
    assert provider.requests == []


# Secrets ---------------------------------------------------------------------------------------
def test_fnd_16_no_secret_reaches_a_log_an_answer_or_the_audit(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    stream = io.StringIO()
    configure_logging("DEBUG", stream)
    secrets = [CLIENT_SECRET, "provider-access-token"]
    answers: list[str] = []

    def attempt(**claims: Any) -> Any:
        provider.claims = claims
        address = begin(client)
        secrets.append(client.cookies["tg_sso"])
        code, state = provider.approve(address)
        secrets.extend([code, state, provider.codes[code]["nonce"]])
        got = client.get(f"{SSO}/callback", params={"code": code, "state": state})
        if provider.token:
            secrets.append(provider.token)
        if got.status_code != 200:
            answers.append(got.text)
        return got

    done = attempt()
    secrets.extend([done.json()["access_token"], done.json()["refresh_token"]])
    attempt(nonce="x")
    attempt(groups=[])
    attempt(sub="person-2")
    provider.instead["token"] = lambda: answer({"error": provider.requests[-1].body.decode()}, 400)  # type: ignore[union-attr]
    attempt()
    provider.instead["token"] = lambda: answer(b"<html>" + CLIENT_SECRET.encode())
    attempt()

    def crash() -> Any:
        raise RuntimeError("a bug of ours")

    provider.instead["token"] = crash
    assert attempt().status_code == 500

    with app.state.session_factory() as session:
        trail = json.dumps(
            [
                [r.action, r.target_id, r.before, r.after]
                for r in session.scalars(select(AuditRecord))
            ]
        )
    written = stream.getvalue()
    assert "sso_failed" in written
    assert len(answers) == 6
    for secret in secrets:
        assert secret not in written
        assert secret not in trail
        assert all(secret not in text for text in answers)
    assert KIM not in written


def test_fnd_16_a_new_signing_key_does_not_stop_anyone(
    client: TestClient, provider: FakeProvider
) -> None:
    bearer(sign_in(client, provider))
    provider.key, provider.kid = rsa_key("second"), "k2"
    bearer(sign_in(client, provider))


def test_fnd_16_refusals_do_not_fill_the_audit_log(
    app: FastAPI, client: TestClient, provider: FakeProvider
) -> None:
    add_user(app, KIM)
    for _ in range(8):
        no_access(sign_in(client, provider, email_verified=False))
    assert len(audit(app, "auth.failed_attempt")) == 5
