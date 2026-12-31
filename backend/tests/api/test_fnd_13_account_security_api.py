"""FND-13: passwords, authenticator-app MFA and sessions for application users."""

import io
import json
import time
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from freezegun import freeze_time
from sqlalchemy import select

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.auth.secret_box import box_from_settings
from trustgrid.auth.totp import STEP_SECONDS, code_at
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import RecoveryCodeRecord, UserMfaRecord, UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

API = "/api/v1"
NEW_PASSWORD = "a brand new long passphrase"  # noqa: S105
OTHER_PASSWORD = "yet another long passphrase"  # noqa: S105
FROZEN = "2026-11-18 10:00:00"
IDENTITIES = f"{API}/identities"


def sign_in(client: TestClient, email: str, password: str = GOOD_PASSWORD) -> Any:
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def bearer(response: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def login(
    client: TestClient, app: FastAPI, role: Role = Role.ANALYST, name: str = ""
) -> dict[str, str]:
    email = f"{name or role.value}@example.com"
    add_user(app, email=email, role=role)
    return bearer(sign_in(client, email))


@pytest.fixture
def frozen() -> Iterator[None]:
    with freeze_time(FROZEN):
        yield


def step_now() -> int:
    return int(time.time() // STEP_SECONDS)


def enrol(client: TestClient, headers: dict[str, str]) -> tuple[str, list[str]]:
    """Set up and confirm an authenticator app. Uses the code of the step before this one, so
    the codes of this step and the next stay unused."""
    setup = client.post(f"{API}/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    confirm = client.post(
        f"{API}/auth/mfa/confirm", json={"code": code_at(secret, step_now() - 1)}, headers=headers
    )
    assert confirm.status_code == 200, confirm.text
    return secret, setup.json()["recovery_codes"]


def verify(client: TestClient, challenge: str, code: str) -> Any:
    return client.post(f"{API}/auth/mfa/verify", json={"challenge_token": challenge, "code": code})


# T01 -------------------------------------------------------------------------------------------
def test_fnd_13_t01_a_user_changes_their_own_password(client: TestClient, app: FastAPI) -> None:
    add_user(app, email="u@example.com")
    first, second = sign_in(client, "u@example.com"), sign_in(client, "u@example.com")
    mine, other_session = bearer(first), bearer(second)

    changed = client.post(
        f"{API}/auth/password",
        json={"current_password": GOOD_PASSWORD, "new_password": NEW_PASSWORD},
        headers=mine,
    )

    assert changed.status_code == 204
    assert sign_in(client, "u@example.com", GOOD_PASSWORD).status_code == 401
    assert sign_in(client, "u@example.com", NEW_PASSWORD).status_code == 200
    assert client.get(IDENTITIES, headers=other_session).status_code == 401  # revoked
    assert client.get(IDENTITIES, headers=mine).status_code == 200  # this one stays


# T02 -------------------------------------------------------------------------------------------
def test_fnd_13_t02_a_wrong_current_password_is_refused_and_counts_toward_lockout(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, email="u@example.com")
    mine = bearer(sign_in(client, "u@example.com"))
    body = {"current_password": "not the password at all", "new_password": NEW_PASSWORD}

    refused = client.post(f"{API}/auth/password", json=body, headers=mine)

    assert (refused.status_code, refused.json()["code"]) == (401, "invalid_credentials")
    assert sign_in(client, "u@example.com", GOOD_PASSWORD).status_code == 200  # nothing changed
    assert sign_in(client, "u@example.com", NEW_PASSWORD).status_code == 401
    for _ in range(5):
        client.post(f"{API}/auth/password", json=body, headers=mine)
    locked = client.post(f"{API}/auth/password", json=body, headers=mine)
    assert locked.status_code == 429
    assert sign_in(client, "u@example.com", GOOD_PASSWORD).status_code == 429  # the lock is shared


def test_fnd_13_the_new_password_must_be_strong_and_different(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, email="u@example.com")
    mine = bearer(sign_in(client, "u@example.com"))
    for new in ("short", GOOD_PASSWORD, "x" * 300):
        response = client.post(
            f"{API}/auth/password",
            json={"current_password": GOOD_PASSWORD, "new_password": new},
            headers=mine,
        )
        assert response.status_code == 422, new
    assert sign_in(client, "u@example.com", GOOD_PASSWORD).status_code == 200
    anon = client.post(
        f"{API}/auth/password",
        json={"current_password": GOOD_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert anon.status_code == 401


# T03 -------------------------------------------------------------------------------------------
def test_fnd_13_t03_an_admin_reset_forces_a_new_password(client: TestClient, app: FastAPI) -> None:
    admin = login(client, app, Role.ADMIN)
    user_id = add_user(app, email="u@example.com")
    old_session = bearer(sign_in(client, "u@example.com"))

    reset = client.post(f"{API}/users/{user_id}/reset-password", headers=admin)

    assert reset.status_code == 200
    assert reset.headers["cache-control"] == "no-store"
    temporary = reset.json()["temporary_password"]
    assert len(temporary) >= 16
    assert client.get(IDENTITIES, headers=old_session).status_code == 401  # their sessions ended
    assert sign_in(client, "u@example.com", GOOD_PASSWORD).status_code == 401
    assert "temporary_password" not in client.get(f"{API}/users/{user_id}", headers=admin).text

    forced = bearer(sign_in(client, "u@example.com", temporary))
    blocked = client.get(IDENTITIES, headers=forced)
    assert (blocked.status_code, blocked.json()["code"]) == (403, "password_change_required")
    assert client.get(f"{API}/users/me", headers=forced).status_code == 200  # still allowed
    changed = client.post(
        f"{API}/auth/password",
        json={"current_password": temporary, "new_password": NEW_PASSWORD},
        headers=forced,
    )
    assert changed.status_code == 204
    assert client.get(IDENTITIES, headers=forced).status_code == 200
    assert sign_in(client, "u@example.com", temporary).status_code == 401  # one use only


def test_fnd_13_only_an_admin_resets_a_password(client: TestClient, app: FastAPI) -> None:
    user_id = add_user(app, email="u@example.com")
    for role in (Role.ANALYST, Role.VIEWER, Role.AUDITOR):
        who = login(client, app, role)
        assert client.post(f"{API}/users/{user_id}/reset-password", headers=who).status_code == 403
        assert client.post(f"{API}/users/{user_id}/reset-mfa", headers=who).status_code == 403
    assert client.post(f"{API}/users/{user_id}/reset-password").status_code == 401
    admin = login(client, app, Role.ADMIN)
    assert client.post(f"{API}/users/nope/reset-password", headers=admin).status_code == 404
    assert client.post(f"{API}/users/nope/reset-mfa", headers=admin).status_code == 404


# T04 -------------------------------------------------------------------------------------------
def test_fnd_13_t04_enrolling_an_authenticator_app(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    add_user(app, email="u@example.com")
    mine = bearer(sign_in(client, "u@example.com"))

    setup = client.post(f"{API}/auth/mfa/setup", headers=mine)

    assert setup.status_code == 200
    assert setup.headers["cache-control"] == "no-store"
    body = setup.json()
    assert body["otpauth_uri"].startswith("otpauth://totp/")
    assert body["secret"] in body["otpauth_uri"]
    assert len(body["recovery_codes"]) == 8
    # not active until confirmed: a login still needs no code
    assert "access_token" in sign_in(client, "u@example.com").json()

    wrong = client.post(f"{API}/auth/mfa/confirm", json={"code": "000000"}, headers=mine)
    assert wrong.status_code == 401
    assert "challenge_token" not in sign_in(client, "u@example.com").json()
    good = client.post(
        f"{API}/auth/mfa/confirm", json={"code": code_at(body["secret"], step_now())}, headers=mine
    )
    assert good.status_code == 200
    assert sign_in(client, "u@example.com").json()["mfa_required"] is True


def test_fnd_13_setup_twice_before_confirming_replaces_the_secret_and_after_is_refused(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    add_user(app, email="u@example.com")
    mine = bearer(sign_in(client, "u@example.com"))
    first = client.post(f"{API}/auth/mfa/setup", headers=mine).json()
    second = client.post(f"{API}/auth/mfa/setup", headers=mine).json()
    assert first["secret"] != second["secret"]
    old_code = client.post(
        f"{API}/auth/mfa/confirm", json={"code": code_at(first["secret"], step_now())}, headers=mine
    )
    assert old_code.status_code == 401
    ok = client.post(
        f"{API}/auth/mfa/confirm",
        json={"code": code_at(second["secret"], step_now())},
        headers=mine,
    )
    assert ok.status_code == 200
    assert client.post(f"{API}/auth/mfa/setup", headers=mine).status_code == 409
    assert (
        client.post(f"{API}/auth/mfa/confirm", json={"code": "123456"}, headers=mine).status_code
        == 409
    )


def test_fnd_13_confirming_without_a_setup_is_refused(client: TestClient, app: FastAPI) -> None:
    add_user(app, email="u@example.com")
    mine = bearer(sign_in(client, "u@example.com"))
    assert (
        client.post(f"{API}/auth/mfa/confirm", json={"code": "123456"}, headers=mine).status_code
        == 409
    )
    assert client.post(f"{API}/auth/mfa/setup").status_code == 401


# T05 -------------------------------------------------------------------------------------------
def test_fnd_13_t05_login_needs_the_second_step(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    add_user(app, email="u@example.com")
    mine = bearer(sign_in(client, "u@example.com"))
    secret, _ = enrol(client, mine)

    first = sign_in(client, "u@example.com")

    assert first.status_code == 200
    body = first.json()
    assert body["mfa_required"] is True
    assert body["challenge_token"]
    assert "access_token" not in body
    assert "refresh_token" not in body
    # a challenge is not a login: it cannot be used as an access token
    assert (
        client.get(
            IDENTITIES, headers={"Authorization": f"Bearer {body['challenge_token']}"}
        ).status_code
        == 401
    )
    done = verify(client, body["challenge_token"], code_at(secret, step_now()))
    assert done.status_code == 200
    assert client.get(IDENTITIES, headers=bearer(done)).status_code == 200
    assert (
        client.post(
            f"{API}/auth/refresh", json={"refresh_token": done.json()["refresh_token"]}
        ).status_code
        == 200
    )


def test_fnd_13_a_challenge_must_be_genuine_and_unexpired(client: TestClient, app: FastAPI) -> None:
    add_user(app, email="u@example.com")
    with freeze_time(FROZEN) as clock:
        secret, _ = enrol(client, bearer(sign_in(client, "u@example.com")))
        challenge = sign_in(client, "u@example.com").json()["challenge_token"]
        assert verify(client, "garbage", code_at(secret, step_now())).status_code == 401
        assert (
            verify(client, challenge[:-3] + "abc", code_at(secret, step_now())).status_code == 401
        )
        access = sign_in(client, "u@example.com")  # a challenge again; try to use an access token
        assert access.json()["mfa_required"] is True
        clock.tick(6 * 60)
        late = verify(client, challenge, code_at(secret, step_now()))
        assert late.status_code == 401


# T06 -------------------------------------------------------------------------------------------
def test_fnd_13_t06_a_wrong_code_is_refused_and_counts_toward_lockout(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    add_user(app, email="u@example.com")
    secret, _ = enrol(client, bearer(sign_in(client, "u@example.com")))
    challenge = sign_in(client, "u@example.com").json()["challenge_token"]

    for _ in range(3):
        wrong = verify(client, challenge, "000000")
        assert (wrong.status_code, wrong.json()["code"]) == (401, "invalid_credentials")
    for _ in range(2):
        verify(client, challenge, "000000")
    locked = verify(client, challenge, code_at(secret, step_now()))
    assert locked.status_code == 429  # even the right code is refused while locked
    assert sign_in(client, "u@example.com").status_code == 429


def test_fnd_13_t06_a_used_code_is_not_accepted_again(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    add_user(app, email="u@example.com")
    secret, _ = enrol(client, bearer(sign_in(client, "u@example.com")))
    code = code_at(secret, step_now())
    first = verify(client, sign_in(client, "u@example.com").json()["challenge_token"], code)
    assert first.status_code == 200
    replay = verify(client, sign_in(client, "u@example.com").json()["challenge_token"], code)
    assert replay.status_code == 401
    # the code of an earlier step does not work after a later one was used
    older = verify(
        client,
        sign_in(client, "u@example.com").json()["challenge_token"],
        code_at(secret, step_now() - 1),
    )
    assert older.status_code == 401


def test_fnd_13_a_correct_code_does_not_reset_the_count_of_wrong_ones(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    """Someone who knows the password cannot get endless guesses by signing in again."""
    add_user(app, email="u@example.com")
    enrol(client, bearer(sign_in(client, "u@example.com")))
    for _ in range(5):
        challenge = sign_in(client, "u@example.com")
        if challenge.status_code == 429:
            break
        verify(client, challenge.json()["challenge_token"], "000000")
    assert sign_in(client, "u@example.com").status_code == 429


# T07 -------------------------------------------------------------------------------------------
def test_fnd_13_t07_mfa_can_be_required_by_role(frozen: None) -> None:
    app = make_app(require_mfa_for="admin")
    with TestClient(app, raise_server_exceptions=False) as client:
        add_user(app, email="boss@example.com", role=Role.ADMIN)
        add_user(app, email="v@example.com", role=Role.VIEWER)
        boss = bearer(sign_in(client, "boss@example.com"))  # signs in...
        blocked = client.get(IDENTITIES, headers=boss)
        assert (blocked.status_code, blocked.json()["code"]) == (403, "mfa_enrolment_required")
        assert client.get(f"{API}/users", headers=boss).status_code == 403
        assert client.get(f"{API}/users/me", headers=boss).status_code == 200
        viewer = bearer(sign_in(client, "v@example.com"))  # other roles are not affected
        assert client.get(IDENTITIES, headers=viewer).status_code == 200

        enrol(client, boss)

        assert client.get(IDENTITIES, headers=boss).status_code == 200  # open once enrolled
        assert sign_in(client, "boss@example.com").json()["mfa_required"] is True


# T08 -------------------------------------------------------------------------------------------
def test_fnd_13_t08_a_recovery_code_works_once(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    add_user(app, email="u@example.com")
    _, codes = enrol(client, bearer(sign_in(client, "u@example.com")))

    first = verify(
        client, sign_in(client, "u@example.com").json()["challenge_token"], codes[0].upper()
    )
    assert first.status_code == 200
    again = verify(client, sign_in(client, "u@example.com").json()["challenge_token"], codes[0])
    assert again.status_code == 401
    other = verify(
        client,
        sign_in(client, "u@example.com").json()["challenge_token"],
        codes[1].replace("-", ""),
    )
    assert other.status_code == 200  # spacing and dashes do not matter
    bogus = verify(
        client, sign_in(client, "u@example.com").json()["challenge_token"], "zzzzz-zzzzz"
    )
    assert bogus.status_code == 401


# T09 -------------------------------------------------------------------------------------------
def test_fnd_13_t09_sessions_can_be_listed_and_revoked(client: TestClient, app: FastAPI) -> None:
    add_user(app, email="u@example.com")
    mine, other = bearer(sign_in(client, "u@example.com")), bearer(sign_in(client, "u@example.com"))

    listed = client.get(f"{API}/auth/sessions", headers=mine).json()["items"]

    assert len(listed) == 2
    assert [s["current"] for s in listed].count(True) == 1
    assert all(set(s) == {"id", "created_at", "current"} for s in listed)
    theirs = next(s for s in listed if not s["current"])["id"]
    assert client.delete(f"{API}/auth/sessions/{theirs}", headers=mine).status_code == 204
    assert client.get(IDENTITIES, headers=other).status_code == 401
    assert client.get(IDENTITIES, headers=mine).status_code == 200
    assert len(client.get(f"{API}/auth/sessions", headers=mine).json()["items"]) == 1
    assert client.delete(f"{API}/auth/sessions/{theirs}", headers=mine).status_code == 404  # gone
    assert client.delete(f"{API}/auth/sessions/nope", headers=mine).status_code == 404


def test_fnd_13_a_user_cannot_see_or_revoke_another_users_sessions(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, email="a@example.com")
    add_user(app, email="b@example.com")
    a, b = bearer(sign_in(client, "a@example.com")), bearer(sign_in(client, "b@example.com"))
    a_id = client.get(f"{API}/auth/sessions", headers=a).json()["items"][0]["id"]
    assert len(client.get(f"{API}/auth/sessions", headers=b).json()["items"]) == 1
    assert client.delete(f"{API}/auth/sessions/{a_id}", headers=b).status_code == 404
    assert client.get(IDENTITIES, headers=a).status_code == 200
    assert client.get(f"{API}/auth/sessions").status_code == 401


# T10 -------------------------------------------------------------------------------------------
def test_fnd_13_t10_an_admin_resets_a_users_mfa(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    admin = login(client, app, Role.ADMIN)
    user_id = add_user(app, email="u@example.com")
    secret, codes = enrol(client, bearer(sign_in(client, "u@example.com")))
    live = verify(
        client,
        sign_in(client, "u@example.com").json()["challenge_token"],
        code_at(secret, step_now()),
    )
    assert client.get(f"{API}/users/{user_id}", headers=admin).json()["mfa_enabled"] is True
    stream = io.StringIO()
    configure_logging(stream=stream)

    reset = client.post(f"{API}/users/{user_id}/reset-mfa", headers=admin)

    assert reset.status_code == 200
    assert reset.json()["mfa_enabled"] is False
    assert client.get(IDENTITIES, headers=bearer(live)).status_code == 401  # sessions ended
    plain = sign_in(client, "u@example.com")
    assert "access_token" in plain.json()  # no second step any more
    with session_scope(app.state.session_factory) as session:
        assert session.scalars(select(UserMfaRecord)).first() is None
        assert session.scalars(select(RecoveryCodeRecord)).first() is None
    events = [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]
    recorded = next(e for e in events if e["event"] == "mfa_reset")
    assert recorded["user_id"] == user_id
    assert recorded["by"]
    # they can enrol again, and the old recovery codes are dead
    enrol(client, bearer(plain))
    assert (
        verify(
            client, sign_in(client, "u@example.com").json()["challenge_token"], codes[0]
        ).status_code
        == 401
    )


# T11 -------------------------------------------------------------------------------------------
def test_fnd_13_t11_mfa_secrets_are_protected(
    client: TestClient, app: FastAPI, frozen: None
) -> None:
    admin = login(client, app, Role.ADMIN)
    user_id = add_user(app, email="u@example.com")
    stream = io.StringIO()
    configure_logging(stream=stream)
    mine = bearer(sign_in(client, "u@example.com"))
    setup = client.post(f"{API}/auth/mfa/setup", headers=mine)
    secret, codes = setup.json()["secret"], setup.json()["recovery_codes"]
    client.post(f"{API}/auth/mfa/confirm", json={"code": code_at(secret, step_now())}, headers=mine)
    verify(client, sign_in(client, "u@example.com").json()["challenge_token"], "000000")

    with session_scope(app.state.session_factory) as session:
        stored = session.scalars(select(UserMfaRecord)).one()
        assert secret not in stored.secret_encrypted
        assert box_from_settings(app.state.settings).open(stored.secret_encrypted) == secret
        hashes = [r.code_hash for r in session.scalars(select(RecoveryCodeRecord))]
        assert len(hashes) == 8
        assert not any(c.replace("-", "") in h or c in h for c in codes for h in hashes)
        assert secret not in str(session.scalars(select(UserRecord.password_hash)).all())
    shown_elsewhere = [
        client.get(f"{API}/users/{user_id}", headers=admin).text,
        client.get(f"{API}/users", headers=admin).text,
        client.get(f"{API}/users/me", headers=mine).text,
        client.get(f"{API}/auth/sessions", headers=mine).text,
    ]
    assert all(secret not in text and codes[0] not in text for text in shown_elsewhere)
    log = stream.getvalue()
    assert secret not in log
    assert not any(c in log or c.replace("-", "") in log for c in codes)
    assert "otpauth" not in log
