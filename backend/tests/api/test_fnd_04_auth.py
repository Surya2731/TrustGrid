"""FND-04: login, refresh, logout, lockout and token checks over HTTP."""

import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from argon2 import PasswordHasher
from fastapi import FastAPI
from fastapi.testclient import TestClient
from freezegun import freeze_time

from helpers import GOOD_PASSWORD, TEST_SECRET, add_user, make_app
from trustgrid.auth import service as auth_service
from trustgrid.core.errors import ConflictError
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import UserRecord
from trustgrid.db.session import session_scope

EMAIL = "analyst@example.com"
GENERIC_MESSAGE = "Invalid email or password"


def login(client: TestClient, email: str = EMAIL, password: str = GOOD_PASSWORD) -> Any:
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def logs(app: FastAPI) -> io.StringIO:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)  # replaces the app's own log output
    return stream


def log_events(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


@pytest.fixture
def user_id(app: FastAPI) -> str:
    return add_user(app)


def test_fnd_04_valid_login_returns_short_lived_tokens(client: TestClient, user_id: str) -> None:
    response = login(client)

    body = response.json()
    assert response.status_code == 200
    assert body["token_type"] == "bearer"  # noqa: S105
    assert body["expires_in"] == 15 * 60
    assert body["refresh_token"]
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] <= 15 * 60
    assert claims["sub"] == user_id
    assert response.headers["cache-control"] == "no-store"


def test_fnd_04_wrong_password_is_rejected_with_a_generic_message(
    client: TestClient, user_id: str
) -> None:
    response = login(client, password="not the right password")

    body = response.json()
    assert response.status_code == 401
    assert body["code"] == "invalid_credentials"
    assert body["message"] == GENERIC_MESSAGE
    assert not {"access_token", "refresh_token"} & set(body)


def test_fnd_04_unknown_email_looks_identical_to_a_wrong_password(
    client: TestClient, user_id: str
) -> None:
    wrong_password = login(client, password="not the right password").json()
    unknown_email = login(client, email="nobody@example.com").json()

    assert {k: v for k, v in wrong_password.items() if k != "request_id"} == {
        k: v for k, v in unknown_email.items() if k != "request_id"
    }


def test_fnd_04_unknown_email_still_costs_one_password_check(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    real = auth_service.verify_password
    monkeypatch.setattr(
        auth_service, "verify_password", lambda stored, pw: calls.append(stored) or real(stored, pw)
    )

    login(client, email="nobody@example.com")

    assert len(calls) == 1  # the same work as for a real account, so timing does not leak


def test_fnd_04_lockout_after_five_failures(
    client: TestClient, user_id: str, logs: io.StringIO
) -> None:
    for _ in range(5):
        assert login(client, password="wrong password!!").status_code == 401

    sixth = login(client)  # even the correct password is refused while locked

    body = sixth.json()
    assert sixth.status_code == 429
    assert body["code"] == "account_locked"
    assert int(sixth.headers["retry-after"]) > 0
    events = {line["event"]: line for line in log_events(logs)}
    assert events["account_locked"]["user_id"] == user_id
    assert events["login_blocked"]["user_id"] == user_id


def test_fnd_04_lockout_ends_after_the_lockout_period(client: TestClient, user_id: str) -> None:
    for _ in range(5):
        login(client, password="wrong password!!")

    with freeze_time(datetime.now(UTC) + timedelta(minutes=14)):
        assert login(client).status_code == 429
    with freeze_time(datetime.now(UTC) + timedelta(minutes=16)):
        assert login(client).status_code == 200


def test_fnd_04_successful_login_resets_the_failure_count(client: TestClient, user_id: str) -> None:
    for _ in range(4):
        login(client, password="wrong password!!")
    assert login(client).status_code == 200

    for _ in range(4):
        assert login(client, password="wrong password!!").status_code == 401
    assert login(client).status_code == 200  # 4 + 4 failures, but never 5 in a row


def test_fnd_04_lockout_thresholds_come_from_settings() -> None:
    app = make_app(lockout_threshold=2, lockout_minutes=1)
    add_user(app)
    with TestClient(app) as client:
        login(client, password="wrong password!!")
        login(client, password="wrong password!!")
        assert login(client).status_code == 429


def test_fnd_04_disabled_user_cannot_log_in(client: TestClient, app: FastAPI, user_id: str) -> None:
    with session_scope(app.state.session_factory) as session:
        record = session.get(UserRecord, user_id)
        assert record is not None
        record.is_active = False

    response = login(client)

    assert response.status_code == 401
    assert response.json()["message"] == GENERIC_MESSAGE


def test_fnd_04_disabling_a_user_stops_their_existing_token(
    client: TestClient, app: FastAPI, user_id: str
) -> None:
    token = login(client).json()["access_token"]
    assert client.get("/api/v1/users/me", headers=bearer(token)).status_code == 200

    with session_scope(app.state.session_factory) as session:
        record = session.get(UserRecord, user_id)
        assert record is not None
        record.is_active = False

    assert client.get("/api/v1/users/me", headers=bearer(token)).status_code == 401


def test_fnd_04_expired_token_is_rejected(client: TestClient, user_id: str) -> None:
    token = login(client).json()["access_token"]

    with freeze_time(datetime.now(UTC) + timedelta(minutes=16)):
        response = client.get("/api/v1/users/me", headers=bearer(token))

    assert response.status_code == 401
    assert response.json()["code"] == "unauthorized"


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic abc"},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer x"},
    ],
)
def test_fnd_04_missing_or_malformed_credentials_are_rejected(
    client: TestClient, headers: dict[str, str]
) -> None:
    response = client.get("/api/v1/users/me", headers=headers)

    assert response.status_code == 401
    assert response.json()["code"] == "unauthorized"
    assert response.headers["www-authenticate"] == "Bearer"


def test_fnd_04_token_with_a_forged_signature_is_rejected(client: TestClient, user_id: str) -> None:
    claims = jwt.decode(login(client).json()["access_token"], options={"verify_signature": False})
    forged = jwt.encode(claims, "an-attacker-chosen-secret-0123456789ab", algorithm="HS256")

    assert client.get("/api/v1/users/me", headers=bearer(forged)).status_code == 401


def test_fnd_04_token_for_a_removed_session_is_rejected(client: TestClient, user_id: str) -> None:
    now = datetime.now(UTC)
    orphan = jwt.encode(
        {
            "iss": "trustgrid",
            "sub": user_id,
            "sid": "no-such-session",
            "jti": "j-1",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    assert client.get("/api/v1/users/me", headers=bearer(orphan)).status_code == 401


def test_fnd_04_current_user_endpoint_never_exposes_the_password_hash(
    client: TestClient, user_id: str
) -> None:
    token = login(client).json()["access_token"]

    response = client.get("/api/v1/users/me", headers=bearer(token))

    body = response.json()
    assert body["id"] == user_id
    assert body["email"] == EMAIL
    assert body["role"] == "analyst"
    assert body["organization_id"] is None  # staff belong to no organization
    # The UI needs more than identity (UI-16), but only these fields, and never a secret.
    assert set(body) == {
        "id",
        "email",
        "role",
        "organization_id",
        "organization_name",
        "permissions",
        "mfa_enabled",
        "restriction",
    }
    assert "password" not in response.text.lower()
    assert "hash" not in response.text.lower()


def test_fnd_04_refresh_rotates_tokens(client: TestClient, user_id: str) -> None:
    first = login(client).json()

    second = client.post("/api/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})

    body = second.json()
    assert second.status_code == 200
    assert body["refresh_token"] != first["refresh_token"]
    assert client.get("/api/v1/users/me", headers=bearer(body["access_token"])).status_code == 200
    assert second.headers["cache-control"] == "no-store"


def test_fnd_04_reusing_a_refresh_token_revokes_the_whole_session(
    client: TestClient, user_id: str, logs: io.StringIO
) -> None:
    first = login(client).json()
    second = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": first["refresh_token"]}
    ).json()

    replay = client.post("/api/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})

    assert replay.status_code == 401
    assert client.get("/api/v1/users/me", headers=bearer(second["access_token"])).status_code == 401
    legit = client.post("/api/v1/auth/refresh", json={"refresh_token": second["refresh_token"]})
    assert legit.status_code == 401
    assert any(e["event"] == "refresh_token_reuse_detected" for e in log_events(logs))


def test_fnd_04_unknown_or_expired_refresh_tokens_are_rejected(
    client: TestClient, user_id: str
) -> None:
    issued = login(client).json()["refresh_token"]

    unknown = client.post("/api/v1/auth/refresh", json={"refresh_token": "nope"})
    with freeze_time(datetime.now(UTC) + timedelta(days=8)):
        expired = client.post("/api/v1/auth/refresh", json={"refresh_token": issued})

    assert unknown.status_code == 401
    assert expired.status_code == 401


def test_fnd_04_refresh_is_refused_for_a_disabled_user(
    client: TestClient, app: FastAPI, user_id: str
) -> None:
    issued = login(client).json()["refresh_token"]
    with session_scope(app.state.session_factory) as session:
        record = session.get(UserRecord, user_id)
        assert record is not None
        record.is_active = False

    response = client.post("/api/v1/auth/refresh", json={"refresh_token": issued})

    assert response.status_code == 401


def test_fnd_04_logout_ends_the_session(client: TestClient, user_id: str) -> None:
    tokens = login(client).json()

    out = client.post("/api/v1/auth/logout", headers=bearer(tokens["access_token"]))

    assert out.status_code == 204
    assert out.content == b""
    assert client.get("/api/v1/users/me", headers=bearer(tokens["access_token"])).status_code == 401
    refresh = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refresh.status_code == 401


def test_fnd_04_logout_only_ends_that_session(client: TestClient, user_id: str) -> None:
    laptop = login(client).json()
    phone = login(client).json()

    client.post("/api/v1/auth/logout", headers=bearer(laptop["access_token"]))

    assert client.get("/api/v1/users/me", headers=bearer(phone["access_token"])).status_code == 200


def test_fnd_04_logout_requires_authentication(client: TestClient) -> None:
    assert client.post("/api/v1/auth/logout").status_code == 401


def test_fnd_04_login_input_is_validated(client: TestClient) -> None:
    too_long = client.post("/api/v1/auth/login", json={"email": EMAIL, "password": "x" * 300})
    missing = client.post("/api/v1/auth/login", json={"email": EMAIL})

    assert too_long.status_code == 422
    assert missing.status_code == 422
    assert "x" * 50 not in too_long.text


def test_fnd_04_login_sets_no_cors_for_other_origins(client: TestClient, user_id: str) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": EMAIL, "password": GOOD_PASSWORD},
        headers={"Origin": "https://evil.example"},
    )

    assert "access-control-allow-origin" not in response.headers


def test_fnd_04_stored_passwords_are_argon2_hashes(app: FastAPI, user_id: str) -> None:
    with session_scope(app.state.session_factory) as session:
        record = session.get(UserRecord, user_id)
        assert record is not None
        stored = record.password_hash

    assert stored.startswith("$argon2id$")
    assert GOOD_PASSWORD not in stored


def test_fnd_04_old_hashes_are_upgraded_on_login(
    client: TestClient, app: FastAPI, user_id: str
) -> None:
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(GOOD_PASSWORD)
    with session_scope(app.state.session_factory) as session:
        record = session.get(UserRecord, user_id)
        assert record is not None
        record.password_hash = weak

    assert login(client).status_code == 200

    with session_scope(app.state.session_factory) as session:
        record = session.get(UserRecord, user_id)
        assert record is not None
        assert record.password_hash != weak
        assert "m=8," not in record.password_hash


def test_fnd_04_users_are_created_with_normalized_unique_emails(app: FastAPI) -> None:
    add_user(app, email="  Mixed.Case@Example.COM ")

    with pytest.raises(ConflictError):
        add_user(app, email="mixed.case@example.com")
    with TestClient(app) as client:
        assert login(client, email="MIXED.CASE@example.com").status_code == 200


@pytest.mark.parametrize("email", ["", "no-at-sign", "a@", "@b.com", "two@@x.com", "sp ace@x.com"])
def test_fnd_04_invalid_emails_are_refused(app: FastAPI, email: str) -> None:
    with pytest.raises(ValueError, match="email"):
        add_user(app, email=email)


def test_fnd_04_weak_passwords_are_refused_when_creating_a_user(app: FastAPI) -> None:
    with pytest.raises(ValueError, match="at least 12"):
        add_user(app, password="short")


def test_fnd_04_login_failures_never_log_passwords_or_raw_emails(
    client: TestClient, user_id: str, logs: io.StringIO
) -> None:
    login(client, email="Stranger@Example.com", password="my-secret-guess-1234")
    login(client, password="another-secret-guess")

    text = logs.getvalue()
    assert "my-secret-guess-1234" not in text
    assert "another-secret-guess" not in text
    assert "stranger@example.com" not in text.lower()
    assert any(e["event"] == "login_failed" for e in log_events(logs))


@pytest.mark.parametrize("email", ["not-an-email", "a@@b.com", "no spaces@example.com"])
def test_fnd_04_malformed_email_gets_the_same_generic_answer(
    client: TestClient, user_id: str, email: str
) -> None:
    response = login(client, email=email)

    assert response.status_code == 401
    assert response.json()["message"] == GENERIC_MESSAGE
