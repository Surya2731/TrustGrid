"""UI-01: the refresh token travels in an httpOnly cookie, so the browser never has to store it."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.schemas.user import Role

LOGIN = {"email": "analyst@example.com", "password": GOOD_PASSWORD}
COOKIE = "tg_refresh"


def cookie_header(response) -> str:  # type: ignore[no-untyped-def]
    headers = [v for k, v in response.headers.multi_items() if k == "set-cookie"]
    assert len(headers) == 1, headers
    return headers[0]


def test_ui_01_login_sets_an_httponly_strict_cookie_limited_to_the_auth_paths(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app)
    header = cookie_header(client.post("/api/v1/auth/login", json=LOGIN)).lower()
    assert header.startswith(f"{COOKIE}=")
    assert "httponly" in header
    assert "samesite=strict" in header
    assert "path=/api/v1/auth" in header
    assert "max-age=604800" in header  # the refresh token's seven days
    assert "secure" not in header  # development runs over plain http


def test_ui_01_the_cookie_is_secure_in_production() -> None:
    app = make_app(env="prod", mfa_encryption_key="x" * 43 + "=", jwt_secret="p" * 48)
    add_user(app, role=Role.ANALYST)
    with TestClient(app) as client:
        assert "secure" in cookie_header(client.post("/api/v1/auth/login", json=LOGIN)).lower()


def test_ui_01_refresh_works_from_the_cookie_alone_and_rotates_it(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app)
    first = client.post("/api/v1/auth/login", json=LOGIN)
    before = client.cookies.get(COOKIE)
    assert before
    again = client.post("/api/v1/auth/refresh")  # no body
    assert again.status_code == 200
    assert again.json()["access_token"] != first.json()["access_token"]
    assert client.cookies.get(COOKIE) != before
    assert client.post("/api/v1/auth/refresh").status_code == 200


def test_ui_01_a_body_still_works_for_api_clients(client: TestClient, app: FastAPI) -> None:
    add_user(app)
    token = client.post("/api/v1/auth/login", json=LOGIN).json()["refresh_token"]
    client.cookies.clear()
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": token}).status_code == 200


def test_ui_01_refresh_with_nothing_is_a_401_and_a_bad_cookie_is_cleared(
    client: TestClient,
) -> None:
    assert client.post("/api/v1/auth/refresh").status_code == 401
    client.cookies.set(COOKIE, "not-a-token", path="/api/v1/auth")
    bad = client.post("/api/v1/auth/refresh")
    assert bad.status_code == 401
    assert "max-age=0" in cookie_header(bad).lower()


def test_ui_01_logout_clears_the_cookie(client: TestClient, app: FastAPI) -> None:
    add_user(app)
    token = client.post("/api/v1/auth/login", json=LOGIN).json()["access_token"]
    out = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 204
    assert "max-age=0" in cookie_header(out).lower()
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_ui_01_the_second_login_step_sets_the_cookie_too(client: TestClient, app: FastAPI) -> None:
    from trustgrid.auth.totp import STEP_SECONDS, code_at

    add_user(app)
    token = client.post("/api/v1/auth/login", json=LOGIN).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers).json()
    import time

    now = int(time.time() // STEP_SECONDS)
    client.post(
        "/api/v1/auth/mfa/confirm", headers=headers, json={"code": code_at(setup["secret"], now)}
    )
    client.cookies.clear()
    challenge = client.post("/api/v1/auth/login", json=LOGIN).json()["challenge_token"]
    assert COOKIE not in client.cookies  # no session yet
    done = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge, "code": code_at(setup["secret"], now + 1)},
    )
    assert done.status_code == 200
    assert COOKIE in client.cookies


def test_ui_01_the_cookie_is_not_in_the_documented_response_body_requirement() -> None:
    """The body keeps the refresh token for API clients; browsers use the cookie and ignore it."""
    app = make_app()
    add_user(app)
    with TestClient(app) as client:
        body = client.post("/api/v1/auth/login", json=LOGIN).json()
        assert "refresh_token" in body
