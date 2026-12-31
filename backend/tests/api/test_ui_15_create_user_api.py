"""UI-15: a user created with a temporary password can be made to choose their own."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

API = "/api/v1"
TEMPORARY = "Tmp-Pass-12345-xyz"  # noqa: S105


def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    add_user(app, "boss@example.com", GOOD_PASSWORD, Role.ADMIN)
    token = client.post(
        f"{API}/auth/login", json={"email": "boss@example.com", "password": GOOD_PASSWORD}
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def body(**extra: object) -> dict[str, object]:
    return {"email": "new@example.com", "role": "analyst", "password": TEMPORARY, **extra}


def test_ui_15_a_temporary_password_must_be_replaced_at_first_sign_in(
    client: TestClient, app: FastAPI
) -> None:
    headers = admin(client, app)
    made = client.post(f"{API}/users", json=body(must_change_password=True), headers=headers)
    assert made.status_code == 201
    assert made.json()["must_change_password"] is True
    login = client.post(
        f"{API}/auth/login", json={"email": "new@example.com", "password": TEMPORARY}
    ).json()
    mine = {"Authorization": f"Bearer {login['access_token']}"}
    assert client.get(f"{API}/users/me", headers=mine).json()["restriction"] == "password_change"
    assert client.get(f"{API}/identities", headers=mine).status_code == 403  # nothing else yet


def test_ui_15_without_the_flag_nothing_changes_for_existing_callers(
    client: TestClient, app: FastAPI
) -> None:
    headers = admin(client, app)
    made = client.post(f"{API}/users", json=body(), headers=headers)
    assert made.status_code == 201
    assert made.json()["must_change_password"] is False
