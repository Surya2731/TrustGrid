"""UI-16: /users/me tells the app what the user may do, so the menu never guesses."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.auth.permissions import ROLE_PERMISSIONS
from trustgrid.db.models import OrganizationRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

API = "/api/v1"


def me(client: TestClient, email: str) -> dict:  # type: ignore[type-arg]
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
    return client.get(f"{API}/users/me", headers=headers).json()  # type: ignore[no-any-return]


def test_ui_16_every_role_gets_exactly_its_permissions(client: TestClient, app: FastAPI) -> None:
    for role in Role:
        organization = DEFAULT_ORGANIZATION_ID if role in ORGANIZATION_ROLES else None
        add_user(app, f"{role.value}@example.com", GOOD_PASSWORD, role, organization)
        body = me(client, f"{role.value}@example.com")
        assert set(body["permissions"]) == {p.value for p in ROLE_PERMISSIONS[role]}, role
        assert body["permissions"] == sorted(body["permissions"])


def test_ui_16_a_customer_sees_their_organizations_name_and_staff_do_not(
    client: TestClient, app: FastAPI
) -> None:
    with session_scope(app.state.session_factory) as session:
        record = session.get(OrganizationRecord, DEFAULT_ORGANIZATION_ID)
        assert record is not None
        record.name = "Northwind Traders"
    add_user(app, "c@example.com", GOOD_PASSWORD, Role.CUSTOMER, DEFAULT_ORGANIZATION_ID)
    add_user(app, "a@example.com", GOOD_PASSWORD, Role.ANALYST)
    assert me(client, "c@example.com")["organization_name"] == "Northwind Traders"
    assert me(client, "a@example.com")["organization_name"] is None


def test_ui_16_a_user_who_must_finish_something_is_told_what(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, "ok@example.com", GOOD_PASSWORD, Role.ANALYST)
    body = me(client, "ok@example.com")
    assert (body["restriction"], body["mfa_enabled"]) == (None, False)
    admin = add_user(app, "boss@example.com", GOOD_PASSWORD, Role.ADMIN)
    with session_scope(app.state.session_factory) as session:
        from trustgrid.auth.passwords import hash_password
        from trustgrid.db.auth_repository import UserRepository

        UserRepository(session).change_password(
            admin, hash_password(GOOD_PASSWORD), must_change=True
        )
    forced = me(client, "boss@example.com")
    assert forced["restriction"] == "password_change"
    assert forced["permissions"]  # still listed; the app decides what to show while restricted
