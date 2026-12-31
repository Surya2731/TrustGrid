"""FND-12: an admin manages application users through the API."""

import io
import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
USERS = f"{API}/users"
NEW_PASSWORD = "a brand new long passphrase"  # noqa: S105
SECRET_KEYS = {"password", "password_hash", "hash", "token", "secret"}


def sign_in(client: TestClient, email: str, password: str = GOOD_PASSWORD) -> Any:
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def login(client: TestClient, app: FastAPI, role: Role, name: str | None = None) -> dict[str, str]:
    email = f"{name or role.value}@example.com"
    organization = DEFAULT_ORGANIZATION_ID if role is Role.CUSTOMER else None
    add_user(app, email=email, role=role, organization_id=organization)
    token = sign_in(client, email).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ADMIN)


def create(
    client: TestClient, admin: dict[str, str], email: str, role: str = "viewer", **more: Any
) -> Any:
    body = {"email": email, "role": role, "password": NEW_PASSWORD, **more}
    return client.post(USERS, json=body, headers=admin)


def has_secret(value: Any) -> bool:
    if isinstance(value, dict):
        return any(k.lower() in SECRET_KEYS or has_secret(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_secret(v) for v in value)
    return False


# T01 -------------------------------------------------------------------------------------------
def test_fnd_12_t01_an_admin_creates_a_user(client: TestClient, admin: dict[str, str]) -> None:
    response = create(client, admin, "New.Person@Example.com", "analyst")

    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "new.person@example.com"  # stored in lower case
    assert (body["role"], body["active"], body["organization_id"]) == ("analyst", True, None)
    assert body["id"]
    assert not has_secret(body)
    assert NEW_PASSWORD not in response.text
    assert "argon" not in response.text
    # the new user can sign in with the password the admin set
    assert sign_in(client, "new.person@example.com", NEW_PASSWORD).status_code == 200


def test_fnd_12_a_customer_is_created_inside_an_organization(
    client: TestClient, admin: dict[str, str]
) -> None:
    org = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=admin).json()["id"]
    made = create(client, admin, "c@example.com", "customer", organization_id=org)
    assert (made.status_code, made.json()["organization_id"]) == (201, org)
    assert create(client, admin, "c2@example.com", "customer").status_code == 422
    assert (
        create(client, admin, "c3@example.com", "customer", organization_id="nope").status_code
        == 422
    )
    assert create(client, admin, "s@example.com", "viewer", organization_id=org).status_code == 422


# T02 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("role", [Role.ANALYST, Role.VIEWER, Role.AUDITOR, Role.CUSTOMER])
def test_fnd_12_t02_only_an_admin_can_manage_users(
    client: TestClient, app: FastAPI, admin: dict[str, str], role: Role
) -> None:
    other = create(client, admin, "other@example.com").json()["id"]
    who = login(client, app, role)
    calls = [
        ("POST", USERS, {"email": "x@example.com", "role": "viewer", "password": NEW_PASSWORD}),
        ("GET", USERS, None),
        ("GET", f"{USERS}/{other}", None),
        ("PATCH", f"{USERS}/{other}", {"active": False}),
    ]
    for method, url, body in calls:
        assert client.request(method, url, json=body, headers=who).status_code == 403, (method, url)
        assert client.request(method, url, json=body).status_code == 401, (method, url)
    with session_scope(app.state.session_factory) as session:
        assert session.query(UserRecord).filter_by(email="x@example.com").count() == 0
    assert client.get(f"{USERS}/me", headers=who).status_code == 200  # your own profile stays open


# T03 -------------------------------------------------------------------------------------------
def test_fnd_12_t03_a_role_change_takes_effect_at_once(
    client: TestClient, admin: dict[str, str]
) -> None:
    user_id = create(client, admin, "v@example.com", "viewer").json()["id"]
    token = sign_in(client, "v@example.com", NEW_PASSWORD).json()["access_token"]
    theirs = {"Authorization": f"Bearer {token}"}
    classify = f"{API}/identities/classify"
    assert client.post(classify, headers=theirs).status_code == 403

    changed = client.patch(f"{USERS}/{user_id}", json={"role": "analyst"}, headers=admin)

    assert (changed.status_code, changed.json()["role"]) == (200, "analyst")
    assert client.post(classify, headers=theirs).status_code == 200  # same token, no new login


# T04 -------------------------------------------------------------------------------------------
def test_fnd_12_t04_disabling_blocks_the_user_and_ends_their_sessions(
    client: TestClient, admin: dict[str, str]
) -> None:
    user_id = create(client, admin, "d@example.com").json()["id"]
    tokens = sign_in(client, "d@example.com", NEW_PASSWORD).json()
    theirs = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.get(f"{API}/identities", headers=theirs).status_code == 200

    off = client.patch(f"{USERS}/{user_id}", json={"active": False}, headers=admin)

    assert off.json()["active"] is False
    assert client.get(f"{API}/identities", headers=theirs).status_code == 401
    assert sign_in(client, "d@example.com", NEW_PASSWORD).status_code == 401
    refresh = client.post(f"{API}/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refresh.status_code == 401

    on = client.patch(f"{USERS}/{user_id}", json={"active": True}, headers=admin)
    assert on.json()["active"] is True
    assert (
        client.get(f"{API}/identities", headers=theirs).status_code == 401
    )  # old session stays dead
    assert sign_in(client, "d@example.com", NEW_PASSWORD).status_code == 200


def test_fnd_12_re_enabling_clears_a_lockout(client: TestClient, admin: dict[str, str]) -> None:
    user_id = create(client, admin, "l@example.com").json()["id"]
    for _ in range(6):
        sign_in(client, "l@example.com", "wrong password entirely")
    assert sign_in(client, "l@example.com", NEW_PASSWORD).status_code == 429
    assert client.get(f"{USERS}/{user_id}", headers=admin).json()["locked"] is True

    client.patch(f"{USERS}/{user_id}", json={"active": False}, headers=admin)
    client.patch(f"{USERS}/{user_id}", json={"active": True}, headers=admin)

    assert client.get(f"{USERS}/{user_id}", headers=admin).json()["locked"] is False
    assert sign_in(client, "l@example.com", NEW_PASSWORD).status_code == 200


# T05 -------------------------------------------------------------------------------------------
def test_fnd_12_t05_the_last_admin_is_protected(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    me = client.get(f"{USERS}/me", headers=admin).json()["id"]
    for change in (
        {"role": "viewer"},
        {"active": False},
        {"role": "customer", "organization_id": DEFAULT_ORGANIZATION_ID},
    ):
        refused = client.patch(f"{USERS}/{me}", json=change, headers=admin)
        assert refused.status_code == 409, change
        assert refused.json()["code"] == "conflict"
    still = client.get(f"{USERS}/{me}", headers=admin).json()
    assert (still["role"], still["active"]) == ("admin", True)
    assert client.get(f"{API}/identities", headers=admin).status_code == 200  # still signed in


def test_fnd_12_with_two_admins_one_can_be_demoted_but_not_both(
    client: TestClient, admin: dict[str, str]
) -> None:
    me = client.get(f"{USERS}/me", headers=admin).json()["id"]
    second = create(client, admin, "second@example.com", "admin").json()["id"]
    assert (
        client.patch(f"{USERS}/{second}", json={"role": "viewer"}, headers=admin).status_code == 200
    )
    assert client.patch(f"{USERS}/{me}", json={"active": False}, headers=admin).status_code == 409
    # a disabled admin does not count as one
    third = create(client, admin, "third@example.com", "admin").json()["id"]
    assert (
        client.patch(f"{USERS}/{third}", json={"active": False}, headers=admin).status_code == 200
    )
    assert client.patch(f"{USERS}/{me}", json={"role": "viewer"}, headers=admin).status_code == 409


def test_fnd_12_demoting_a_disabled_admin_is_allowed(
    client: TestClient, admin: dict[str, str]
) -> None:
    other = create(client, admin, "o@example.com", "admin").json()["id"]
    client.patch(f"{USERS}/{other}", json={"active": False}, headers=admin)
    assert (
        client.patch(f"{USERS}/{other}", json={"role": "viewer"}, headers=admin).status_code == 200
    )


# T06 -------------------------------------------------------------------------------------------
def test_fnd_12_t06_a_duplicate_email_is_a_conflict(
    client: TestClient, admin: dict[str, str]
) -> None:
    assert create(client, admin, "dup@example.com").status_code == 201
    again = create(client, admin, "DUP@example.COM")
    assert (again.status_code, again.json()["code"]) == (409, "conflict")


def test_fnd_12_t06_weak_or_malformed_input_is_a_422(
    client: TestClient, admin: dict[str, str]
) -> None:
    weak = client.post(
        USERS, json={"email": "w@example.com", "role": "viewer", "password": "short"}, headers=admin
    )
    assert weak.status_code == 422
    assert "short" not in weak.text.replace("at least", "")  # the password is not echoed back
    bad_email = client.post(
        USERS,
        json={"email": "not-an-email", "role": "viewer", "password": NEW_PASSWORD},
        headers=admin,
    )
    assert bad_email.status_code == 422
    for body in (
        {"email": "a@example.com", "role": "root", "password": NEW_PASSWORD},
        {"email": "a@example.com", "role": "viewer"},
        {"email": "a@example.com", "role": "viewer", "password": NEW_PASSWORD, "is_active": False},
        {"email": "a@example.com", "role": "viewer", "password": "x" * 2000},
    ):
        assert client.post(USERS, json=body, headers=admin).status_code == 422, body


def test_fnd_12_a_patch_needs_something_to_change_and_a_known_user(
    client: TestClient, admin: dict[str, str]
) -> None:
    user_id = create(client, admin, "p@example.com").json()["id"]
    assert client.patch(f"{USERS}/{user_id}", json={}, headers=admin).status_code == 422
    assert (
        client.patch(f"{USERS}/{user_id}", json={"role": "root"}, headers=admin).status_code == 422
    )
    assert (
        client.patch(
            f"{USERS}/{user_id}", json={"email": "x@example.com"}, headers=admin
        ).status_code
        == 422
    )
    assert client.patch(f"{USERS}/nope", json={"active": False}, headers=admin).status_code == 404
    assert client.get(f"{USERS}/nope", headers=admin).status_code == 404


def test_fnd_12_moving_between_staff_and_customer_keeps_the_organization_rule(
    client: TestClient, admin: dict[str, str]
) -> None:
    org = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=admin).json()["id"]
    user_id = create(client, admin, "m@example.com", "viewer").json()["id"]
    assert (
        client.patch(f"{USERS}/{user_id}", json={"role": "customer"}, headers=admin).status_code
        == 422
    )
    made = client.patch(
        f"{USERS}/{user_id}", json={"role": "customer", "organization_id": org}, headers=admin
    )
    assert (made.status_code, made.json()["organization_id"]) == (200, org)
    back = client.patch(f"{USERS}/{user_id}", json={"role": "analyst"}, headers=admin)
    assert (back.status_code, back.json()["organization_id"]) == (200, None)


# T07 -------------------------------------------------------------------------------------------
def test_fnd_12_t07_the_list_is_paged_and_filtered(
    client: TestClient, admin: dict[str, str]
) -> None:
    for i in range(30):
        create(client, admin, f"user{i:02d}@example.com", "viewer" if i % 2 == 0 else "analyst")

    everything = client.get(USERS, params={"page_size": 200}, headers=admin).json()
    assert everything["total"] == 31  # 30 plus the admin
    viewers = client.get(
        USERS, params={"role": "viewer", "page": 2, "page_size": 10}, headers=admin
    ).json()
    assert (viewers["total"], viewers["page"], viewers["page_size"]) == (15, 2, 10)
    assert [u["email"] for u in viewers["items"]] == [
        f"user{i:02d}@example.com" for i in (20, 22, 24, 26, 28)
    ]
    assert not has_secret(viewers)
    assert all(u["role"] == "viewer" for u in viewers["items"])
    emails = [u["email"] for u in everything["items"]]
    assert emails == sorted(emails)  # a stable order


def test_fnd_12_the_list_filters_by_active_and_search(
    client: TestClient, admin: dict[str, str]
) -> None:
    off = create(client, admin, "gone@example.com").json()["id"]
    create(client, admin, "here@example.com")
    client.patch(f"{USERS}/{off}", json={"active": False}, headers=admin)
    inactive = client.get(USERS, params={"active": False}, headers=admin).json()
    assert [u["email"] for u in inactive["items"]] == ["gone@example.com"]
    found = client.get(USERS, params={"search": "HER"}, headers=admin).json()
    assert [u["email"] for u in found["items"]] == ["here@example.com"]
    wild = client.get(USERS, params={"search": "%"}, headers=admin).json()
    assert wild["total"] == 0  # wildcards are plain text
    assert client.get(USERS, params={"page_size": 500}, headers=admin).status_code == 422
    assert client.get(USERS, params={"role": "root"}, headers=admin).status_code == 422


def test_fnd_12_a_user_shows_when_they_last_signed_in(
    client: TestClient, admin: dict[str, str]
) -> None:
    user_id = create(client, admin, "s@example.com").json()["id"]
    assert client.get(f"{USERS}/{user_id}", headers=admin).json()["last_login_at"] is None
    sign_in(client, "s@example.com", NEW_PASSWORD)
    assert client.get(f"{USERS}/{user_id}", headers=admin).json()["last_login_at"] is not None


# T08 -------------------------------------------------------------------------------------------
def test_fnd_12_t08_no_secret_or_address_reaches_the_log(
    client: TestClient, admin: dict[str, str]
) -> None:
    stream = io.StringIO()
    configure_logging(stream=stream)
    made = create(client, admin, "private.person@example.com", "viewer")
    user_id = made.json()["id"]
    client.patch(f"{USERS}/{user_id}", json={"role": "analyst"}, headers=admin)
    client.patch(f"{USERS}/{user_id}", json={"active": False}, headers=admin)
    client.post(
        USERS, json={"email": "w@example.com", "role": "viewer", "password": "short"}, headers=admin
    )
    create(client, admin, "private.person@example.com")  # a duplicate

    log = stream.getvalue()
    assert "private.person" not in log
    assert NEW_PASSWORD not in log
    assert "argon2" not in log
    events = [json.loads(line) for line in log.splitlines() if line.strip()]
    names = {e["event"] for e in events}
    assert {"user_created", "user_updated"} <= names
    updated = next(e for e in events if e["event"] == "user_updated" and e.get("role") == "analyst")
    assert updated["user_id"] == user_id
    assert updated["by"]  # who did it
