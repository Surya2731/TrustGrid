"""FND-17: an enterprise administrator runs their own organization, and nothing outside it.
FND-18: separate sign-in portals for the platform team, enterprises and customers.
FND-19: a platform administrator onboards an enterprise and sees every organization at once."""

import time
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.auth.permissions import ROLE_PERMISSIONS, Permission
from trustgrid.auth.totp import code_at, step_of
from trustgrid.schemas.user import Role

API = "/api/v1"
USERS = f"{API}/users"
ORGS = f"{API}/organizations"
NEW_PASSWORD = "a brand new long passphrase"  # noqa: S105


def sign_in(client: TestClient, email: str, portal: str | None = None, **more: Any) -> Any:
    body = {"email": email, "password": GOOD_PASSWORD, **more}
    if portal:
        body["portal"] = portal
    return client.post(f"{API}/auth/login", json=body)


def login(
    client: TestClient, app: FastAPI, role: Role, name: str, org: str | None = None
) -> dict[str, str]:
    add_user(app, email=f"{name}@example.com", role=role, organization_id=org)
    token = sign_in(client, f"{name}@example.com").json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ADMIN, "admin")


@pytest.fixture
def orgs(client: TestClient, admin: dict[str, str]) -> dict[str, str]:
    return {
        n: client.post(ORGS, json={"name": n}, headers=admin).json()["id"] for n in ("Acme", "Beta")
    }


@pytest.fixture
def boss(client: TestClient, app: FastAPI, orgs: dict[str, str]) -> dict[str, str]:
    """The enterprise administrator of Acme."""
    return login(client, app, Role.ENTERPRISE, "boss", orgs["Acme"])


def new_user(
    client: TestClient, headers: dict[str, str], email: str, role: str, **more: Any
) -> Any:
    body = {"email": email, "role": role, "password": NEW_PASSWORD, **more}
    return client.post(USERS, json=body, headers=headers)


# FND-17 ----------------------------------------------------------------------------------------
def test_fnd_17_t01_the_enterprise_role_has_no_platform_permission() -> None:
    held = ROLE_PERMISSIONS[Role.ENTERPRISE]
    assert {Permission.USERS_MANAGE, Permission.IMPORTS_WRITE, Permission.TIMELINE_READ} <= held
    for platform_only in (
        Permission.ORGANIZATIONS_READ,
        Permission.ORGANIZATIONS_MANAGE,
        Permission.RULES_MANAGE,  # rules are the whole installation's
        Permission.DATASETS_PURGE,
        Permission.AUDIT_READ,
    ):
        assert platform_only not in held


def test_fnd_17_t02_an_enterprise_admin_sees_only_their_organizations_users(
    client: TestClient, app: FastAPI, orgs: dict[str, str], boss: dict[str, str]
) -> None:
    add_user(app, "mine@example.com", role=Role.CUSTOMER, organization_id=orgs["Acme"])
    other = add_user(app, "theirs@example.com", role=Role.CUSTOMER, organization_id=orgs["Beta"])

    listed = client.get(USERS, headers=boss).json()
    assert {u["email"] for u in listed["items"]} == {"boss@example.com", "mine@example.com"}
    assert listed["total"] == 2
    # asking for another organization changes nothing, by query or by header
    asked = client.get(USERS, headers=boss, params={"organization_id": orgs["Beta"]})
    assert asked.json()["total"] == 2
    sneaky = {**boss, "X-Organization": orgs["Beta"]}
    assert client.get(USERS, headers=sneaky).json()["total"] == 2

    missing = client.get(f"{USERS}/no-such-user", headers=boss)
    assert (
        client.get(f"{USERS}/{other}", headers=boss).json()["message"]
        == (missing.json()["message"])
    )
    for response in (
        client.get(f"{USERS}/{other}", headers=boss),
        client.patch(f"{USERS}/{other}", json={"active": False}, headers=boss),
        client.post(f"{USERS}/{other}/reset-password", headers=boss),
        client.post(f"{USERS}/{other}/reset-mfa", headers=boss),
    ):
        assert response.status_code == 404
    assert sign_in(client, "theirs@example.com").status_code == 200  # untouched


def test_fnd_17_t03_new_users_land_in_the_enterprise_admins_organization(
    client: TestClient, orgs: dict[str, str], boss: dict[str, str]
) -> None:
    created = new_user(client, boss, "c@example.com", "customer")
    assert created.status_code == 201, created.text
    assert created.json()["organization_id"] == orgs["Acme"]
    second = new_user(client, boss, "b2@example.com", "enterprise", organization_id=orgs["Acme"])
    assert second.status_code == 201
    elsewhere = new_user(client, boss, "x@example.com", "customer", organization_id=orgs["Beta"])
    assert elsewhere.status_code == 422


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer", "auditor"])
def test_fnd_17_t04_an_enterprise_admin_can_never_make_platform_staff(
    client: TestClient, boss: dict[str, str], role: str
) -> None:
    assert new_user(client, boss, "x@example.com", role).status_code == 422
    made = new_user(client, boss, "c@example.com", "customer").json()["id"]
    changed = client.patch(f"{USERS}/{made}", json={"role": role}, headers=boss)
    assert changed.status_code == 422
    assert client.get(f"{USERS}/{made}", headers=boss).json()["role"] == "customer"


def test_fnd_17_t05_a_user_cannot_be_moved_to_another_organization(
    client: TestClient, orgs: dict[str, str], boss: dict[str, str]
) -> None:
    made = new_user(client, boss, "c@example.com", "customer").json()["id"]
    moved = client.patch(f"{USERS}/{made}", json={"organization_id": orgs["Beta"]}, headers=boss)
    assert moved.status_code == 422
    assert (
        client.patch(f"{USERS}/{made}", json={"role": "enterprise"}, headers=boss).json()[
            "organization_id"
        ]
        == orgs["Acme"]
    )


def test_fnd_17_t06_an_enterprise_admin_cannot_lock_themselves_out(
    client: TestClient, boss: dict[str, str]
) -> None:
    me = client.get(f"{USERS}/me", headers=boss).json()["id"]
    for change in ({"active": False}, {"role": "customer"}):
        assert client.patch(f"{USERS}/{me}", json=change, headers=boss).status_code == 409
    for reset in ("reset-password", "reset-mfa"):  # the account page asks for proof; this does not
        assert client.post(f"{USERS}/{me}/{reset}", headers=boss).status_code == 409


def test_fnd_17_t07_data_is_limited_to_the_organization_whatever_the_header_says(
    client: TestClient, admin: dict[str, str], orgs: dict[str, str], boss: dict[str, str]
) -> None:
    csv = "source,external_id,name\naws,{0},{0}\n"
    text = {"Content-Type": "text/csv"}
    kind = {"import_type": "identities"}
    client.post(
        f"{API}/imports",
        params=kind,
        content=csv.format("beta-user"),
        headers={**admin, **text, "X-Organization": orgs["Beta"]},
    )
    done = client.post(  # names Beta, and still writes into Acme
        f"{API}/imports",
        params=kind,
        content=csv.format("acme-user"),
        headers={**boss, **text, "X-Organization": orgs["Beta"]},
    )
    assert done.status_code == 202, done.text
    names = [i["name"] for i in client.get(f"{API}/identities", headers=boss).json()["items"]]
    assert names == ["acme-user"]
    beta = {**admin, "X-Organization": orgs["Beta"]}
    names = [i["name"] for i in client.get(f"{API}/identities", headers=beta).json()["items"]]
    assert names == ["beta-user"]


def test_fnd_17_t08_an_enterprise_account_needs_an_organization_that_is_active(
    client: TestClient, admin: dict[str, str], orgs: dict[str, str], boss: dict[str, str]
) -> None:
    assert new_user(client, admin, "x@example.com", "enterprise").status_code == 422
    client.patch(f"{ORGS}/{orgs['Acme']}", json={"active": False}, headers=admin)
    assert client.get(f"{API}/identities", headers=boss).status_code == 403
    assert client.get(USERS, headers=boss).status_code == 403


# FND-18 ----------------------------------------------------------------------------------------
PORTAL_OF = {
    Role.ADMIN: "admin",
    Role.ANALYST: "admin",
    Role.VIEWER: "admin",
    Role.AUDITOR: "admin",
    Role.ENTERPRISE: "enterprise",
    Role.CUSTOMER: "customer",
}


@pytest.mark.parametrize("role", list(Role))
def test_fnd_18_t01_each_account_signs_in_at_its_own_portal_only(
    client: TestClient, app: FastAPI, orgs: dict[str, str], role: Role
) -> None:
    org = orgs["Acme"] if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
    add_user(app, "who@example.com", role=role, organization_id=org)
    for portal in ("admin", "enterprise", "customer"):
        response = sign_in(client, "who@example.com", portal)
        if portal == PORTAL_OF[role]:
            assert response.status_code == 200
            assert response.json()["access_token"]
        else:
            assert response.status_code == 403
            error = response.json()
            assert error["code"] == "wrong_portal"
            assert error["details"] == {"portal": PORTAL_OF[role]}
            assert "set-cookie" not in response.headers
    assert sign_in(client, "who@example.com").status_code == 200  # the shared door takes everyone


def test_fnd_18_t02_the_portal_is_named_only_to_someone_who_knows_the_password(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, "staff@example.com", role=Role.ANALYST)
    wrong = sign_in(client, "staff@example.com", "customer", password="not the password")
    unknown = sign_in(client, "nobody@example.com", "customer")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["message"] == unknown.json()["message"]


def test_fnd_18_t03_a_wrong_portal_does_not_refill_the_code_guesses_of_an_mfa_account(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, "staff@example.com", role=Role.ANALYST)
    mine = {
        "Authorization": f"Bearer {sign_in(client, 'staff@example.com').json()['access_token']}"
    }
    secret = client.post(f"{API}/auth/mfa/setup", headers=mine).json()["secret"]
    client.post(
        f"{API}/auth/mfa/confirm",
        json={"code": code_at(secret, step_of(time.time()))},
        headers=mine,
    )
    results = [sign_in(client, "staff@example.com", "customer").status_code for _ in range(7)]
    assert results[0] == 403
    assert results[-1] == 429


def test_fnd_18_t04_a_portal_that_does_not_exist_is_refused(client: TestClient) -> None:
    assert sign_in(client, "x@example.com", "root").status_code == 422


# FND-19 ----------------------------------------------------------------------------------------
def test_fnd_19_t01_onboarding_makes_the_organization_and_its_first_admin(
    client: TestClient, admin: dict[str, str]
) -> None:
    response = client.post(
        f"{ORGS}/onboard",
        json={"name": "Globex", "admin_email": "Owner@Globex.test"},
        headers=admin,
    )
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["organization"]["name"] == "Globex"
    assert body["admin"]["email"] == "owner@globex.test"
    assert (body["admin"]["role"], body["admin"]["organization_id"]) == (
        "enterprise",
        body["organization"]["id"],
    )
    signed_in = client.post(
        f"{API}/auth/login",
        json={
            "email": "owner@globex.test",
            "password": body["temporary_password"],
            "portal": "enterprise",
        },
    )
    assert signed_in.status_code == 200
    headers = {"Authorization": f"Bearer {signed_in.json()['access_token']}"}
    assert client.get(f"{USERS}/me", headers=headers).json()["restriction"] == "password_change"


def test_fnd_19_t02_a_failed_onboarding_leaves_nothing_behind(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    add_user(app, "taken@example.com", role=Role.VIEWER)
    body = {"name": "Globex", "admin_email": "taken@example.com"}
    assert client.post(f"{ORGS}/onboard", json=body, headers=admin).status_code == 409
    names = [o["name"] for o in client.get(ORGS, headers=admin).json()["items"]]
    assert "Globex" not in names
    bad = {"name": "Globex", "admin_email": "not an address"}
    assert client.post(f"{ORGS}/onboard", json=bad, headers=admin).status_code == 422
    assert len(client.get(ORGS, headers=admin).json()["items"]) == len(names)


def test_fnd_19_t03_the_overview_counts_each_organization(
    client: TestClient, app: FastAPI, admin: dict[str, str], orgs: dict[str, str]
) -> None:
    add_user(app, "b@example.com", role=Role.ENTERPRISE, organization_id=orgs["Acme"])
    add_user(app, "c1@example.com", role=Role.CUSTOMER, organization_id=orgs["Acme"])
    add_user(app, "c2@example.com", role=Role.CUSTOMER, organization_id=orgs["Acme"])
    client.post(
        f"{API}/events/ingest",
        params={"parser": "okta", "source_id": "okta-prod"},
        content='{"published": "2026-12-01T00:00:00Z", "eventType": "a.b", "actor": {"id": "u"}}',
        headers={**admin, "X-Organization": orgs["Acme"], "Content-Type": "application/json"},
    )
    body = client.get(f"{ORGS}/overview", headers=admin).json()
    rows = {row["name"]: row for row in body["items"]}
    acme = rows["Acme"]
    assert (acme["enterprise_users"], acme["customer_users"], acme["events"]) == (1, 2, 1)
    assert acme["last_event_at"].startswith("2026-12-01T00:00:00")
    assert (rows["Beta"]["enterprise_users"], rows["Beta"]["events"]) == (0, 0)
    assert rows["Beta"]["last_event_at"] is None
    assert body["staff_users"] == 1


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.ADMIN])
def test_fnd_19_t04_only_a_platform_administrator_uses_the_console(
    client: TestClient, app: FastAPI, orgs: dict[str, str], role: Role
) -> None:
    org = orgs["Acme"] if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
    headers = login(client, app, role, "someone", org)
    assert client.get(f"{ORGS}/overview", headers=headers).status_code == 403
    body = {"name": "Globex", "admin_email": "o@globex.test"}
    assert client.post(f"{ORGS}/onboard", json=body, headers=headers).status_code == 403


def test_fnd_17_enterprise_admins_need_mfa_in_production() -> None:
    from cryptography.fernet import Fernet

    app = make_app(env="prod", mfa_encryption_key=Fernet.generate_key().decode())
    assert Role.ENTERPRISE in app.state.settings.mfa_required_roles
