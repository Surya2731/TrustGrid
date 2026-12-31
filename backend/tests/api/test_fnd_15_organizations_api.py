"""FND-15: organizations, and the customer who sees only their own."""

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.models import DatasetPurgeRecord, UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
IMPORTS = f"{API}/imports"
IDENTITIES = f"{API}/identities"
ORGS = f"{API}/organizations"
HEADER = "X-Organization"


def login(
    client: TestClient, app: FastAPI, role: Role, name: str | None = None, org: str | None = None
) -> dict[str, str]:
    email = f"{name or role.value}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ADMIN)


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


def make_org(client: TestClient, admin: dict[str, str], name: str) -> str:
    response = client.post(ORGS, json={"name": name}, headers=admin)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def csv_of(*logins: str, source: str = "aws") -> str:
    rows = "".join(f"{source},{who},{who.title()},true\n" for who in logins)
    return "source,external_id,name,enabled\n" + rows


def send(
    client: TestClient,
    headers: dict[str, str],
    body: str,
    import_type: str = "identities",
    org: str | None = None,
) -> Any:
    extra = {HEADER: org} if org else {}
    return client.post(
        IMPORTS,
        params={"import_type": import_type},
        content=body,
        headers={**headers, **extra, "Content-Type": "text/csv"},
    )


@pytest.fixture
def two_orgs(client: TestClient, admin: dict[str, str], analyst: dict[str, str]) -> dict[str, str]:
    """Organization A holds alice and bob, B holds carol. Returns the ids."""
    a, b = make_org(client, admin, "Acme"), make_org(client, admin, "Bravo")
    assert send(client, analyst, csv_of("alice", "bob"), org=a).json()["created"] == 2
    assert send(client, analyst, csv_of("carol"), org=b).json()["created"] == 1
    return {"a": a, "b": b}


def customer_of(client: TestClient, app: FastAPI, org: str, name: str = "cust") -> dict[str, str]:
    return login(client, app, Role.CUSTOMER, name, org)


def names(response: Any) -> list[str]:
    return sorted(item["external_id"] for item in response.json()["items"])


# T01 -------------------------------------------------------------------------------------------
def test_fnd_15_t01_an_admin_creates_and_lists_organizations(
    client: TestClient, admin: dict[str, str], analyst: dict[str, str]
) -> None:
    created = client.post(ORGS, json={"name": "Acme Corp"}, headers=admin)
    assert created.status_code == 201
    assert created.json()["name"] == "Acme Corp"
    assert created.json()["active"] is True
    assert created.json()["identities"] == 0

    listing = client.get(ORGS, headers=analyst)  # staff may list
    assert listing.status_code == 200
    assert sorted(o["name"] for o in listing.json()["items"]) == ["Acme Corp", "Default"]
    assert listing.json()["total"] == 2


def test_fnd_15_t01_only_an_admin_can_create_or_change_an_organization(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    viewer = login(client, app, Role.VIEWER)
    customer = customer_of(client, app, DEFAULT_ORGANIZATION_ID)
    for who in (analyst, viewer, customer):
        assert client.post(ORGS, json={"name": "X"}, headers=who).status_code == 403
        assert (
            client.patch(
                f"{ORGS}/{DEFAULT_ORGANIZATION_ID}", json={"name": "X"}, headers=who
            ).status_code
            == 403
        )
    assert client.get(ORGS, headers=customer).status_code == 403  # a customer cannot list them
    assert client.post(ORGS, json={"name": "X"}).status_code == 401


def test_fnd_15_organization_names_are_unique_and_checked(
    client: TestClient, admin: dict[str, str]
) -> None:
    make_org(client, admin, "Acme")
    assert client.post(ORGS, json={"name": "acme"}, headers=admin).status_code == 409
    assert client.post(ORGS, json={"name": "  "}, headers=admin).status_code == 422
    assert client.post(ORGS, json={"name": "x" * 101}, headers=admin).status_code == 422
    assert client.post(ORGS, json={"name": "Ok", "extra": 1}, headers=admin).status_code == 422


def test_fnd_15_an_organization_can_be_renamed_and_deactivated(
    client: TestClient, admin: dict[str, str]
) -> None:
    org = make_org(client, admin, "Acme")
    renamed = client.patch(f"{ORGS}/{org}", json={"name": "Acme Ltd"}, headers=admin)
    assert (renamed.status_code, renamed.json()["name"]) == (200, "Acme Ltd")
    off = client.patch(f"{ORGS}/{org}", json={"active": False}, headers=admin)
    assert off.json()["active"] is False
    assert client.patch(f"{ORGS}/nope", json={"active": False}, headers=admin).status_code == 404
    assert client.patch(f"{ORGS}/{org}", json={}, headers=admin).status_code == 422
    clash = make_org(client, admin, "Other")
    assert (
        client.patch(f"{ORGS}/{clash}", json={"name": "acme ltd"}, headers=admin).status_code == 409
    )


def test_fnd_15_the_list_counts_identities_per_organization(
    client: TestClient, admin: dict[str, str], two_orgs: dict[str, str]
) -> None:
    items = {o["id"]: o["identities"] for o in client.get(ORGS, headers=admin).json()["items"]}
    assert (items[two_orgs["a"]], items[two_orgs["b"]], items[DEFAULT_ORGANIZATION_ID]) == (2, 1, 0)


# T02 -------------------------------------------------------------------------------------------
def test_fnd_15_t02_a_customer_sees_only_their_own_organization(
    client: TestClient, app: FastAPI, two_orgs: dict[str, str]
) -> None:
    mine = customer_of(client, app, two_orgs["a"])
    response = client.get(IDENTITIES, headers=mine)
    assert (response.json()["total"], names(response)) == (2, ["alice", "bob"])
    other = customer_of(client, app, two_orgs["b"], "cust-b")
    assert names(client.get(IDENTITIES, headers=other)) == ["carol"]
    # filters and search stay inside the organization
    assert client.get(IDENTITIES, params={"search": "carol"}, headers=mine).json()["total"] == 0
    assert client.get(IDENTITIES, params={"source": "aws"}, headers=mine).json()["total"] == 2


def test_fnd_15_a_customer_cannot_choose_another_organization_with_the_header(
    client: TestClient, app: FastAPI, two_orgs: dict[str, str]
) -> None:
    mine = customer_of(client, app, two_orgs["a"])
    response = client.get(IDENTITIES, headers={**mine, HEADER: two_orgs["b"]})
    assert names(response) == ["alice", "bob"]


# T03 -------------------------------------------------------------------------------------------
def test_fnd_15_t03_an_object_of_another_organization_is_a_404_like_a_missing_one(
    client: TestClient, app: FastAPI, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    carol = client.get(IDENTITIES, params={"search": "carol"}, headers=analyst).json()["items"][0][
        "id"
    ]
    mine = customer_of(client, app, two_orgs["a"])
    for suffix in ("", "/permissions", "/roles", "/credentials", "/mfa"):
        foreign = client.get(f"{IDENTITIES}/{carol}{suffix}", headers=mine)
        missing = client.get(
            f"{IDENTITIES}/00000000-0000-0000-0000-00000000dead{suffix}", headers=mine
        )
        assert foreign.status_code == missing.status_code == 404, suffix
        assert foreign.json()["code"] == missing.json()["code"]
        assert foreign.json()["message"] == missing.json()["message"]


# T04 -------------------------------------------------------------------------------------------
SUMMARIES = ("mfa-summary", "permission-summary")
LISTS = ("standing-admins", "overdue-credentials", "mfa-gaps")


def test_fnd_15_t04_summaries_cover_the_customers_organization_only(
    client: TestClient, app: FastAPI, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    mfa = "source,external_id,method\naws,alice,sms\naws,bob,totp\naws,carol,none\n"
    send(
        client,
        analyst,
        mfa.splitlines()[0] + "\naws,alice,sms\naws,bob,totp\n",
        "mfa",
        two_orgs["a"],
    )
    send(client, analyst, "source,external_id,method\naws,carol,none\n", "mfa", two_orgs["b"])
    mine = customer_of(client, app, two_orgs["a"])

    summary = client.get(f"{IDENTITIES}/mfa-summary", headers=mine).json()
    assert (summary["applicable"], summary["known"], summary["without_mfa"]) == (2, 2, 0)
    gaps = client.get(f"{IDENTITIES}/mfa-gaps", headers=mine).json()
    assert [i["external_id"] for i in gaps["items"]] == ["alice"]
    for path in SUMMARIES + LISTS:
        assert client.get(f"{IDENTITIES}/{path}", headers=mine).status_code == 200, path


def test_fnd_15_staff_see_everything_or_one_organization_by_header(
    client: TestClient, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    assert client.get(IDENTITIES, headers=analyst).json()["total"] == 3
    only_b = client.get(IDENTITIES, headers={**analyst, HEADER: two_orgs["b"]})
    assert names(only_b) == ["carol"]
    missing = client.get(IDENTITIES, headers={**analyst, HEADER: "nope"})
    assert missing.status_code == 404
    assert missing.json()["code"] == "not_found"


# T05 -------------------------------------------------------------------------------------------
def test_fnd_15_t05_a_customer_cannot_change_anything(
    client: TestClient, app: FastAPI, two_orgs: dict[str, str]
) -> None:
    mine = customer_of(client, app, two_orgs["a"])
    assert send(client, mine, csv_of("x")).status_code == 403
    assert client.post(f"{IDENTITIES}/classify", headers=mine).status_code == 403
    assert (
        client.delete(f"{API}/datasets?kind=synthetic&confirm=synthetic", headers=mine).status_code
        == 403
    )
    assert client.get(f"{API}/datasets", headers=mine).status_code == 403


def test_fnd_15_a_customer_without_an_active_organization_is_refused(
    client: TestClient, app: FastAPI, admin: dict[str, str], two_orgs: dict[str, str]
) -> None:
    mine = customer_of(client, app, two_orgs["a"])
    assert client.get(IDENTITIES, headers=mine).status_code == 200
    client.patch(f"{ORGS}/{two_orgs['a']}", json={"active": False}, headers=admin)
    assert client.get(IDENTITIES, headers=mine).status_code == 403
    client.patch(f"{ORGS}/{two_orgs['a']}", json={"active": True}, headers=admin)
    assert client.get(IDENTITIES, headers=mine).status_code == 200


# T06 -------------------------------------------------------------------------------------------
def test_fnd_15_t06_imports_go_into_the_named_organization(
    client: TestClient, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    # The same file into A and B makes separate records, and importing it again changes nothing.
    again_a = send(client, analyst, csv_of("alice", "bob"), org=two_orgs["a"]).json()
    assert (again_a["created"], again_a["unchanged"]) == (0, 2)
    into_b = send(client, analyst, csv_of("alice", "bob"), org=two_orgs["b"]).json()
    assert (into_b["created"], into_b["unchanged"]) == (2, 0)
    only_b = client.get(IDENTITIES, headers={**analyst, HEADER: two_orgs["b"]})
    assert names(only_b) == ["alice", "bob", "carol"]
    assert client.get(IDENTITIES, headers=analyst).json()["total"] == 5


def test_fnd_15_with_several_organizations_a_change_must_name_one(
    client: TestClient, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    response = send(client, analyst, csv_of("dave"))
    assert response.status_code == 422
    assert HEADER in response.json()["message"]
    assert send(client, analyst, csv_of("dave"), org="nope").status_code == 404
    assert client.get(IDENTITIES, params={"search": "dave"}, headers=analyst).json()["total"] == 0


def test_fnd_15_with_only_the_default_organization_nothing_needs_naming(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert send(client, analyst, csv_of("dave")).json()["created"] == 1
    assert client.post(f"{IDENTITIES}/classify", headers=analyst).status_code == 200
    by_org = client.get(ORGS, headers=analyst).json()["items"]
    assert [(o["id"], o["identities"]) for o in by_org] == [(DEFAULT_ORGANIZATION_ID, 1)]


def test_fnd_15_an_import_report_belongs_to_its_organization(
    client: TestClient, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    report = send(client, analyst, csv_of("dave"), org=two_orgs["a"]).json()
    url = f"{IMPORTS}/{report['id']}"
    assert client.get(url, headers={**analyst, HEADER: two_orgs["a"]}).status_code == 200
    assert client.get(url, headers={**analyst, HEADER: two_orgs["b"]}).status_code == 404
    assert client.get(url, headers=analyst).status_code == 200  # staff without a choice see all


def test_fnd_15_roles_permissions_credentials_and_mfa_follow_their_identity(
    client: TestClient, app: FastAPI, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    send(
        client,
        analyst,
        "source,external_id,role\naws,alice,Domain Admins\n",
        "roles",
        two_orgs["a"],
    )
    mine = customer_of(client, app, two_orgs["a"])
    alice = client.get(IDENTITIES, params={"search": "alice"}, headers=mine).json()["items"][0][
        "id"
    ]
    assert client.get(f"{IDENTITIES}/{alice}/roles", headers=mine).json()["standing"] == 1
    other = customer_of(client, app, two_orgs["b"], "cust-b")
    assert client.get(f"{IDENTITIES}/{alice}/roles", headers=other).status_code == 404
    admins = client.get(f"{IDENTITIES}/standing-admins", headers=other).json()
    assert admins["total"] == 0


# T07 -------------------------------------------------------------------------------------------
def test_fnd_15_t07_a_purge_touches_only_the_named_organization(
    client: TestClient,
    app: FastAPI,
    admin: dict[str, str],
    analyst: dict[str, str],
    two_orgs: dict[str, str],
) -> None:
    send(client, analyst, csv_of("alice"), org=two_orgs["b"])
    params = {"kind": "real", "source": "aws", "confirm": "aws"}
    nameless = client.delete(f"{API}/datasets", params=params, headers=admin)
    assert nameless.status_code == 422  # never guess which organization to wipe

    purge = client.delete(
        f"{API}/datasets", params=params, headers={**admin, HEADER: two_orgs["a"]}
    )
    assert purge.status_code == 200
    assert purge.json()["identities_deleted"] == 2
    assert names(client.get(IDENTITIES, headers={**admin, HEADER: two_orgs["a"]})) == []
    assert names(client.get(IDENTITIES, headers={**admin, HEADER: two_orgs["b"]})) == [
        "alice",
        "carol",
    ]
    with session_scope(app.state.session_factory) as session:
        record = session.scalars(select(DatasetPurgeRecord)).one()
        assert record.organization_id == two_orgs["a"]


def test_fnd_15_the_dataset_list_follows_the_scope(
    client: TestClient, admin: dict[str, str], two_orgs: dict[str, str]
) -> None:
    everywhere = client.get(f"{API}/datasets", headers=admin).json()["items"]
    assert sum(i["identities"] for i in everywhere) == 3
    scoped = client.get(f"{API}/datasets", headers={**admin, HEADER: two_orgs["b"]}).json()["items"]
    assert sum(i["identities"] for i in scoped) == 1


# Users -----------------------------------------------------------------------------------------
def test_fnd_15_a_customer_needs_an_organization_and_staff_must_not_have_one(
    app: FastAPI, two_orgs: dict[str, str]
) -> None:
    with pytest.raises(ValueError, match="organization"):
        add_user(app, "c1@example.com", role=Role.CUSTOMER)
    with pytest.raises(ValueError, match="organization"):
        add_user(app, "s1@example.com", role=Role.ANALYST, organization_id=two_orgs["a"])
    with pytest.raises(ValueError, match="organization"):
        add_user(app, "c2@example.com", role=Role.CUSTOMER, organization_id="no-such-org")


def test_fnd_15_the_current_user_shows_their_organization(
    client: TestClient, app: FastAPI, analyst: dict[str, str], two_orgs: dict[str, str]
) -> None:
    mine = customer_of(client, app, two_orgs["a"])
    me = client.get(f"{API}/users/me", headers=mine).json()
    assert (me["role"], me["organization_id"]) == ("customer", two_orgs["a"])
    assert client.get(f"{API}/users/me", headers=analyst).json()["organization_id"] is None


def test_fnd_15_a_customer_row_without_an_organization_fails_closed(
    client: TestClient, app: FastAPI, two_orgs: dict[str, str]
) -> None:
    mine = customer_of(client, app, two_orgs["a"])
    with session_scope(app.state.session_factory) as session:
        session.query(UserRecord).filter_by(email="cust@example.com").one().organization_id = None
    assert client.get(IDENTITIES, headers=mine).status_code == 403


def test_fnd_15_the_organization_header_is_allowed_by_cors(client: TestClient) -> None:
    response = client.options(
        IDENTITIES,
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "X-Organization",
        },
    )
    assert "x-organization" in response.headers["access-control-allow-headers"].lower()
