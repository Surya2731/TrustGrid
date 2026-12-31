"""IDN-05: importing roles and reading standing administrators."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from trustgrid.db.models import RoleGrantRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

IMPORTS = "/api/v1/imports"
IDENTITIES = "/api/v1/identities"
HEADER = "source,external_id,role,scope,granted_at,expires_at,last_used"
IDENTITY_CSV = (
    "source,external_id,name,enabled\n"
    "entra,alice,Alice Smith,true\n"
    "entra,bob,Bob Jones,true\n"
    "entra,carol,Carol Diaz,false\n"
    "entra,breakglass1,Emergency One,true\n"
)


def when(**delta: float) -> str:
    return (datetime.now(UTC) + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.VIEWER)


def send(
    client: TestClient,
    headers: dict[str, str],
    body: str,
    import_type: str,
    content_type: str = "text/csv",
    **params: Any,
) -> Any:
    return client.post(
        IMPORTS,
        params={"import_type": import_type, **params},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def roles_csv(*rows: tuple[str, ...], header: str = HEADER) -> str:
    return header + "\n" + "\n".join(",".join(r) for r in rows) + "\n"


def ident(client: TestClient, headers: dict[str, str], external_id: str) -> str:
    items = client.get(IDENTITIES, params={"search": external_id}, headers=headers).json()["items"]
    return str(next(i["id"] for i in items if i["external_id"] == external_id))


def report(client: TestClient, headers: dict[str, str], external_id: str, **params: Any) -> Any:
    url = f"{IDENTITIES}/{ident(client, headers, external_id)}/roles"
    return client.get(url, params=params, headers=headers).json()


@pytest.fixture
def seeded(client: TestClient, analyst: dict[str, str]) -> dict[str, str]:
    assert send(client, analyst, IDENTITY_CSV, "identities").status_code == 202
    return analyst


# Importing ----------------------------------------------------------
def test_idn_05_roles_import_and_a_permanent_admin_is_found(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [
        ("entra", "alice", "Global Administrator", "", when(days=-400), "", ""),
        ("entra", "alice", "Reader", "", "", "", ""),
    ]
    done = send(client, seeded, roles_csv(*rows), "roles").json()
    assert (done["import_type"], done["status"], done["created"], done["failed"]) == (
        "roles",
        "completed",
        2,
        0,
    )
    body = report(client, seeded, "alice")
    assert (body["admin_roles"], body["standing"], body["time_bound"]) == (1, 1, 0)
    assert body["severity"] == "high"
    (finding,) = body["findings"]
    assert finding["role"] == "Global Administrator"
    assert "no expiry" in finding["reason"]
    assert "just-in-time" in finding["recommendation"]
    assert {r["role"]: r["state"] for r in body["roles"]} == {
        "Global Administrator": "standing",
        "Reader": "not_admin",
    }


def test_idn_05_every_expiry_state_is_reported(client: TestClient, seeded: dict[str, str]) -> None:
    rows = [
        ("entra", "bob", "Domain Admins", "", "", when(hours=2), ""),
        ("entra", "bob", "Enterprise Admins", "", "", when(minutes=-5), ""),
        ("entra", "bob", "Schema Admins", "", "", when(days=400), ""),
        ("entra", "bob", "Backup Administrator", "", "", "", ""),
    ]
    send(client, seeded, roles_csv(*rows), "roles")
    body = report(client, seeded, "bob")
    states = {r["role"]: r["state"] for r in body["roles"]}
    assert states == {
        "Domain Admins": "time_bound",
        "Enterprise Admins": "expired",
        "Schema Admins": "standing",
        "Backup Administrator": "standing",
    }
    assert (body["standing"], body["time_bound"], body["expired"]) == (2, 1, 1)
    assert sorted(f["role"] for f in body["findings"]) == ["Backup Administrator", "Schema Admins"]


def test_idn_05_unknown_identities_duplicates_and_repeats(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [
        ("entra", "alice", "Domain Admins", "", "", "", ""),
        ("entra", "alice", "Domain Admins", "", "", "", ""),
        ("entra", "ghost", "Domain Admins", "", "", "", ""),
    ]
    first = send(client, seeded, roles_csv(*rows), "roles").json()
    assert (first["status"], first["created"], first["failed"]) == ("completed_with_errors", 1, 2)
    assert sorted(e["code"] for e in first["errors"]) == ["duplicate_in_file", "unknown_identity"]
    again = send(client, seeded, roles_csv(rows[0]), "roles").json()
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 1)


def test_idn_05_a_later_file_can_end_a_role_or_make_it_permanent(
    client: TestClient, seeded: dict[str, str]
) -> None:
    send(client, seeded, roles_csv(("entra", "alice", "Domain Admins", "", "", "", "")), "roles")
    assert report(client, seeded, "alice")["standing"] == 1
    soon = roles_csv(("entra", "alice", "Domain Admins", "", "", when(hours=3), ""))
    assert send(client, seeded, soon, "roles").json()["updated"] == 1
    assert report(client, seeded, "alice")["standing"] == 0
    # a file without the expiry column leaves the stored expiry alone
    send(client, seeded, "source,external_id,role\nentra,alice,Domain Admins\n", "roles")
    assert report(client, seeded, "alice")["time_bound"] == 1
    # a blank cell clears it: the role is permanent again
    send(client, seeded, roles_csv(("entra", "alice", "Domain Admins", "", "", "", "")), "roles")
    assert report(client, seeded, "alice")["standing"] == 1


def test_idn_05_usage_in_the_reason_and_the_recommendation(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [("entra", "alice", "Domain Admins", "", when(days=-500), "", when(days=-300))]
    send(client, seeded, roles_csv(*rows), "roles")
    (finding,) = report(client, seeded, "alice")["findings"]
    assert "last used 300 days ago" in finding["reason"]
    assert "remove" in finding["recommendation"].lower()


def test_idn_05_only_the_roles_layout_is_accepted(
    client: TestClient, seeded: dict[str, str]
) -> None:
    assert send(client, seeded, "x", "roles", source_format="aws_iam").status_code == 422
    assert send(client, seeded, "x", "roles", source="aws").status_code == 422
    no_role = send(client, seeded, "source,external_id,permission\nentra,alice,x\n", "roles")
    assert no_role.status_code == 422
    assert "role" in no_role.text


def test_idn_05_only_an_analyst_can_import_roles(
    client: TestClient, viewer: dict[str, str]
) -> None:
    assert send(client, viewer, "x", "roles").status_code == 403
    assert client.post(IMPORTS, params={"import_type": "roles"}, content="x").status_code == 401


# The list of standing administrators ----------------------------------------------------------
def load_people(client: TestClient, analyst: dict[str, str]) -> None:
    rows = [
        ("entra", "alice", "Global Administrator", "", when(days=-100), "", ""),
        ("entra", "bob", "Domain Admins", "", when(days=-10), "", ""),
        ("entra", "bob", "Reader", "", "", "", ""),
        ("entra", "carol", "Domain Admins", "", when(days=-10), "", ""),  # disabled
        ("entra", "breakglass1", "Global Administrator", "", "", "", ""),
    ]
    send(client, analyst, roles_csv(*rows), "roles")


def test_idn_05_the_list_has_high_then_low_then_info_and_leaves_out_the_clean(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_people(client, seeded)
    send(client, seeded, roles_csv(("entra", "alice", "Reader", "", "", "", "")), "roles")
    app = client.app
    assert isinstance(app, FastAPI)
    app.state.settings = make_settings(break_glass_accounts="breakglass1")
    body = client.get(f"{IDENTITIES}/standing-admins", headers=viewer).json()
    assert body["total"] == 4
    assert [(i["external_id"], i["severity"], i["break_glass"]) for i in body["items"]] == [
        ("alice", "high", False),
        ("bob", "high", False),
        ("carol", "low", False),
        ("breakglass1", "info", True),
    ]
    first = body["items"][0]
    assert first["findings"][0]["role"] == "Global Administrator"
    assert {"identity_id", "name", "source", "identity_class", "enabled"} <= set(first)


def test_idn_05_a_time_bound_admin_is_not_listed(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    send(
        client,
        seeded,
        roles_csv(("entra", "alice", "Domain Admins", "", "", when(hours=2), "")),
        "roles",
    )
    assert client.get(f"{IDENTITIES}/standing-admins", headers=viewer).json()["total"] == 0


def test_idn_05_the_list_pages_and_filters(
    client: TestClient, seeded: dict[str, str], viewer: dict[str, str]
) -> None:
    load_people(client, seeded)
    url = f"{IDENTITIES}/standing-admins"
    page2 = client.get(url, params={"page": 2, "page_size": 2}, headers=viewer).json()
    assert (page2["total"], len(page2["items"])) == (4, 2)
    assert client.get(url, params={"severity": "low"}, headers=viewer).json()["total"] == 1
    assert client.get(url, params={"source": "nope"}, headers=viewer).json()["total"] == 0
    assert client.get(url, params={"class": "human"}, headers=viewer).json()["total"] >= 1
    assert client.get(url, params={"severity": "bogus"}, headers=viewer).status_code == 422
    assert client.get(url).status_code == 401


def test_idn_05_break_glass_matching_works_on_an_email_in_the_source_attributes() -> None:
    app = make_app(break_glass_accounts="bg@corp.example")
    with TestClient(app) as client:
        analyst = login(client, app, Role.ANALYST)
        ids = "source,external_id,name,UserPrincipalName\nentra,guid-9,Emergency,BG@corp.example\n"
        send(client, analyst, ids, "identities")
        send(
            client,
            analyst,
            roles_csv(("entra", "guid-9", "Global Administrator", "", "", "", "")),
            "roles",
        )
        body = client.get(f"{IDENTITIES}/standing-admins", headers=analyst).json()
        assert [(i["severity"], i["break_glass"]) for i in body["items"]] == [("info", True)]


def test_idn_05_the_settings_change_what_is_standing() -> None:
    app = make_app(timebound_max_days=1, admin_roles="Contributor")
    with TestClient(app) as client:
        analyst = login(client, app, Role.ANALYST)
        send(client, analyst, IDENTITY_CSV, "identities")
        rows = [
            ("entra", "alice", "Domain Admins", "", "", when(days=3), ""),
            ("entra", "bob", "Contributor", "", "", "", ""),
        ]
        send(client, analyst, roles_csv(*rows), "roles")
        body = client.get(f"{IDENTITIES}/standing-admins", headers=analyst).json()
        assert sorted(i["external_id"] for i in body["items"]) == ["alice", "bob"]
        assert report(client, analyst, "alice")["timebound_max_days"] == 1


# Reading one identity ----------------------------------------------------------
def test_idn_05_the_roles_of_an_unknown_identity_are_a_404(
    client: TestClient, viewer: dict[str, str]
) -> None:
    assert client.get(f"{IDENTITIES}/nope/roles", headers=viewer).status_code == 404
    assert client.get(f"{IDENTITIES}/nope/roles").status_code == 401


def test_idn_05_an_identity_with_no_roles_is_clean(
    client: TestClient, seeded: dict[str, str]
) -> None:
    body = report(client, seeded, "bob")
    assert (body["roles"], body["findings"], body["severity"], body["admin_roles"]) == (
        [],
        [],
        None,
        0,
    )


def test_idn_05_the_role_list_filters_by_state_and_pages(
    client: TestClient, seeded: dict[str, str]
) -> None:
    rows = [("entra", "bob", f"Team {n} Admins", "", "", "", "") for n in range(5)]
    rows.append(("entra", "bob", "Reader", "", "", "", ""))
    send(client, seeded, roles_csv(*rows), "roles")
    assert report(client, seeded, "bob", state="not_admin")["roles_total"] == 1
    page = report(client, seeded, "bob", page=2, page_size=4)
    assert (page["roles_total"], len(page["roles"])) == (6, 2)
    url = f"{IDENTITIES}/{ident(client, seeded, 'bob')}/roles"
    assert client.get(url, params={"state": "bogus"}, headers=seeded).status_code == 422


# Settings ----------------------------------------------------------
def test_idn_05_settings_are_cleaned_and_checked() -> None:
    settings = make_settings(
        break_glass_accounts=" BG1 , bg1,, Emergency@Corp.example ",
        admin_roles="Contributor, contributor",
    )
    assert settings.break_glass_accounts == ["bg1", "emergency@corp.example"]
    assert settings.admin_roles == ["contributor"]
    assert make_settings().timebound_max_days == 7
    assert make_settings().break_glass_accounts == []
    with pytest.raises(ValidationError):
        make_settings(timebound_max_days=0)
    with pytest.raises(ValidationError):
        make_settings(break_glass_accounts="x" * 300)


# Removing ----------------------------------------------------------
def test_idn_05_purging_a_dataset_removes_its_roles(
    client: TestClient, app: FastAPI, seeded: dict[str, str]
) -> None:
    send(client, seeded, roles_csv(("entra", "alice", "Domain Admins", "", "", "", "")), "roles")

    def count() -> int:
        with session_scope(app.state.session_factory) as session:
            return session.scalar(select(func.count()).select_from(RoleGrantRecord)) or 0

    assert count() == 1
    admin = login(client, app, Role.ADMIN)
    params = {"kind": "real", "source": "entra", "confirm": "entra"}
    assert client.delete("/api/v1/datasets", params=params, headers=admin).status_code == 200
    assert count() == 0
