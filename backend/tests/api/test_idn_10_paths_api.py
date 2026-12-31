"""IDN-10: access-link import and the privilege escalation paths through the API."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

API = "/api/v1"
IDENTITIES = f"{API}/identities"
PATHS = f"{IDENTITIES}/escalation-paths"
SUMMARY = f"{IDENTITIES}/escalation-summary"
GRAPH = f"{API}/privilege-graph"
IMPORTS = f"{API}/imports"
NOW = datetime.now(UTC)
EXPIRED = (NOW - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")


def login(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def post(
    client: TestClient, headers: dict[str, str], kind: str, body: str, **params: Any
) -> dict[str, Any]:
    response = client.post(
        IMPORTS,
        params={"import_type": kind, **params},
        content=body,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    result: dict[str, Any] = response.json()
    return result


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


def load_estate(client: TestClient, headers: dict[str, str], **extra: Any) -> None:
    """alice: admin role.  bob: group, role, permission, admin (4 steps).  carol: a permission
    that escalates (2).  dave: groups in a circle, no admin.  erin: no data.  frank: an admin role
    that expired.  svc: a machine with iam:PassRole (2)."""
    post(
        client,
        headers,
        "identities",
        "source,external_id,name,identity_class\n"
        "okta,alice,Alice,human\nokta,bob,Bob,human\nokta,carol,Carol,human\n"
        "okta,dave,Dave,human\nokta,erin,Erin,human\nokta,frank,Frank,human\n"
        "okta,svc,Service,machine\n",
    )
    post(
        client,
        headers,
        "roles",
        "source,external_id,role,expires_at\n"
        "okta,alice,Global Administrator,\n"
        f"okta,frank,Global Administrator,{EXPIRED}\n",
    )
    post(
        client,
        headers,
        "permissions",
        "source,external_id,permission\nokta,carol,iam:AttachUserPolicy\nokta,svc,iam:PassRole\n"
        "okta,erin,s3:GetObject\n",
    )
    post(
        client,
        headers,
        "access_links",
        "kind,from_type,source,from,to\n"
        "member_of,identity,okta,bob,Helpdesk\n"
        "has_role,group,,Helpdesk,Ops\n"
        "grants,role,,Ops,iam:PutRolePolicy\n"
        "member_of,identity,okta,dave,Group A\n"
        "member_of,group,,Group A,Group B\n"
        "member_of,group,,Group B,Group A\n",
        **extra,
    )


def by_name(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {i["name"]: i for i in items}


def identity_id(client: TestClient, headers: dict[str, str], name: str) -> str:
    items = client.get(IDENTITIES, headers=headers, params={"search": name}).json()["items"]
    return str(next(i["id"] for i in items if i["name"] == name))


def path_of(client: TestClient, headers: dict[str, str], name: str) -> dict[str, Any]:
    response = client.get(
        f"{IDENTITIES}/{identity_id(client, headers, name)}/escalation-path", headers=headers
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


# Import -------------------------------------------------------------------------------------
def test_idn_10_links_import_with_a_report_and_again_change_nothing(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, "identities", "source,external_id,name\nokta,bob,Bob\n")
    body = (
        "kind,from_type,source,from,to\n"
        "member_of,identity,okta,bob,Helpdesk\nhas_role,group,,Helpdesk,Ops\n"
    )
    first = post(client, analyst, "access_links", body)
    again = post(client, analyst, "access_links", body)

    assert first["import_type"] == "access_links"
    assert (first["rows_total"], first["created"], first["unchanged"]) == (2, 2, 0)
    assert (again["created"], again["unchanged"]) == (0, 2)


def test_idn_10_bad_link_rows_are_reported_and_the_rest_are_kept(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, "identities", "source,external_id,name\nokta,bob,Bob\n")
    report = post(
        client,
        analyst,
        "access_links",
        "kind,from_type,source,from,to\n"
        "owns,identity,okta,bob,X\n"  # unknown kind
        "member_of,identity,okta,nobody,Helpdesk\n"  # no such identity
        "grants,group,,Helpdesk,iam:PutRolePolicy\n"  # a group does not grant
        "member_of,identity,okta,bob,Helpdesk\n"  # good
        "member_of,identity,okta,bob,Helpdesk\n",  # again
    )

    assert report["status"] == "completed_with_errors"
    assert report["created"] == 1
    assert {e["code"] for e in report["errors"]} == {
        "invalid_value",
        "unknown_identity",
        "duplicate_in_file",
    }


def test_idn_10_links_use_our_own_layout_only_and_need_an_analyst(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    body = "kind,from_type,source,from,to\nhas_role,group,,Helpdesk,Ops\n"
    other = client.post(
        IMPORTS,
        params={"import_type": "access_links", "source_format": "entra_id"},
        content=body,
        headers={**analyst, "Content-Type": "text/csv"},
    )
    viewer = login(client, app, Role.VIEWER)
    denied = client.post(
        IMPORTS,
        params={"import_type": "access_links"},
        content=body,
        headers={**viewer, "Content-Type": "text/csv"},
    )

    assert other.status_code == 422
    assert denied.status_code == 403


# One identity -------------------------------------------------------------------------------
def test_idn_10_t01_an_identity_that_holds_the_admin_role_is_already_admin(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = path_of(client, analyst, "Alice")

    assert body["status"] == "admin"
    assert body["length"] == 1
    assert [n["label"] for n in body["nodes"]] == ["Alice", "Global Administrator"]
    assert [e["kind"] for e in body["edges"]] == ["has_role"]


def test_idn_10_t02_a_multi_hop_path_comes_with_its_edges(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = path_of(client, analyst, "Bob")

    assert body["status"] == "path"
    assert body["length"] == 4
    assert [n["label"] for n in body["nodes"]] == [
        "Bob",
        "Helpdesk",
        "Ops",
        "iam:PutRolePolicy",
        "Administrator access",
    ]
    assert [n["type"] for n in body["nodes"]] == [
        "identity",
        "group",
        "role",
        "permission",
        "admin",
    ]
    assert [e["kind"] for e in body["edges"]] == ["member_of", "has_role", "grants", "escalates"]
    assert body["steps"][0] == "Bob is a member of Helpdesk"
    assert body["steps"][-1] == "iam:PutRolePolicy lets the holder reach Administrator access"


def test_idn_10_a_permission_held_directly_is_two_steps_and_machines_are_included(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)

    assert path_of(client, analyst, "Carol")["length"] == 2
    assert path_of(client, analyst, "Service")["status"] == "path"


def test_idn_10_t03_t04_a_circle_with_no_admin_ends_with_no_path(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = path_of(client, analyst, "Dave")

    assert body["status"] == "none"
    assert body["nodes"] == []
    assert body["depth_limited"] is False


def test_idn_10_an_identity_with_no_roles_permissions_or_groups_is_unknown_not_clear(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    post(client, analyst, "identities", "source,external_id,name\nokta,nobody,Nobody\n")

    assert path_of(client, analyst, "Nobody")["status"] == "unknown"
    assert path_of(client, analyst, "Erin")["status"] == "none"  # has a permission, no way up


def test_idn_10_an_expired_admin_role_is_not_admin(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)

    assert path_of(client, analyst, "Frank")["status"] == "none"


def test_idn_10_a_chain_longer_than_the_limit_says_too_long(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, "identities", "source,external_id,name\nokta,u,U\n")
    rows = ["kind,from_type,source,from,to", "member_of,identity,okta,u,G0"]
    rows += [f"member_of,group,,G{i},G{i + 1}" for i in range(14)]
    rows += ["has_role,group,,G14,Global Administrator"]
    post(client, analyst, "access_links", "\n".join(rows) + "\n")
    body = path_of(client, analyst, "U")

    assert body["status"] == "too_long"
    assert body["depth_limited"] is True
    assert body["max_depth"] == 12


def test_idn_10_an_unknown_identity_is_404_and_signed_out_is_401(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert client.get(f"{IDENTITIES}/nope/escalation-path", headers=analyst).status_code == 404
    assert client.get(f"{IDENTITIES}/x/escalation-path").status_code == 401


# The whole estate ---------------------------------------------------------------------------
def test_idn_10_the_list_has_escalation_paths_shortest_first(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = client.get(PATHS, headers=analyst).json()

    assert [(i["name"], i["length"]) for i in body["items"]] == [
        ("Carol", 2),
        ("Service", 2),
        ("Bob", 4),
    ]
    assert body["total"] == 3
    assert body["items"][2]["via"] == "Helpdesk"  # the first group or role it goes through
    assert body["items"][2]["summary"] == (
        "Bob → Helpdesk → Ops → iam:PutRolePolicy → Administrator access"
    )


def test_idn_10_the_list_can_show_who_is_already_admin_and_be_limited_by_length(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)

    admins = client.get(PATHS, headers=analyst, params={"status": "admin"}).json()
    short = client.get(PATHS, headers=analyst, params={"max_length": 2}).json()

    assert [i["name"] for i in admins["items"]] == ["Alice"]
    assert [i["name"] for i in short["items"]] == ["Carol", "Service"]


def test_idn_10_the_list_and_the_single_report_agree(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    for item in client.get(PATHS, headers=analyst).json()["items"]:
        one = client.get(
            f"{IDENTITIES}/{item['identity_id']}/escalation-path", headers=analyst
        ).json()
        assert one["length"] == item["length"]
        assert " → ".join(n["label"] for n in one["nodes"]) == item["summary"]


def test_idn_10_the_summary_counts_and_says_what_it_rests_on(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = client.get(SUMMARY, headers=analyst).json()

    assert body["identities"] == 7
    assert body["with_path"] == 3
    assert body["already_admin"] == 1
    assert body["no_path"] == 3  # dave, frank and erin
    assert body["unknown"] == 0
    assert body["shortest"] == 2
    assert body["longest"] == 4
    assert body["links_loaded"] is True
    assert body["max_depth"] == 12


def test_idn_10_without_any_group_data_the_summary_says_so(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, "identities", "source,external_id,name\nokta,bob,Bob\n")

    assert client.get(SUMMARY, headers=analyst).json()["links_loaded"] is False


# The graph picture --------------------------------------------------------------------------
def test_idn_10_ui04_the_graph_holds_the_nodes_and_edges_of_the_paths(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = client.get(GRAPH, headers=analyst).json()

    labels = {n["label"] for n in body["nodes"]}
    assert {"Bob", "Helpdesk", "Ops", "iam:PutRolePolicy", "Administrator access"} <= labels
    assert "Dave" not in labels  # no path: not in the picture
    assert body["truncated"] is False
    kinds = {e["kind"] for e in body["edges"]}
    assert {"member_of", "has_role", "grants", "escalates", "has_permission"} <= kinds
    node_keys = {n["key"] for n in body["nodes"]}
    assert all(e["source"] in node_keys and e["target"] in node_keys for e in body["edges"])
    assert any(n["target"] for n in body["nodes"])  # the way out is marked


def test_idn_10_ui04_one_identity_can_be_pictured_alone(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    bob = identity_id(client, analyst, "Bob")
    body = client.get(GRAPH, headers=analyst, params={"identity": bob}).json()

    assert {n["label"] for n in body["nodes"]} == {
        "Bob",
        "Helpdesk",
        "Ops",
        "iam:PutRolePolicy",
        "Administrator access",
    }
    assert len(body["edges"]) == 4


def test_idn_10_ui04_a_large_graph_is_limited_and_says_so(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)
    body = client.get(GRAPH, headers=analyst, params={"max_nodes": 5}).json()

    assert body["truncated"] is True
    assert len(body["nodes"]) <= 5
    assert body["total_nodes"] > len(body["nodes"])
    assert body["shown_paths"] < body["total_paths"]
    node_keys = {n["key"] for n in body["nodes"]}
    assert all(e["source"] in node_keys and e["target"] in node_keys for e in body["edges"])


def test_idn_10_the_graph_is_the_same_every_time(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load_estate(client, analyst)

    assert client.get(GRAPH, headers=analyst).json() == client.get(GRAPH, headers=analyst).json()


# Tenancy and roles --------------------------------------------------------------------------
def test_idn_10_each_organization_has_its_own_groups_even_with_the_same_names(
    client: TestClient, app: FastAPI
) -> None:
    admin = login(client, app, Role.ADMIN)
    orgs = {
        n: client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("A", "B")
    }
    for name, org in orgs.items():
        scope = {**admin, "X-Organization": org}
        post(client, scope, "identities", f"source,external_id,name\nokta,u-{name},User {name}\n")
        post(
            client,
            scope,
            "access_links",
            f"kind,from_type,source,from,to\nmember_of,identity,okta,u-{name},Ops\n",
        )
    # only A's Ops group can reach admin
    post(
        client,
        {**admin, "X-Organization": orgs["A"]},
        "access_links",
        "kind,from_type,source,from,to\nhas_role,group,,Ops,Global Administrator\n",
    )

    a = client.get(PATHS, headers={**admin, "X-Organization": orgs["A"]}).json()["items"]
    b = client.get(PATHS, headers={**admin, "X-Organization": orgs["B"]}).json()["items"]
    everything = client.get(PATHS, headers=admin).json()["items"]
    customer = login(client, app, Role.CUSTOMER, orgs["B"])

    assert [i["name"] for i in a] == ["User A"]  # through the group: Ops holds the admin role
    assert b == []
    assert [i["name"] for i in everything] == ["User A"]  # B's group is not A's group
    assert client.get(PATHS, headers=customer).json()["items"] == []


def test_idn_10_every_reading_role_can_read_and_signed_out_is_401(
    client: TestClient, app: FastAPI
) -> None:
    for url in (PATHS, SUMMARY, GRAPH):
        assert client.get(url).status_code == 401, url
    for role in (Role.VIEWER, Role.ANALYST, Role.AUDITOR, Role.ADMIN):
        headers = login(client, app, role)
        for url in (PATHS, SUMMARY, GRAPH):
            assert client.get(url, headers=headers).status_code == 200, (role, url)


def test_idn_10_the_links_table_is_in_the_migrations(tmp_path: Path) -> None:
    from sqlalchemy import create_engine, inspect

    from trustgrid.db.migrate import upgrade

    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)

    assert "access_links" in inspect(create_engine(url)).get_table_names()
