"""TRM-01: the integration inventory through the API."""

import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

API = "/api/v1"
LIST = f"{API}/integrations"
SUMMARY = f"{API}/integrations/summary"
IMPORTS = f"{API}/imports"


def login(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def send(
    client: TestClient, headers: dict[str, str], body: str, content_type: str = "text/csv", **q: Any
) -> Any:
    return client.post(
        IMPORTS,
        params={"import_type": "integrations", **q},
        content=body,
        headers={**headers, "Content-Type": content_type},
    )


def post(client: TestClient, headers: dict[str, str], body: str, **q: Any) -> dict[str, Any]:
    response = send(client, headers, body, **q)
    assert response.status_code < 300, response.text
    result: dict[str, Any] = response.json()
    return result


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


CSV_HEAD = "source,external_id,vendor,name,kind,owner,granted_by,last_used,scopes\n"
ADMIN = "admin@example.test"
ESTATE = CSV_HEAD + "".join(
    [
        f"google,c1,Zoom,Zoom Calendar,oauth_app,ana@example.test,{ADMIN},"
        "2026-11-20T10:00:00Z,openid calendar.readonly\n",
        f'google,c2,Mailer,Mailer Pro,oauth_app,,{ADMIN},,"https://mail.google.com/ '
        'https://www.googleapis.com/auth/drive"\n',
        f"entra,c3,Slack,Slack Bot,oauth_app,bo@example.test,{ADMIN},,chat:write users:read\n",
        "entra,c4,Weird,Weird Tool,api_key,,,,banana\n",
    ]
)


def by_name(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {i["name"]: i for i in items}


# TRM-01-T01 -----------------------------------------------------------------------------------
def test_trm_01_t01_fifty_oauth_apps_in_json_become_fifty_integrations_with_scopes_and_grantor(
    client: TestClient, analyst: dict[str, str]
) -> None:
    apps = [
        {
            "source": "google",
            "external_id": f"client-{i}",
            "vendor": f"Vendor {i % 10}",
            "name": f"App {i}",
            "kind": "oauth_app",
            "granted_by": "admin@example.test",
            "scopes": ["openid", "Mail.Read"] if i % 2 else ["openid"],
        }
        for i in range(50)
    ]
    report = send(client, analyst, json.dumps(apps), "application/json")
    assert report.status_code == 202, report.text
    assert (report.json()["rows_total"], report.json()["created"]) == (50, 50)

    page = client.get(LIST, headers=analyst, params={"page_size": 100}).json()
    assert page["total"] == 50
    assert {i["granted_by"] for i in page["items"]} == {"admin@example.test"}
    detail = client.get(f"{LIST}/{page['items'][0]['id']}", headers=analyst).json()
    assert detail["granted_by"] == "admin@example.test"
    assert [s["raw"] for s in detail["scopes"]]  # scopes came with it


def test_trm_01_the_report_and_a_second_import_change_nothing(
    client: TestClient, analyst: dict[str, str]
) -> None:
    first = post(client, analyst, ESTATE)
    again = post(client, analyst, ESTATE)

    assert first["import_type"] == "integrations"
    assert (first["rows_total"], first["created"], first["unchanged"]) == (4, 4, 0)
    assert (again["created"], again["updated"], again["unchanged"]) == (0, 0, 4)


def test_trm_01_a_changed_row_updates_and_a_removed_scope_goes(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    changed = ESTATE.replace(
        '"https://mail.google.com/ https://www.googleapis.com/auth/drive"', "openid"
    ).replace("Zoom Calendar", "Zoom Calendar v2")
    report = post(client, analyst, changed)
    items = by_name(client.get(LIST, headers=analyst).json()["items"])

    assert (report["created"], report["updated"], report["unchanged"]) == (0, 2, 2)
    assert "Zoom Calendar v2" in items
    assert items["Mailer Pro"]["risk"] == "low"  # the mailbox scope is gone


def test_trm_01_bad_rows_are_reported_and_the_rest_are_kept(
    client: TestClient, analyst: dict[str, str]
) -> None:
    report = post(
        client,
        analyst,
        CSV_HEAD
        + "google,ok,Zoom,Fine,oauth_app,,,,openid\n"
        + "google,,Zoom,No id,oauth_app,,,,openid\n"
        + "google,k,Zoom,Bad kind,plugin,,,,openid\n"
        + "google,ok,Zoom,Same id twice,oauth_app,,,,openid\n",
    )

    assert report["status"] == "completed_with_errors"
    assert report["created"] == 1
    assert {e["code"] for e in report["errors"]} == {
        "missing_field",
        "invalid_value",
        "duplicate_in_file",
    }


def test_trm_01_strict_mode_rejects_the_whole_file(
    client: TestClient, analyst: dict[str, str]
) -> None:
    report = post(
        client, analyst, CSV_HEAD + "google,,Zoom,No id,oauth_app,,,,openid\n", strict=True
    )

    assert report["status"] == "rejected"
    assert client.get(LIST, headers=analyst).json()["total"] == 0


def test_trm_01_our_own_layout_only_and_an_analyst_is_needed(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    other = send(client, analyst, ESTATE, source_format="entra_id")
    viewer = login(client, app, Role.VIEWER)

    assert other.status_code == 422
    assert send(client, viewer, ESTATE).status_code == 403


# Reading ---------------------------------------------------------------------------------------
def test_trm_01_the_list_shows_the_highest_scope_risk_worst_first(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    page = client.get(LIST, headers=analyst).json()

    assert [(i["name"], i["risk"]) for i in page["items"]] == [
        ("Mailer Pro", "critical"),  # a whole mailbox
        ("Slack Bot", "medium"),
        ("Zoom Calendar", "low"),
        ("Weird Tool", "unknown"),  # only a scope nobody recognises: unknown, not low
    ]
    mailer = page["items"][0]
    assert (mailer["vendor"], mailer["kind"], mailer["owner"], mailer["scope_count"]) == (
        "Mailer",
        "oauth_app",
        None,
        2,
    )


def test_trm_01_usage_is_shown_as_reported_never_reported_or_not_reported(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    items = by_name(client.get(LIST, headers=analyst).json()["items"])

    assert (items["Zoom Calendar"]["usage_known"], items["Zoom Calendar"]["last_used"]) == (
        True,
        "2026-11-20T10:00:00Z",
    )
    assert (items["Mailer Pro"]["usage_known"], items["Mailer Pro"]["last_used"]) == (True, None)
    # the file has a last_used column, so every row says whether it was used


def test_trm_01_filters_by_risk_vendor_kind_source_and_search(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)

    def names(**q: Any) -> list[str]:
        return [i["name"] for i in client.get(LIST, headers=analyst, params=q).json()["items"]]

    assert names(risk="critical") == ["Mailer Pro"]
    assert names(risk="unknown") == ["Weird Tool"]
    assert names(vendor="Slack") == ["Slack Bot"]
    assert names(kind="api_key") == ["Weird Tool"]
    assert names(source="entra") == ["Slack Bot", "Weird Tool"]
    assert names(search="zoom") == ["Zoom Calendar"]
    assert client.get(LIST, headers=analyst, params={"risk": "severe"}).status_code == 422


def test_trm_01_the_list_is_paged(client: TestClient, analyst: dict[str, str]) -> None:
    post(client, analyst, ESTATE)
    page = client.get(LIST, headers=analyst, params={"page": 2, "page_size": 3}).json()

    assert (page["total"], len(page["items"]), page["page"]) == (4, 1, 2)


def test_trm_01_the_detail_explains_each_scope_in_words(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    mailer = by_name(client.get(LIST, headers=analyst).json()["items"])["Mailer Pro"]
    detail = client.get(f"{LIST}/{mailer['id']}", headers=analyst).json()

    assert detail["risk"] == "critical"
    assert [(s["category"], s["access"], s["risk"]) for s in detail["scopes"]] == [
        ("mail", "admin", "critical"),
        ("files", "write", "high"),
    ]
    assert detail["scopes"][0]["summary"] == "Full control of mail"
    assert detail["unrecognised_scopes"] == 0


def test_trm_01_an_unrecognised_scope_is_counted_and_never_called_low(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    weird = by_name(client.get(LIST, headers=analyst).json()["items"])["Weird Tool"]
    detail = client.get(f"{LIST}/{weird['id']}", headers=analyst).json()

    assert detail["unrecognised_scopes"] == 1
    assert detail["scopes"][0]["risk"] == "unknown"
    assert "not recognised" in detail["scopes"][0]["summary"]


def test_trm_01_the_summary_counts_by_risk_and_kind(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    body = client.get(SUMMARY, headers=analyst).json()

    assert body["total"] == 4
    assert body["vendors"] == 4
    assert body["by_risk"] == {"critical": 1, "high": 0, "medium": 1, "low": 1, "unknown": 1}
    assert body["by_kind"]["oauth_app"] == 3
    assert body["by_kind"]["api_key"] == 1
    assert body["scopes_total"] == 7
    assert body["scopes_unrecognised"] == 1
    assert body["owner_recorded"] == 2
    assert body["usage_reported"] == 4


def test_trm_01_an_empty_inventory_says_zero_not_clean(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = client.get(SUMMARY, headers=analyst).json()

    assert body["total"] == 0
    assert body["by_risk"]["unknown"] == 0


def test_trm_01_an_unknown_id_is_404_and_signed_out_is_401(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert client.get(f"{LIST}/nope", headers=analyst).status_code == 404
    for url in (LIST, SUMMARY, f"{LIST}/x"):
        assert client.get(url).status_code == 401, url


# Roles, tenancy and deleting -------------------------------------------------------------------
def test_trm_01_every_reading_role_can_read(client: TestClient, app: FastAPI) -> None:
    for role in (Role.VIEWER, Role.ANALYST, Role.AUDITOR, Role.ADMIN):
        headers = login(client, app, role)
        for url in (LIST, SUMMARY):
            assert client.get(url, headers=headers).status_code == 200, (role, url)


def test_trm_01_each_organization_has_its_own_inventory(client: TestClient, app: FastAPI) -> None:
    admin = login(client, app, Role.ADMIN)
    orgs = {
        n: client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("A", "B")
    }
    for name, org in orgs.items():
        row = f"google,same-id,V{name},App {name},oauth_app,,,,openid\n"
        post(client, {**admin, "X-Organization": org}, CSV_HEAD + row)  # the same id in both
    customer = login(client, app, Role.CUSTOMER, orgs["B"])

    mine = client.get(LIST, headers=customer).json()["items"]
    everything = client.get(LIST, headers=admin).json()["items"]

    assert [i["name"] for i in mine] == ["App B"]
    assert sorted(i["name"] for i in everything) == ["App A", "App B"]
    others = [i for i in everything if i["name"] == "App A"]
    assert client.get(f"{LIST}/{others[0]['id']}", headers=customer).status_code == 404
    assert client.get(SUMMARY, headers=customer).json()["total"] == 1


def test_trm_01_an_admin_can_delete_the_inventory_with_the_exact_confirmation(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    post(client, analyst, ESTATE)
    admin = login(client, app, Role.ADMIN)

    assert (
        client.delete(LIST, headers=analyst, params={"confirm": "integrations"}).status_code == 403
    )
    assert client.delete(LIST, headers=admin).status_code == 422
    assert client.delete(LIST, headers=admin, params={"confirm": "yes"}).status_code == 422
    one = client.delete(LIST, headers=admin, params={"confirm": "integrations", "source": "entra"})
    assert one.json() == {"deleted": 2}
    everything = client.delete(LIST, headers=admin, params={"confirm": "integrations"})
    assert everything.json() == {"deleted": 2}
    assert client.delete(LIST, headers=admin, params={"confirm": "integrations"}).status_code == 404
    assert client.get(LIST, headers=admin).json()["total"] == 0


def test_trm_01_the_table_is_in_the_migrations(tmp_path: Any) -> None:
    from sqlalchemy import create_engine, inspect

    from trustgrid.db.migrate import upgrade

    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)

    assert "integrations" in inspect(create_engine(url)).get_table_names()
