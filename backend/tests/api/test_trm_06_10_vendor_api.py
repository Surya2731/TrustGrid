"""TRM-06 and TRM-10 through the API: "do we use this vendor?" and the revocation plan."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

API = "/api/v1"
AFFECTED = f"{API}/trust/affected"
PLAN = f"{API}/trust/revocation-plan"
EXPORT = f"{PLAN}/export"
NOW = datetime.now(UTC)
Headers = dict[str, str]
COLUMNS = (
    "source,external_id,vendor,name,kind,owner,granted_by,granted_at,last_used,enabled,scopes,"
    "users,can_create\n"
)


def ago(days: int) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


ESTATE = COLUMNS + (
    # Made is created by Maker, which comes later in the alphabet and in the file
    f"entra,m1,Acme,Aaa Made,oauth_app,ana@x.test,admin,{ago(100)},{ago(2)},true,Mail.Read,"
    "ana@x.test bo@x.test,\n"
    f"entra,m2,ACME,Zed Maker,service_principal,gone@x.test,ana@x.test,{ago(100)},{ago(1)},true,"
    "Application.ReadWrite.All,,entra:m1 entra:z1\n"
    f"github,m3,acme,Orphan Key,api_key,,gone@x.test,{ago(100)},,true,repo,,\n"
    f"entra,m4,Acme,Old App,oauth_app,gone@x.test,,{ago(900)},{ago(400)},false,Files.Read,,\n"
    f"entra,z1,Zapier,Zapier,oauth_app,ana@x.test,admin,{ago(50)},{ago(1)},true,openid,,\n"
)  # fmt: skip
ROSTER = (
    "employee_id,name,email,status,end_date\nE1,Ana,ana@x.test,active,\n"
    f"E2,Gone,gone@x.test,terminated,{(NOW - timedelta(days=21)).strftime('%Y-%m-%d')}\n"
)


def sign_in(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> Headers:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def load(client: TestClient, headers: Headers, kind: str, body: str) -> None:
    response = client.post(
        f"{API}/imports",
        params={"import_type": kind},
        content=body,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    assert not response.json()["errors"], response.text


def ask(client: TestClient, headers: Headers, url: str, vendor: str) -> dict[str, Any]:
    response = client.get(url, headers=headers, params={"vendor": vendor})
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ANALYST)


@pytest.fixture
def estate(client: TestClient, analyst: Headers) -> Headers:
    load(client, analyst, "integrations", ESTATE)
    load(client, analyst, "hr", ROSTER)
    return analyst


# TRM-06 -----------------------------------------------------------------------------------------
def test_trm_06_t01_a_vendor_gives_its_integrations_scopes_and_owners(
    client: TestClient, estate: Headers
) -> None:
    answer = ask(client, estate, AFFECTED, " aCmE ")

    assert (answer["affected"], answer["integrations_checked"]) == (True, 5)
    assert [(i["name"], i["owner"], i["owner_state"], i["enabled"]) for i in answer["items"]] == [
        ("Zed Maker", "gone@x.test", "departed", True),  # riskiest first
        ("Orphan Key", None, "none", True),
        ("Aaa Made", "ana@x.test", "ok", True),
        ("Old App", "gone@x.test", "departed", False),  # switched off, last
    ]
    first = answer["items"][0]
    assert first["scopes"] == ["Application.ReadWrite.All"]
    assert first["risk"] == "critical"
    assert first["last_used"]
    assert answer["message"] == (
        "Yes: 3 integrations from Acme are in use, and 1 more is switched off. 2 of those in use "
        "have no owner who still works here."
    )


@pytest.mark.parametrize("count", [1, 2])
def test_trm_06_when_every_match_is_switched_off_the_message_says_so(
    client: TestClient, analyst: Headers, count: int
) -> None:
    rows = "".join(
        f"entra,o{n},Acme,Old {n},oauth_app,ana@x.test,,,,false,Files.Read,,\n"
        for n in range(count)
    )
    load(client, analyst, "integrations", COLUMNS + rows)

    answer = ask(client, analyst, AFFECTED, "acme")

    assert answer["affected"] is True
    assert [i["enabled"] for i in answer["items"]] == [False] * count
    assert answer["message"].startswith("Not live: ")
    assert "switched off" in answer["message"]
    assert "Yes" not in answer["message"]
    assert "in use" not in answer["message"]


def test_trm_06_without_a_roster_an_owner_is_unverified_not_ok(
    client: TestClient, analyst: Headers
) -> None:
    load(client, analyst, "integrations", ESTATE)
    states = {i["name"]: i["owner_state"] for i in ask(client, analyst, AFFECTED, "acme")["items"]}
    assert states["Aaa Made"] == states["Old App"] == "unverified"
    assert states["Orphan Key"] == "none"


def test_trm_06_vendor_not_found_is_told_apart_from_nothing_loaded(
    client: TestClient, analyst: Headers
) -> None:
    nothing = ask(client, analyst, AFFECTED, "Acme")
    assert (nothing["affected"], nothing["integrations_checked"]) == (False, 0)
    assert "could not be checked" in nothing["message"]

    load(client, analyst, "integrations", ESTATE)
    absent = ask(client, analyst, AFFECTED, "Globex")
    assert (absent["affected"], absent["integrations_checked"]) == (False, 5)
    assert absent["message"] == ("No: none of the 5 integrations on record is from Globex.")
    near = ask(client, analyst, AFFECTED, "Zapier Inc")
    assert near["message"].endswith("Did you mean Zapier?")
    assert client.get(AFFECTED, headers=analyst).status_code == 422
    assert ask(client, analyst, AFFECTED, "  ")["affected"] is False


# TRM-10 -----------------------------------------------------------------------------------------
def test_trm_10_t01_t02_the_plan_is_ordered_and_every_step_has_an_owner(
    client: TestClient, estate: Headers
) -> None:
    plan = ask(client, estate, PLAN, "acme")

    assert plan["integrations"] == 4
    assert [s["order"] for s in plan["steps"]] == list(range(1, len(plan["steps"]) + 1))
    phases = [s["phase"] for s in plan["steps"]]
    assert list(dict.fromkeys(phases)) == ["suspend", "disable", "rotate", "verify"]
    assert phases == sorted(phases, key=["suspend", "disable", "rotate", "verify"].index)
    assert all(s["owner"].strip() and s["impact"] and s["action"] for s in plan["steps"])
    assert "changes nothing" in plan["note"]

    suspend = [s for s in plan["steps"] if s["phase"] == "suspend"]
    names = [s["target"] for s in suspend]
    assert names[0] == "Zed Maker"  # it can create Aaa Made
    owners = {s["target"]: (s["owner"], s["owner_note"]) for s in suspend}
    assert owners["Aaa Made"] == ("ana@x.test", None)
    assert owners["Zed Maker"] == (
        "ana@x.test",
        "The owner, gone@x.test, has left. This is who granted the access",
    )
    assert owners["Orphan Key"][0] == "Administrator of GitHub"
    assert "No owner is recorded, and so has gone@x.test" in owners["Orphan Key"][1]
    impact = {s["target"]: s["impact"] for s in suspend}["Aaa Made"]
    assert "read mail" in impact
    assert "2 people authorised it" in impact
    assert "2 days ago" in impact


def test_trm_10_what_the_vendor_could_have_created_is_checked(
    client: TestClient, estate: Headers
) -> None:
    steps = ask(client, estate, PLAN, "acme")["steps"]
    (zapier,) = [s for s in steps if s["target"] == "Zapier"]
    assert zapier["phase"] == "verify"  # another vendor's: looked at, not cut off
    assert "Zed Maker" in zapier["action"]
    disabled = [s for s in steps if s["target"] == "Old App"]
    assert [s["phase"] for s in disabled] == ["suspend", "rotate", "verify"]  # already off
    assert "already switched off" in disabled[0]["impact"]


def test_trm_10_making_a_plan_changes_nothing(client: TestClient, estate: Headers) -> None:
    before = client.get(f"{API}/integrations", headers=estate).json()
    ask(client, estate, PLAN, "acme")
    client.get(EXPORT, headers=estate, params={"vendor": "acme"})
    assert client.get(f"{API}/integrations", headers=estate).json() == before


def test_trm_10_an_unknown_vendor_gives_an_empty_plan_that_says_why(
    client: TestClient, analyst: Headers
) -> None:
    plan = ask(client, analyst, PLAN, "Globex")
    assert (plan["integrations"], plan["steps"]) == (0, [])
    assert "nothing to plan" in plan["note"]
    assert "could not be checked" in plan["note"]


def test_trm_10_t03_the_runbook_is_a_markdown_file(client: TestClient, estate: Headers) -> None:
    response = client.get(EXPORT, headers=estate, params={"vendor": "acme"})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    name = f"revocation-plan-acme-{NOW:%Y-%m-%d}.md"
    assert response.headers["content-disposition"] == f'attachment; filename="{name}"'
    text = response.text
    assert text.startswith("# Revocation plan: ")
    places = [text.index(f"## {n}") for n in ("1. Suspend", "2. Disable", "3. Rotate", "4. Verify")]
    assert places == sorted(places)
    plan = ask(client, estate, PLAN, "acme")
    assert text.count("- [ ] **Step ") == len(plan["steps"])
    assert text.count("  - Who: ") == len(plan["steps"])


def test_trm_10_a_vendor_name_cannot_break_out_of_the_runbook_or_the_header(
    client: TestClient, analyst: Headers
) -> None:
    vendor = 'x"; ../../<img src=y onerror=z> [a](https://evil.test) # H'
    quoted = vendor.replace('"', '""')
    row = f'entra,e1,"{quoted}","**B** | `c`",oauth_app,,,,,true,openid,,\n'
    load(client, analyst, "integrations", COLUMNS + row)

    response = client.get(EXPORT, headers=analyst, params={"vendor": vendor})

    header = response.headers["content-disposition"]
    name = header.removeprefix('attachment; filename="').removesuffix('"')
    assert set(name) <= set("abcdefghijklmnopqrstuvwxyz0123456789-.")
    assert ".." not in name
    assert "<img" not in response.text
    assert "](https" not in response.text
    assert "https://evil" not in response.text
    assert r"\*\*B\*\*" in response.text


def test_trm_06_10_roles_and_organizations(client: TestClient, app: FastAPI) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    a, b = (
        client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("Org A", "Org B")
    )
    for org, name in ((a, "App of A"), (b, "App of B")):
        row = f"entra,s1,Acme,{name},oauth_app,ana@x.test,,,,true,Files.Read,,entra:s2\n"
        load(client, {**admin, "X-Organization": org}, "integrations", COLUMNS + row)
    # B has a roster in which Ana has left; it says nothing about the Ana of A
    load(
        client,
        {**admin, "X-Organization": b},
        "hr",
        "employee_id,name,email,status,end_date\nE1,Ana,ana@x.test,terminated,2020-01-01\n",
    )

    mine = sign_in(client, app, Role.ENTERPRISE, a)
    for headers in (mine, {**mine, "X-Organization": b}):
        answer = ask(client, headers, AFFECTED, "acme")
        assert [i["name"] for i in answer["items"]] == ["App of A"]
        assert answer["integrations_checked"] == 1
        assert answer["items"][0]["owner_state"] == "unverified"
        plan = ask(client, headers, PLAN, "acme")
        assert {s["organization_id"] for s in plan["steps"]} == {a}
        text = client.get(EXPORT, headers=headers, params={"vendor": "acme"}).text
        assert "App of B" not in text
        assert "Org B" not in text

    everything = ask(client, admin, AFFECTED, "acme")
    assert {(i["organization"], i["owner_state"]) for i in everything["items"]} == {
        ("Org A", "unverified"),
        ("Org B", "departed"),
    }
    only_b = ask(client, {**admin, "X-Organization": b}, AFFECTED, "acme")
    assert only_b["message"] == (
        "Yes: 1 integration from Acme is in use. It has no owner who still works here."
    )
    steps = ask(client, admin, PLAN, "acme")["steps"]
    assert [s["organization_id"] for s in steps[:2]] == [a, b]
    assert [s["phase"] for s in steps[:3]] == ["suspend", "suspend", "disable"]
    text = client.get(EXPORT, headers=admin, params={"vendor": "acme"}).text
    assert "(Org A)" in text
    assert "(Org B)" in text

    for role, status in (
        (Role.ANALYST, 200), (Role.VIEWER, 200), (Role.AUDITOR, 200), (Role.CUSTOMER, 403),
    ):  # fmt: skip
        headers = sign_in(client, app, role, a if role is Role.CUSTOMER else None)
        for url in (AFFECTED, PLAN, EXPORT):
            got = client.get(url, headers=headers, params={"vendor": "acme"})
            assert got.status_code == status, (role, url)
    assert client.get(PLAN, params={"vendor": "acme"}).status_code == 401
