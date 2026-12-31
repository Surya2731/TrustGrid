"""TRM-02 to TRM-05 through the API: integration findings and the blast radius."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.schemas.user import Role

API = "/api/v1"
LIST = f"{API}/integrations"
FINDINGS = f"{LIST}/findings"
SUMMARY = f"{LIST}/summary"
BLAST = f"{API}/trust/blast-radius"
IMPORTS = f"{API}/imports"
NOW = datetime.now(UTC)


def ago(days: int) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def login(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}-{org or 'staff'}@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def post(
    client: TestClient, headers: dict[str, str], kind: str, body: str, **q: Any
) -> dict[str, Any]:
    response = client.post(
        IMPORTS,
        params={"import_type": kind, **q},
        content=body,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    result: dict[str, Any] = response.json()
    return result


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


def estate_a() -> str:
    """Use is reported (a blank last_used is "never used"); what scopes were used is not."""
    return (
        "source,external_id,vendor,name,kind,owner,granted_by,granted_at,last_used,scopes,users\n"
        # no owner, never used, a whole mailbox and all files: three findings
        f"entra,a1,SendBridge,SendBridge Mailer,oauth_app,,admin,{ago(900)},,"
        '"Mail.ReadWrite Files.ReadWrite.All",\n'
        # fine: active owner, recent use, low scopes
        f"entra,a3,Loom,Loom,oauth_app,ana@x.test,admin,{ago(100)},{ago(2)},openid,bo@x.test\n"
        # switched off below: nothing is judged
        f"entra,a5,Old,Old Tool,oauth_app,,admin,{ago(900)},{ago(500)},Mail.ReadWrite,\n"
    )


def estate_b() -> str:
    """An owner who left, used yesterday, write granted but only read seen; it can create Loom."""
    return (
        "source,external_id,vendor,name,kind,owner,granted_by,granted_at,last_used,scopes,"
        "used_scopes,users,can_create\n"
        f"entra,a2,Zapier,Zapier,oauth_app,gone@x.test,admin,{ago(300)},{ago(1)},"
        '"Mail.ReadWrite offline_access",Mail.Read,ana@x.test,entra:a3\n'
    )


def estate_c() -> str:
    """Use is not reported at all (no last_used column)."""
    return (
        "source,external_id,vendor,name,kind,owner,granted_by,granted_at,scopes\n"
        f'google,a4,Mailgun,Mailgun,webhook,ana@x.test,admin,{ago(100)},"https://mail.google.com/"\n'
    )


ROSTER = (
    "employee_id,name,email,status,end_date\n"
    "E1,Ana,ana@x.test,active,\n"
    f"E2,Gone,gone@x.test,terminated,{(NOW - timedelta(days=21)).strftime('%Y-%m-%d')}\n"
)


def load(client: TestClient, headers: dict[str, str], roster: bool = True) -> None:
    for body in (estate_a(), estate_b(), estate_c()):
        post(client, headers, "integrations", body)
    if roster:
        post(client, headers, "hr", ROSTER)


def disable_a5(client: TestClient, headers: dict[str, str]) -> None:
    post(
        client,
        headers,
        "integrations",
        "source,external_id,vendor,name,enabled\nentra,a5,Old,Old Tool,false\n",
    )


def findings(client: TestClient, headers: dict[str, str], **q: Any) -> list[dict[str, Any]]:
    response = client.get(FINDINGS, headers=headers, params={"page_size": 200, **q})
    assert response.status_code == 200, response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def by_integration(items: list[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for i in items:
        out.setdefault(i["name"], []).append(i["rule"])
    return {k: sorted(v) for k, v in out.items()}


# Findings ---------------------------------------------------------------------------------------
def test_trm_02_to_04_each_integration_gets_the_findings_it_earns(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    disable_a5(client, analyst)
    found = by_integration(findings(client, analyst))

    assert found["SendBridge Mailer"] == [
        "integration.dormant",  # never used, granted long ago
        "integration.high_risk_scope",
        "integration.no_owner",
    ]
    assert found["Zapier"] == [
        "integration.high_risk_scope",
        "integration.over_scoped",  # write granted, only read observed
        "integration.owner_departed",
    ]
    assert "Loom" not in found  # active owner, recent use, low scopes
    assert "Old Tool" not in found  # switched off: not judged
    assert found["Mailgun"] == ["integration.high_risk_scope"]  # use not reported: no dormancy


def test_trm_02_without_a_roster_no_owner_is_judged_to_have_left(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst, roster=False)
    found = by_integration(findings(client, analyst))

    assert "integration.owner_departed" not in found.get("Zapier", [])
    assert "integration.no_owner" in found["SendBridge Mailer"]  # that needs no roster


def test_trm_02_the_roster_of_another_organization_is_never_used(
    client: TestClient, app: FastAPI
) -> None:
    admin = login(client, app, Role.ADMIN)
    orgs = {
        n: client.post(f"{API}/organizations", json={"name": n}, headers=admin).json()["id"]
        for n in ("A", "B")
    }
    a = {**admin, "X-Organization": orgs["A"]}
    b = {**admin, "X-Organization": orgs["B"]}
    post(client, a, "hr", ROSTER)  # only A has a roster that says gone@x.test left
    for headers in (a, b):
        post(
            client,
            headers,
            "integrations",
            "source,external_id,vendor,name,owner,last_used,scopes\n"
            f"entra,x,V,App,gone@x.test,{ago(1)},openid\n",
        )

    in_a = findings(client, a)
    in_b = findings(client, b)

    assert [f["rule"] for f in in_a] == ["integration.owner_departed"]
    assert in_b == []


def test_trm_02_to_04_findings_come_worst_first_and_filter(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    disable_a5(client, analyst)
    items = findings(client, analyst)
    order = {"critical": 0, "high": 1, "medium": 2}

    assert [order[i["severity"]] for i in items] == sorted(order[i["severity"]] for i in items)
    assert {i["rule"] for i in findings(client, analyst, rule="integration.dormant")} == {
        "integration.dormant"
    }
    assert {i["severity"] for i in findings(client, analyst, severity="critical")} <= {"critical"}
    assert {i["source"] for i in findings(client, analyst, source="google")} == {"google"}
    assert client.get(FINDINGS, headers=analyst, params={"rule": "nonsense"}).status_code == 422
    first = items[0]
    assert {"integration_id", "name", "vendor", "source", "rule", "severity", "reason"} <= set(
        first
    )
    assert first["recommendation"]
    assert first["owner"] in (None, "ana@x.test", "gone@x.test")


def test_trm_03_the_dormant_threshold_comes_from_the_settings() -> None:
    app = make_app(dormant_integration_days=30)
    with TestClient(app) as client:
        headers = login(client, app, Role.ANALYST)
        post(
            client,
            headers,
            "integrations",
            "source,external_id,vendor,name,owner,last_used,scopes\n"
            f"entra,x,V,App,ana@x.test,{ago(40)},openid\n",
        )

        assert [f["rule"] for f in findings(client, headers)] == ["integration.dormant"]


def test_trm_04_the_detail_has_its_findings_and_the_observed_scopes(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    listing = client.get(LIST, headers=analyst, params={"search": "zapier"}).json()["items"][0]
    detail = client.get(f"{LIST}/{listing['id']}", headers=analyst).json()

    assert sorted(f["rule"] for f in detail["findings"]) == [
        "integration.high_risk_scope",
        "integration.over_scoped",
        "integration.owner_departed",
    ]
    assert [s["raw"] for s in detail["observed_scopes"]] == ["Mail.Read"]
    assert detail["users"] == ["ana@x.test"]
    assert detail["can_create"] == ["entra:a3"]
    assert (listing["finding_count"], listing["worst_severity"]) == (3, "critical")


def test_trm_04_an_integration_with_nothing_wrong_has_no_findings_and_no_worst_severity(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    loom = client.get(LIST, headers=analyst, params={"search": "loom"}).json()["items"][0]
    detail = client.get(f"{LIST}/{loom['id']}", headers=analyst).json()

    assert detail["findings"] == []
    assert detail["observed_scopes"] is None  # use of scopes is not reported
    assert (loom["finding_count"], loom["worst_severity"]) == (0, None)


def test_trm_02_to_04_the_summary_counts_flagged_integrations_by_rule(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    disable_a5(client, analyst)
    body = client.get(SUMMARY, headers=analyst).json()

    assert body["roster_loaded"] is True
    assert body["flagged"] == 3  # SendBridge, Zapier, Mailgun
    assert body["findings_by_rule"] == {
        "integration.no_owner": 1,
        "integration.owner_departed": 1,
        "integration.dormant": 1,
        "integration.high_risk_scope": 3,
        "integration.over_scoped": 1,
    }


def test_trm_02_the_summary_says_when_there_is_no_roster(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst, roster=False)

    assert client.get(SUMMARY, headers=analyst).json()["roster_loaded"] is False


def test_trm_02_to_04_the_list_can_be_filtered_to_flagged_ones(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    disable_a5(client, analyst)
    names = [
        i["name"]
        for i in client.get(LIST, headers=analyst, params={"flagged": "true"}).json()["items"]
    ]

    assert sorted(names) == ["Mailgun", "SendBridge Mailer", "Zapier"]


def test_trm_02_to_04_roles_and_signed_out(client: TestClient, app: FastAPI) -> None:
    assert client.get(FINDINGS).status_code == 401
    for role in (Role.VIEWER, Role.AUDITOR, Role.ANALYST, Role.ADMIN):
        assert client.get(FINDINGS, headers=login(client, app, role)).status_code == 200


# Blast radius -----------------------------------------------------------------------------------
def blast(client: TestClient, headers: dict[str, str], **q: Any) -> dict[str, Any]:
    response = client.get(BLAST, headers=headers, params=q)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def test_trm_05_t01_a_vendor_reaches_the_union_of_its_integrations(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    body = blast(client, analyst, vendor="zapier")
    org = body["organizations"][0]

    assert body["found"] is True
    assert [i["name"] for i in org["integrations"]] == ["Zapier", "Loom"]  # Loom: created by it
    assert {d["category"]: d["access"] for d in org["data"]} == {
        "mail": "write",
        "offline": "read",
        "profile": "read",
    }
    assert org["users"] == ["ana@x.test", "bo@x.test"]
    assert org["systems"] == ["entra"]
    assert org["risk"] == "high"


def test_trm_05_t02_what_it_can_create_is_included_and_says_by_whom(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    zapier = client.get(LIST, headers=analyst, params={"search": "zapier"}).json()["items"][0]
    org = blast(client, analyst, integration=zapier["id"])["organizations"][0]
    created = next(i for i in org["integrations"] if i["name"] == "Loom")

    assert (created["via"], created["depth"]) == ("Zapier", 1)


def test_trm_05_t03_an_unknown_vendor_is_empty_with_a_clear_message(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    body = blast(client, analyst, vendor="Nobody")

    assert body["found"] is False
    assert body["organizations"] == []
    assert body["message"].startswith("No integration")


def test_trm_05_a_switched_off_integration_reaches_nothing(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    disable_a5(client, analyst)

    assert blast(client, analyst, vendor="Old")["found"] is False


def test_trm_05_organization_wide_scopes_say_how_many_people_that_is(
    client: TestClient, analyst: dict[str, str]
) -> None:
    post(
        client,
        analyst,
        "identities",
        "source,external_id,name,identity_class\nidp,a,A,human\nidp,b,B,human\nidp,m,M,machine\n",
    )
    load(client, analyst)
    org = blast(client, analyst, vendor="SendBridge")["organizations"][0]

    assert org["organization_wide"] is True
    assert org["organization_wide_scopes"] == ["Files.ReadWrite.All"]
    assert org["identities_in_organization"] == 2  # people, not machines


def test_trm_05_neither_is_empty_with_a_message_and_both_is_refused(
    client: TestClient, analyst: dict[str, str]
) -> None:
    empty = blast(client, analyst)
    assert empty["found"] is False
    assert "vendor or an integration" in empty["message"]
    both = client.get(BLAST, headers=analyst, params={"vendor": "a", "integration": "b"})
    assert both.status_code == 422
    assert client.get(BLAST).status_code == 401


def test_trm_05_each_organization_has_its_own_blast_radius(
    client: TestClient, app: FastAPI
) -> None:
    admin = login(client, app, Role.ADMIN)
    orgs = {
        n: client.post(f"{API}/organizations", json={"name": f"Org {n}"}, headers=admin).json()[
            "id"
        ]
        for n in ("A", "B")
    }
    for name, org in orgs.items():
        post(
            client,
            {**admin, "X-Organization": org},
            "integrations",
            "source,external_id,vendor,name,scopes,users\n"
            f"entra,x,Acme,App {name},Mail.Read,{name.lower()}@x.test\n",
        )
    customer = login(client, app, Role.CUSTOMER, orgs["B"])

    everyone = blast(client, admin, vendor="Acme")["organizations"]
    mine = blast(client, customer, vendor="Acme")["organizations"]

    assert sorted((o["organization"], o["users"][0]) for o in everyone) == [
        ("Org A", "a@x.test"),
        ("Org B", "b@x.test"),
    ]
    assert [(o["organization"], o["users"]) for o in mine] == [("Org B", ["b@x.test"])]


# Trust map (UI-05) ------------------------------------------------------------------------------
MAP = f"{API}/trust/map"


def trust_map(client: TestClient, headers: dict[str, str], **q: Any) -> dict[str, Any]:
    response = client.get(MAP, headers=headers, params=q)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def test_ui_05_the_map_has_owners_integrations_and_data_with_ownership_marked(
    client: TestClient, analyst: dict[str, str]
) -> None:
    load(client, analyst)
    disable_a5(client, analyst)
    body = trust_map(client, analyst)
    by_label = {(n["type"], n["label"]): n for n in body["nodes"]}

    assert {n["label"] for n in body["nodes"] if n["type"] == "integration"} == {
        "SendBridge Mailer",
        "Loom",
        "Zapier",
        "Mailgun",
    }  # the switched-off one is left out
    assert by_label[("integration", "SendBridge Mailer")]["ownership"] == "none"
    assert by_label[("integration", "Zapier")]["ownership"] == "departed"
    assert by_label[("owner", "gone@x.test")]["ownership"] == "departed"
    assert by_label[("integration", "Zapier")]["severity"] == "critical"
    assert ("data", "mail") in by_label
    kinds = {e["kind"] for e in body["edges"]}
    assert kinds == {"owns", "reaches", "creates"}  # Zapier can create Loom
    assert body["truncated"] is False


def test_ui_05_the_map_filters_and_limits(client: TestClient, analyst: dict[str, str]) -> None:
    load(client, analyst)
    only_zapier = trust_map(client, analyst, vendor="zapier")
    assert [n["label"] for n in only_zapier["nodes"] if n["type"] == "integration"] == ["Zapier"]
    high = trust_map(client, analyst, risk="high")
    assert "Loom" not in {n["label"] for n in high["nodes"]}
    files = trust_map(client, analyst, category="files")
    assert {n["label"] for n in files["nodes"] if n["type"] == "integration"} == {
        "SendBridge Mailer"
    }
    small = trust_map(client, analyst, max_integrations=5)
    assert small["shown_integrations"] <= 5
    assert client.get(MAP, headers=analyst, params={"max_integrations": 2}).status_code == 422
    assert client.get(MAP, headers=analyst, params={"risk": "bad"}).status_code == 422
    assert client.get(MAP).status_code == 401


def test_ui_05_the_map_of_nothing_is_empty_not_an_error(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = trust_map(client, analyst)

    assert body["nodes"] == [] == body["edges"]
    assert body["total_integrations"] == 0
