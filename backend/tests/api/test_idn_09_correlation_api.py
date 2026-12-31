"""IDN-09 through the API: people across directories, candidates, and the analyst's decisions."""

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.schemas.user import Role

API = "/api/v1"
PEOPLE = f"{API}/identities/correlation"
CANDIDATES = f"{API}/identities/correlation-candidates"
SUMMARY = f"{API}/identities/correlation-summary"
DECISIONS = f"{API}/identities/correlation-decisions"
IMPORTS = f"{API}/imports"

CSV = (
    "source,external_id,name,email,identity_class,enabled\n"
    "ad,adiaz,Ana Diaz,ana.diaz@x.test,human,true\n"
    "idp,ana.diaz@x.test,Ana M. Diaz,ana.diaz@x.test,human,false\n"
    "saas,ana.diaz@x.test,Ana Diaz,ana.diaz@x.test,human,true\n"
    "ad,j.smith,j.smith,,human,true\n"
    "idp,john.smith@x.test,John Smith,john.smith@x.test,human,true\n"
    "ad,mlee,Mia Lee,mia@x.test,human,true\n"
    "idp,mia.l@y.test,Joan Quinn,mia.l@y.test,human,true\n"
    "cloud,ci-deployer,ci-deployer,,machine,true\n"
    "ad,ci-deployer,ci-deployer,,machine,true\n"
)


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    headers = login(client, app, Role.ANALYST)
    response = client.post(
        IMPORTS,
        params={"import_type": "identities"},
        content=CSV,
        headers={**headers, "Content-Type": "text/csv"},
    )
    assert response.status_code < 300, response.text
    return headers


def get(client: TestClient, headers: dict[str, str], url: str, **q: Any) -> dict[str, Any]:
    response = client.get(url, headers=headers, params=q)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def person_named(body: dict[str, Any], name: str) -> dict[str, Any]:
    return next(p for p in body["items"] if p["name"] == name)


def test_idn_09_t01_the_same_email_in_three_directories_is_one_person(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = get(client, analyst, PEOPLE)
    ana = next(p for p in body["items"] if p["sources"] == ["ad", "idp", "saas"])

    assert len(ana["accounts"]) == 3
    assert ana["links"][0]["method"] == "exact_email"
    assert ana["links"][0]["confidence"] == 1.0
    assert ana["mixed_status"] is True  # switched off in the idp, on elsewhere
    assert {a["source"] for a in ana["accounts"]} == {"ad", "idp", "saas"}


def test_idn_09_only_people_who_span_directories_are_listed_and_machines_never_are(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = get(client, analyst, PEOPLE)

    assert body["total"] == 1  # j.smith and John Smith are only a candidate
    everyone = get(client, analyst, PEOPLE, min_accounts=1)
    names = {p["name"] for p in everyone["items"]}
    assert "ci-deployer" not in names
    assert everyone["total"] == 5  # Ana, j.smith, John Smith, Mia Lee, Joan Quinn


def test_idn_09_t02_j_smith_and_john_smith_are_a_candidate_with_a_confidence(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = get(client, analyst, CANDIDATES)

    assert body["total"] == 1
    item = body["items"][0]
    assert {item["a"]["name"], item["b"]["name"]} == {"j.smith", "John Smith"}
    assert item["method"] == "name_match"
    assert 0.6 <= item["confidence"] < 0.95
    assert "initial" in item["reason"]


def test_idn_09_t03_two_different_people_are_neither_linked_nor_proposed(
    client: TestClient, analyst: dict[str, str]
) -> None:
    people = get(client, analyst, PEOPLE, min_accounts=1)["items"]
    candidates = get(client, analyst, CANDIDATES)["items"]

    mia = person_named({"items": people}, "Mia Lee")
    assert len(mia["accounts"]) == 1
    assert all("Mia Lee" not in (c["a"]["name"], c["b"]["name"]) for c in candidates)


def test_idn_09_t04_a_manual_unlink_persists_through_another_run(
    client: TestClient, analyst: dict[str, str]
) -> None:
    ana = next(p for p in get(client, analyst, PEOPLE)["items"] if len(p["accounts"]) == 3)
    saas = next(a for a in ana["accounts"] if a["source"] == "saas")
    others = [a["identity_id"] for a in ana["accounts"] if a["source"] != "saas"]

    response = client.post(
        DECISIONS,
        headers=analyst,
        json={"identity_id": saas["identity_id"], "others": others, "decision": "unlinked"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["saved"] == 2

    for _ in range(2):  # run it again: still apart
        body = get(client, analyst, PEOPLE)
        assert [sorted(a["source"] for a in p["accounts"]) for p in body["items"]] == [
            ["ad", "idp"]
        ]
    assert get(client, analyst, SUMMARY)["unlinked_decisions"] == 2


def test_idn_09_confirming_a_candidate_links_it(
    client: TestClient, analyst: dict[str, str]
) -> None:
    candidate = get(client, analyst, CANDIDATES)["items"][0]
    response = client.post(
        DECISIONS,
        headers=analyst,
        json={
            "identity_id": candidate["a"]["identity_id"],
            "others": [candidate["b"]["identity_id"]],
            "decision": "linked",
        },
    )
    assert response.status_code == 200

    assert get(client, analyst, CANDIDATES)["total"] == 0
    smiths = [
        p
        for p in get(client, analyst, PEOPLE)["items"]
        if "John Smith" in {a["name"] for a in p["accounts"]}
    ]
    assert smiths[0]["links"][0]["method"] == "confirmed"


def test_idn_09_a_decision_can_be_taken_back(client: TestClient, analyst: dict[str, str]) -> None:
    candidate = get(client, analyst, CANDIDATES)["items"][0]
    body = {
        "identity_id": candidate["a"]["identity_id"],
        "others": [candidate["b"]["identity_id"]],
        "decision": "unlinked",
    }
    client.post(DECISIONS, headers=analyst, json=body)
    assert get(client, analyst, CANDIDATES)["total"] == 0

    forget = client.request(
        "DELETE",
        DECISIONS,
        headers=analyst,
        json={"identity_id": body["identity_id"], "others": body["others"]},
    )
    assert forget.status_code == 200
    assert forget.json()["saved"] == 1
    assert get(client, analyst, CANDIDATES)["total"] == 1  # proposed again


def test_idn_09_decisions_need_known_identities_and_a_writing_role(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    ids = [p["accounts"][0]["identity_id"] for p in get(client, analyst, PEOPLE)["items"]]
    bad = client.post(
        DECISIONS,
        headers=analyst,
        json={"identity_id": ids[0], "others": ["nope"], "decision": "unlinked"},
    )
    assert bad.status_code == 404
    same = client.post(
        DECISIONS,
        headers=analyst,
        json={"identity_id": ids[0], "others": [ids[0]], "decision": "unlinked"},
    )
    assert same.status_code == 422
    viewer = login(client, app, Role.VIEWER)
    denied = client.post(
        DECISIONS,
        headers=viewer,
        json={"identity_id": ids[0], "others": [ids[0]], "decision": "unlinked"},
    )
    assert denied.status_code == 403
    assert client.post(DECISIONS, json={}).status_code == 401


def test_idn_09_the_summary_counts_people_and_what_it_rests_on(
    client: TestClient, analyst: dict[str, str]
) -> None:
    summary = get(client, analyst, SUMMARY)

    assert summary["accounts"] == 7  # the two machines are left out
    assert summary["people"] == 5
    assert summary["people_in_several_directories"] == 1
    assert summary["accounts_linked"] == 3
    assert summary["candidates"] == 1
    assert summary["sources"] == 3
    assert summary["mixed_status"] == 1


def test_idn_09_an_estate_with_one_directory_says_there_is_nothing_to_correlate(
    client: TestClient, app: FastAPI
) -> None:
    headers = login(client, app, Role.ANALYST)
    client.post(
        IMPORTS,
        params={"import_type": "identities"},
        content="source,external_id,name,identity_class\nad,a,Ana Diaz,human\n",
        headers={**headers, "Content-Type": "text/csv"},
    )
    summary = get(client, headers, SUMMARY)

    assert summary["sources"] == 1
    assert summary["people_in_several_directories"] == 0


def test_idn_09_reading_roles_and_signed_out(client: TestClient, app: FastAPI) -> None:
    assert client.get(PEOPLE).status_code == 401
    for role in (Role.VIEWER, Role.AUDITOR, Role.ANALYST, Role.ADMIN):
        assert client.get(PEOPLE, headers=login(client, app, role)).status_code == 200


def test_idn_09_each_organization_is_correlated_on_its_own(
    client: TestClient, app: FastAPI
) -> None:
    admin = login(client, app, Role.ADMIN)
    orgs = [
        client.post(f"{API}/organizations", json={"name": f"Org {n}"}, headers=admin).json()["id"]
        for n in ("A", "B")
    ]
    for org, source in zip(orgs, ("ad", "idp"), strict=True):  # one directory each
        client.post(
            IMPORTS,
            params={"import_type": "identities"},
            content=f"source,external_id,name,email,identity_class\n{source},x,Ana,ana@x.test,human\n",
            headers={**admin, "X-Organization": org, "Content-Type": "text/csv"},
        )

    assert get(client, admin, PEOPLE)["total"] == 0  # the same email, two organizations
