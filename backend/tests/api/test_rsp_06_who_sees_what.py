"""RSP-06: what an organization's own people see of the platform team, finding incidents by name,
and incidents with very many alerts."""

from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event as sql_event

from helpers import add_user
from incident_helpers import (
    API,
    DEFAULT,
    NOW,
    alerts,
    detect,
    failed_logins,
    incidents,
    machine_login,
    sign_in,
    store,
)
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
Headers = dict[str, str]
TEAM = "Platform team"


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


@pytest.fixture
def own(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ENTERPRISE, DEFAULT, "boss@own.test")


@pytest.fixture
def incident(client: TestClient, app: FastAPI, staff: Headers) -> str:
    store(app, machine_login(T))
    detect(app)
    return str(incidents(client, staff)[0]["id"])


# the platform team ----------------------------------------------------------------------------
def test_rsp_06_an_organization_sees_its_own_people_and_a_platform_team(
    client: TestClient, app: FastAPI, staff: Headers, own: Headers, incident: str
) -> None:
    url = f"{API}/incidents/{incident}"
    analyst = add_user(app, email="second@example.com", role=Role.ANALYST)
    colleague = add_user(app, email="it@own.test", role=Role.ENTERPRISE, organization_id=DEFAULT)
    event_ids = alerts(client, staff)[0]["event_ids"]
    client.post(f"{url}/evidence", json={"event_ids": event_ids}, headers=staff)
    for who, text in ((staff, "by staff"), (own, "by us")):
        assert client.post(f"{url}/notes", json={"text": text}, headers=who).status_code == 201
    client.patch(url, json={"assignee_id": colleague}, headers=own)
    client.patch(url, json={"assignee_id": ""}, headers=own)
    client.patch(url, json={"assignee_id": analyst}, headers=staff)

    seen = client.get(url, headers=own)
    assert "example.com" not in seen.text  # the domain of all staff here
    body = seen.json()
    assert body["assignee_email"] == body["evidence"][0]["added_by"] == TEAM
    authors = {a["text"]: a["author_email"] for a in body["activity"]}
    assert (authors["by staff"], authors["by us"]) == (TEAM, "boss@own.test")
    assert {f"Given to {TEAM}", "Given to it@own.test", "Given to nobody"} <= set(authors)
    assert [i["assignee_email"] for i in incidents(client, own)] == [TEAM]
    # what a change answers is masked as well
    changed = client.patch(url, json={"status": "investigating"}, headers=own)
    assert "example.com" not in changed.text

    full = client.get(url, headers=staff).json()
    assert full["assignee_email"] == "second@example.com"
    assert full["evidence"][0]["added_by"] == "analyst@example.com"
    assert {"analyst@example.com", "boss@own.test"} <= {a["author_email"] for a in full["activity"]}


def test_rsp_06_an_incident_staff_opened_was_opened_by_the_platform_team(
    client: TestClient, app: FastAPI, staff: Headers, own: Headers
) -> None:
    store(app, failed_logins(T))
    detect(app)
    body = {"alert_ids": [alerts(client, staff)[0]["id"]]}
    made = client.post(f"{API}/incidents", json=body, headers=staff).json()
    assert made["created_by"] == "analyst@example.com"
    seen = client.get(f"{API}/incidents/{made['id']}", headers=own).json()
    assert seen["created_by"] == TEAM


def test_rsp_06_an_organization_gives_work_to_its_own_people_only(
    client: TestClient, app: FastAPI, staff: Headers, own: Headers, incident: str
) -> None:
    url = f"{API}/incidents/{incident}"
    analyst = add_user(app, email="second@example.com", role=Role.ANALYST)
    listed = client.get(f"{url}/assignees", headers=own).json()
    assert [p["email"] for p in listed] == ["boss@own.test"]
    refused = [
        client.patch(url, json={"assignee_id": who}, headers=own) for who in (analyst, "nobody")
    ]
    assert [r.status_code for r in refused] == [422, 422]
    # a real member of staff and a made-up id cannot be told apart
    assert refused[0].json()["message"] == refused[1].json()["message"]
    given = client.patch(url, json={"assignee_id": listed[0]["id"]}, headers=own)
    assert given.json()["assignee_email"] == "boss@own.test"


# finding --------------------------------------------------------------------------------------
@pytest.mark.parametrize("q", ["Älva", "älva", "ÄLVA", "STRASSE", "straße"])
def test_rsp_06_search_ignores_case_in_every_alphabet(
    client: TestClient, app: FastAPI, staff: Headers, q: str
) -> None:
    store(app, [*machine_login(T, "svc-ÄLVA-straße"), *machine_login(T, "svc-other")])
    detect(app)
    [one] = incidents(client, staff, q=q)
    assert "svc-ÄLVA-straße" in one["entities"]
    assert [a["entity"] for a in alerts(client, staff, entity=q)] == ["svc-ÄLVA-straße"]


@pytest.mark.parametrize("q", ['"', "[", ",", '", "', "\\u00c4", "\\"])
def test_rsp_06_search_looks_at_values_and_not_at_how_they_are_stored(
    client: TestClient, app: FastAPI, staff: Headers, q: str
) -> None:
    store(app, machine_login(T, "svc-Ä"))
    detect(app)
    [one] = incidents(client, staff)
    url = f"{API}/incidents/{one['id']}"
    client.patch(url, json={"title": "Plain"}, headers=staff)
    assert incidents(client, staff, q=q) == []


# very many alerts -----------------------------------------------------------------------------
def many(client: TestClient, app: FastAPI, who: Headers, n: int) -> str:
    """One incident with n alerts: an account that does it again every 100 minutes, too far
    apart for one alert and near enough for one incident."""
    began = NOW - timedelta(days=20)
    store(app, [e for i in range(n) for e in machine_login(began + timedelta(minutes=100 * i))])
    detect(app, days=30)
    [one] = incidents(client, who)
    assert one["alert_count"] == n
    return str(one["id"])


def test_rsp_06_the_detail_has_the_200_most_urgent_and_the_list_has_them_all(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    incident = many(client, app, staff, 230)
    least = alerts(client, staff)[0]["id"]
    body = {"status": "dismissed", "reason": "Known"}
    client.patch(f"{API}/alerts/{least}", json=body, headers=staff)
    loaded: list[int] = []
    sql_event.listen(
        app.state.engine, "before_cursor_execute", lambda *a: loaded.append("LIMIT" in a[2])
    )
    detail = client.get(f"{API}/incidents/{incident}", headers=staff).json()
    assert any(loaded)
    assert (detail["alert_count"], len(detail["alerts"])) == (230, 200)
    assert least not in {a["id"] for a in detail["alerts"]}
    assert detail["summary"].startswith("230 alerts")
    assert "And 222 more." in detail["summary"]
    assert "Not every alert shares" not in detail["summary"]  # it did not look at every one

    found: set[str] = set()
    for page in (1, 2, 3):
        query: dict[str, Any] = {"incident_id": incident, "page": page, "page_size": 100}
        answer = client.get(f"{API}/alerts", params=query, headers=staff).json()
        assert answer["total"] == 230
        found |= {a["id"] for a in answer["items"]}
    assert len(found) == 230


def test_rsp_06_alerts_can_be_asked_for_by_incident(
    client: TestClient, app: FastAPI, staff: Headers, own: Headers, incident: str
) -> None:
    store(app, failed_logins(T + timedelta(hours=5)))  # in no incident
    detect(app)
    assert len(alerts(client, staff)) == 2
    [mine] = alerts(client, staff, incident_id=incident)
    assert mine["incident_id"] == incident
    assert alerts(client, own, incident_id=incident) == [mine]
    assert alerts(client, staff, incident_id="nope") == []
    assert alerts(client, staff, incident_id=incident, status="dismissed") == []
    for odd, want in (("x" * 36, 200), ("x" * 37, 422), ("' OR 1=1 --", 200)):
        answer = client.get(f"{API}/alerts", params={"incident_id": odd}, headers=staff)
        assert answer.status_code == want
        assert answer.json().get("items", []) == []


def test_rsp_06_asking_by_the_incident_of_another_organization_gives_nothing(
    client: TestClient, app: FastAPI, incident: str
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    stranger = sign_in(client, app, Role.ENTERPRISE, other, "boss@b.test")
    store(app, machine_login(T), other)
    detect(app, other)
    answer = client.get(f"{API}/alerts", params={"incident_id": incident}, headers=stranger)
    assert answer.status_code == 200
    # exactly what an id that does not exist gives: nothing says that it exists
    unknown = client.get(f"{API}/alerts", params={"incident_id": "nope"}, headers=stranger)
    assert answer.json() == unknown.json()
    assert (answer.json()["items"], answer.json()["total"]) == ([], 0)
    scoped = {**admin, "X-Organization": other}
    assert alerts(client, scoped, incident_id=incident) == []


def test_rsp_06_an_id_that_is_not_text_is_refused(
    client: TestClient, staff: Headers, incident: str
) -> None:
    body = '{"alert_ids": ["\\ud800"]}'
    kind = {**staff, "Content-Type": "application/json"}
    assert client.post(f"{API}/incidents", content=body, headers=kind).status_code == 422
    body = '{"event_ids": ["\\ud800"]}'
    url = f"{API}/incidents/{incident}/evidence"
    assert client.post(url, content=body, headers=kind).status_code == 422
