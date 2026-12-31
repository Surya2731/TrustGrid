"""RSP-06: working an incident through the API."""

from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import add_user
from incident_helpers import (
    API,
    DEFAULT,
    NOW,
    alerts,
    detect,
    event,
    failed_logins,
    incidents,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
Json = dict[str, Any]
Headers = dict[str, str]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


@pytest.fixture
def incident(client: TestClient, app: FastAPI, staff: Headers) -> str:
    store(app, machine_login(T))
    detect(app)
    return str(incidents(client, staff)[0]["id"])


@pytest.fixture
def loose(client: TestClient, app: FastAPI, staff: Headers) -> list[str]:
    """Two medium alerts that are in no incident."""
    store(app, [*failed_logins(T, "ann"), *failed_logins(T, "bob")])
    detect(app)
    return [a["id"] for a in alerts(client, staff)]


def send(client: TestClient, who: Headers, method: str, path: str, body: Any, want: int) -> Json:
    answer = client.request(method, f"{API}{path}", json=body, headers=who)
    assert answer.status_code == want, answer.text
    found: Json = answer.json()
    return found


def move(client: TestClient, who: Headers, incident: str, want: int = 200, **body: Any) -> Json:
    return send(client, who, "PATCH", f"/incidents/{incident}", body, want)


# the acceptance tests -------------------------------------------------------------------------
def test_rsp_06_t01_a_case_from_an_alert(
    client: TestClient, staff: Headers, loose: list[str]
) -> None:
    made = send(client, staff, "POST", "/incidents", {"alert_ids": loose[:1]}, 201)
    assert (made["status"], made["reference"], made["alert_count"]) == ("open", "INC-0001", 1)
    assert made["created_by"] == "analyst@example.com"
    assert made["alerts"][0]["id"] == loose[0]
    assert made["title"]
    assert made["next_statuses"] == ["investigating", "closed"]


def test_rsp_06_t02_the_whole_way_with_its_times_and_log(
    client: TestClient, staff: Headers, incident: str
) -> None:
    assert move(client, staff, incident, status="investigating")["contained_at"] is None
    contained = move(client, staff, incident, status="contained")
    assert contained["contained_at"] is not None
    assert contained["closed_at"] is None
    closed = move(client, staff, incident, status="closed", resolution="Keys rotated")
    assert closed["closed_at"] >= closed["contained_at"] == contained["contained_at"]
    assert closed["resolution"] == "Keys rotated"
    assert closed["next_statuses"] == ["investigating"]
    texts = sorted(a["text"] for a in closed["activity"] if a["kind"] == "status")
    assert texts == ["Closed: Keys rotated", "Contained", "Investigation started"]
    # what it held is dealt with
    assert [a["status"] for a in closed["alerts"]] == ["acknowledged"]
    assert closed["alerts"][0]["status_reason"] == "Closed with INC-0001"


def test_rsp_06_it_can_be_given_to_somebody_and_noted_on(
    client: TestClient, app: FastAPI, staff: Headers, incident: str
) -> None:
    other = add_user(app, email="second@example.com", role=Role.ANALYST)
    given = move(client, staff, incident, assignee_id=other)
    assert given["assignee_email"] == "second@example.com"
    noted = send(client, staff, "POST", f"/incidents/{incident}/notes", {"text": " Called. "}, 201)
    note = next(a for a in noted["activity"] if a["kind"] == "note")
    assert (note["text"], note["author_email"]) == ("Called.", "analyst@example.com")
    assert [i["id"] for i in incidents(client, staff, assignee=other)] == [incident]
    assert move(client, staff, incident, assignee_id="")["assignee_id"] is None


def test_rsp_06_t03_closed_to_contained_is_a_conflict(
    client: TestClient, staff: Headers, incident: str
) -> None:
    move(client, staff, incident, status="closed", resolution="x")
    move(client, staff, incident, 409, status="contained")


# moves ----------------------------------------------------------------------------------------
def test_rsp_06_closing_needs_a_resolution_and_nothing_changes_without(
    client: TestClient, staff: Headers, incident: str
) -> None:
    move(client, staff, incident, 422, status="closed")
    move(client, staff, incident, 422, status="closed", resolution="  ")
    move(client, staff, incident, 422, resolution="not closing")
    move(client, staff, incident, 409, status="contained")  # not investigated yet
    seen = send(client, staff, "GET", f"/incidents/{incident}", None, 200)
    assert (seen["status"], seen["resolution"]) == ("open", None)
    assert len(seen["activity"]) == 1


def test_rsp_06_reopening_clears_the_times_so_it_is_not_counted_as_contained(
    client: TestClient, staff: Headers, incident: str
) -> None:
    for body in ({"status": "investigating"}, {"status": "contained"},
                 {"status": "closed", "resolution": "x"}):  # fmt: skip
        move(client, staff, incident, **body)
    again = move(client, staff, incident, status="investigating")
    assert (again["contained_at"], again["closed_at"], again["resolution"]) == (None, None, None)


def test_rsp_06_asking_for_the_status_it_has_writes_nothing(
    client: TestClient, staff: Headers, incident: str
) -> None:
    before = send(client, staff, "GET", f"/incidents/{incident}", None, 200)
    assert move(client, staff, incident, status="open", title=before["title"]) == before


# opening --------------------------------------------------------------------------------------
def test_rsp_06_an_alert_is_in_one_incident_only(
    client: TestClient, staff: Headers, loose: list[str]
) -> None:
    send(client, staff, "POST", "/incidents", {"alert_ids": loose[:1]}, 201)
    refused = send(client, staff, "POST", "/incidents", {"alert_ids": loose}, 409)
    assert "INC-0001" in str(refused)
    assert len(incidents(client, staff)) == 1


def test_rsp_06_what_cannot_open_an_incident(
    client: TestClient, app: FastAPI, staff: Headers, loose: list[str]
) -> None:
    send(client, staff, "POST", "/incidents", {"alert_ids": [loose[0], "nope"]}, 404)
    send(client, staff, "POST", "/incidents", {"alert_ids": []}, 422)
    send(client, staff, "POST", "/incidents", {"alert_ids": loose, "title": "  "}, 422)
    dismissed = {"status": "dismissed", "reason": "known"}
    send(client, staff, "PATCH", f"/alerts/{loose[0]}", dismissed, 200)
    send(client, staff, "POST", "/incidents", {"alert_ids": loose[:1]}, 409)

    admin = sign_in(client, app, Role.ADMIN)
    other = send(client, admin, "POST", "/organizations", {"name": "B"}, 201)["id"]
    store(app, failed_logins(T, "eve"), other)
    detect(app, other)
    theirs = [a["id"] for a in alerts(client, staff, entity="eve")]
    send(client, staff, "POST", "/incidents", {"alert_ids": [loose[1], *theirs]}, 422)
    assert incidents(client, staff) == []


def test_rsp_06_alerts_with_nothing_in_common_are_said_to_have_nothing_in_common(
    client: TestClient, staff: Headers, loose: list[str]
) -> None:
    made = send(client, staff, "POST", "/incidents", {"alert_ids": loose, "title": "Mine"}, 201)
    assert made["title"] == "Mine"
    assert "Not every alert shares" in made["summary"]


# alerts ---------------------------------------------------------------------------------------
def test_rsp_06_dismissing_needs_a_reason_and_can_be_undone(
    client: TestClient, staff: Headers, loose: list[str]
) -> None:
    path = f"/alerts/{loose[0]}"
    send(client, staff, "PATCH", path, {"status": "dismissed"}, 422)
    send(client, staff, "PATCH", path, {"status": "dismissed", "reason": " "}, 422)
    done = send(client, staff, "PATCH", path, {"status": "dismissed", "reason": "Test run"}, 200)
    assert (done["status"], done["status_reason"]) == ("dismissed", "Test run")
    listed = alerts(client, staff)
    assert listed[-1]["id"] == loose[0]  # the least urgent now
    assert send(client, staff, "PATCH", path, {"status": "open"}, 200)["status_reason"] is None


# evidence -------------------------------------------------------------------------------------
def test_rsp_06_t04_linked_events_are_listed_as_evidence_once(
    client: TestClient, app: FastAPI, staff: Headers, incident: str
) -> None:
    mine = event(T, "svc-sync", "file_download")
    fake = event(T, "x", "login", synthetic=True)
    store(app, [mine, fake])
    path = f"/incidents/{incident}/evidence"
    body = {"event_ids": [mine.id, mine.id], "note": "Look"}
    for _ in range(2):
        kept = send(client, staff, "POST", path, body, 201)
    [copy] = kept["evidence"]
    assert (copy["event_id"], copy["action"], copy["note"]) == (mine.id, "file_download", "Look")
    assert copy["added_by"] == "analyst@example.com"
    send(client, staff, "POST", path, {"event_ids": ["nope"]}, 404)
    send(client, staff, "POST", path, {"event_ids": [fake.id]}, 422)


# who may do what ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("role", "own", "read", "change"),
    [
        (Role.ADMIN, False, 200, 200),
        (Role.ANALYST, False, 200, 200),
        (Role.VIEWER, False, 200, 403),
        (Role.AUDITOR, False, 200, 403),
        (Role.ENTERPRISE, True, 200, 200),
        (Role.CUSTOMER, True, 403, 403),
    ],
)
def test_rsp_06_each_role(
    client: TestClient, app: FastAPI, incident: str, role: Role, own: bool, read: int, change: int
) -> None:
    who = sign_in(client, app, role, DEFAULT if own else None, email="someone@example.com")
    alert = alerts(client, who)[0]["id"] if read == 200 else "x"
    for path in ("/alerts", f"/alerts/{alert}", "/incidents", f"/incidents/{incident}",
                 "/incidents/metrics"):  # fmt: skip
        assert client.get(f"{API}{path}", headers=who).status_code == read, path
    created = 201 if change == 200 else change
    people = client.get(f"{API}/incidents/{incident}/assignees", headers=who)
    assert people.status_code == change  # only for those who can give it to somebody
    for method, path, body, want in (
        ("PATCH", f"/incidents/{incident}", {"title": "New"}, change),
        ("POST", f"/incidents/{incident}/notes", {"text": "x"}, created),
        ("POST", f"/incidents/{incident}/evidence", {"event_ids": ["x"]},
         404 if change == 200 else change),
        ("PATCH", f"/alerts/{alert}", {"status": "acknowledged"}, change),
        ("POST", "/incidents", {"alert_ids": ["x"]}, 404 if change == 200 else change),
        ("POST", "/alerts/detect", None, change),
    ):  # fmt: skip
        answer = client.request(method, f"{API}{path}", json=body, headers=who)
        assert answer.status_code == want, (path, answer.text)


def test_rsp_06_nobody_signed_in_gets_nothing(client: TestClient, incident: str) -> None:
    for path in ("/alerts", "/incidents", f"/incidents/{incident}", "/incidents/metrics"):
        assert client.get(f"{API}{path}").status_code == 401


def test_rsp_06_another_organization_is_not_found(
    client: TestClient, app: FastAPI, staff: Headers, incident: str
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = send(client, admin, "POST", "/organizations", {"name": "B"}, 201)["id"]
    stranger = sign_in(client, app, Role.ENTERPRISE, other)
    alert = alerts(client, staff)[0]
    assert alerts(client, stranger) == incidents(client, stranger) == []
    for method, path, body in (
        ("GET", f"/incidents/{incident}", None),
        ("GET", f"/incidents/{incident}/assignees", None),
        ("PATCH", f"/incidents/{incident}", {"status": "investigating"}),
        ("POST", f"/incidents/{incident}/notes", {"text": "x"}),
        ("POST", f"/incidents/{incident}/evidence", {"event_ids": alert["event_ids"]}),
        ("POST", "/incidents", {"alert_ids": [alert["id"]]}),
        ("GET", f"/alerts/{alert['id']}", None),
        ("PATCH", f"/alerts/{alert['id']}", {"status": "acknowledged"}),
    ):
        send(client, stranger, method, path, body, 404)
    metrics = send(client, stranger, "GET", "/incidents/metrics", None, 200)
    assert (metrics["open_incidents"], metrics["detected"]) == (0, 0)
    # and evidence from elsewhere cannot be pulled into one's own
    store(app, machine_login(T), other)
    detect(app, other)
    [own] = incidents(client, stranger)
    body = {"event_ids": alert["event_ids"]}
    send(client, stranger, "POST", f"/incidents/{own['id']}/evidence", body, 404)


def test_rsp_06_who_an_incident_can_be_given_to(
    client: TestClient, app: FastAPI, staff: Headers, incident: str
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = send(client, admin, "POST", "/organizations", {"name": "B"}, 201)["id"]
    ids = {
        "own": add_user(app, email="own@x.test", role=Role.ENTERPRISE, organization_id=DEFAULT),
        "gone": add_user(app, email="gone@x.test", role=Role.ANALYST),
        "elsewhere": add_user(app, email="e@x.test", role=Role.ENTERPRISE, organization_id=other),
        "viewer": add_user(app, email="v@x.test", role=Role.VIEWER),
        "customer": add_user(app, email="c@x.test", role=Role.CUSTOMER, organization_id=DEFAULT),
    }
    send(client, admin, "PATCH", f"/users/{ids['gone']}", {"active": False}, 200)
    listed = client.get(f"{API}/incidents/{incident}/assignees", headers=staff).json()
    assert [p["email"] for p in listed] == ["admin@example.com", "analyst@example.com",
                                            "own@x.test"]  # fmt: skip
    refused = [ids["gone"], ids["elsewhere"], ids["viewer"], ids["customer"], "nope"]
    answers = {
        move(client, staff, incident, 422, assignee_id=person)["message"] for person in refused
    }
    assert len(answers) == 1  # nothing tells an unknown person from one who may not
    assert move(client, staff, incident, assignee_id=ids["own"])["assignee_email"] == "own@x.test"


# hostile input --------------------------------------------------------------------------------
def test_rsp_06_odd_input_is_refused_and_never_an_error_of_ours(
    client: TestClient, staff: Headers, incident: str
) -> None:
    notes = f"/incidents/{incident}/notes"
    for text in ("", "   \n", "x" * 5001):
        send(client, staff, "POST", notes, {"text": text}, 422)
    move(client, staff, incident, 422, title="   ")
    move(client, staff, incident, 422, status="exploded")
    move(client, staff, "' OR 1=1 --", 404, status="closed", resolution="x")
    html = "<img src=x onerror=alert(1)>"
    assert html in str(send(client, staff, "POST", notes, {"text": html}, 201)["activity"])
    far = 10**30
    assert client.get(f"{API}/alerts", params={"page": far}, headers=staff).json()["items"] == []
    assert client.get(f"{API}/incidents", params={"page": far}, headers=staff).json()["total"] == 1
    for since, want in (("0001-01-01T00:00:00+14:00", 422), ("9999-12-31T23:59:59-12:00", 422),
                        ("2026-01-01T00:00:00", 200), ("yesterday", 422)):  # fmt: skip
        answer = client.get(f"{API}/alerts", params={"since": since}, headers=staff)
        assert answer.status_code == want, since
    for q in ("%", "_", "'", "\\", "\x00"):
        assert client.get(f"{API}/incidents", params={"q": q}, headers=staff).status_code == 200


# finding --------------------------------------------------------------------------------------
def test_rsp_06_the_list_can_be_searched_and_counted(
    client: TestClient, app: FastAPI, staff: Headers, incident: str
) -> None:
    store(app, logging_off(T + timedelta(hours=5), "deploy-bot"))
    detect(app)
    move(client, staff, incident, status="closed", resolution="x")
    page = client.get(f"{API}/incidents", headers=staff).json()
    assert (page["total"], page["by_status"]) == (2, {"open": 1, "closed": 1})
    assert [i["status"] for i in page["items"]] == ["open", "closed"]
    assert [i["reference"] for i in incidents(client, staff, q="deploy")] == ["INC-0002"]
    assert [i["reference"] for i in incidents(client, staff, q="inc-0001")] == ["INC-0001"]
    assert [i["status"] for i in incidents(client, staff, active=True)] == ["open"]
    assert incidents(client, staff, severity="low") == []


def test_rsp_06_the_audit_log_says_what_was_done_without_copying_the_text(
    client: TestClient, app: FastAPI, staff: Headers, incident: str
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    send(client, staff, "POST", f"/incidents/{incident}/notes", {"text": "Ann Lee did it"}, 201)
    move(client, staff, incident, status="closed", resolution="Ann Lee again")
    rows = client.get(f"{API}/audit", headers=admin, params={"page_size": 200}).json()["items"]
    mine = [r for r in rows if r["target_id"] == incident]
    assert {r["action"] for r in mine} == {"incident.note_added", "incident.updated"}
    assert "Ann Lee" not in str(mine)
