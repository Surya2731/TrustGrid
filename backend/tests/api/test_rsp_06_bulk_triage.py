"""RSP-06: triaging many alerts at once is triaging each of them, with one line in the incident."""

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
    escalation,
    failed_logins,
    incidents,
    kept,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.api.routes import alerts as alert_routes
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
Json = dict[str, Any]
Headers = dict[str, str]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


@pytest.fixture
def loose(client: TestClient, app: FastAPI, staff: Headers) -> list[str]:
    """Three alerts that are in no incident."""
    store(app, [e for who in ("ann", "bob", "cat") for e in failed_logins(T, who)])
    detect(app)
    return [a["id"] for a in alerts(client, staff)]


def bulk(
    client: TestClient, who: Headers, ids: Any, status: str, want: int = 200, **more: Any
) -> Json:
    body = {"ids": ids, "status": status, **more}
    answer = client.post(f"{API}/alerts/bulk", json=body, headers=who)
    assert answer.status_code == want, answer.text
    found: Json = answer.json()
    return found


def updates(client: TestClient, admin: Headers) -> list[Json]:
    query = {"page_size": 200, "action": "alert.updated"}
    rows = client.get(f"{API}/audit", headers=admin, params=query).json()["items"]
    return [r for r in rows if r["action"] == "alert.updated"]


def attack(app: FastAPI, organization: str = DEFAULT) -> None:
    """One incident with alerts of three rules."""
    events = [
        *machine_login(T),
        *logging_off(T + timedelta(minutes=5)),
        *escalation(T + timedelta(minutes=9)),
    ]
    store(app, events, organization)
    detect(app, organization)


def test_rsp_06_bulk_every_alert_is_changed_and_audited_once(
    client: TestClient, staff: Headers, admin: Headers, loose: list[str]
) -> None:
    done = bulk(client, staff, loose, "dismissed", reason=" A test of the lab ")
    assert done == {"changed": loose, "unchanged": []}
    listed = alerts(client, staff)
    assert {(a["status"], a["status_reason"]) for a in listed} == {
        ("dismissed", "A test of the lab")
    }
    rows = updates(client, admin)
    assert sorted(r["target_id"] for r in rows) == sorted(loose)
    assert {r["actor"]["email"] for r in rows} == {"analyst@example.com"}
    assert {r["organization_id"] for r in rows} == {DEFAULT}
    assert "lab" not in str(rows)  # that there is a reason, not what it says


def test_rsp_06_bulk_dismissing_needs_a_reason_and_acknowledging_does_not(
    client: TestClient, staff: Headers, admin: Headers, loose: list[str]
) -> None:
    single = client.patch(
        f"{API}/alerts/{loose[0]}", json={"status": "dismissed"}, headers=staff
    ).json()["message"]
    for body in ({}, {"reason": None}, {"reason": "  \n"}):
        assert bulk(client, staff, loose, "dismissed", 422, **body)["message"] == single
    assert updates(client, admin) == []
    assert bulk(client, staff, loose, "acknowledged")["changed"] == loose


def test_rsp_06_bulk_what_is_so_already_stays_as_it_was(
    client: TestClient, staff: Headers, admin: Headers, loose: list[str]
) -> None:
    first, second, third = loose
    bulk(client, staff, [first], "dismissed", reason="Known scanner")
    done = bulk(client, staff, [third, first, second], "dismissed", reason="Another reason")
    assert done["changed"] == [third, second]  # in the order they were sent
    assert done["unchanged"] == [{"id": first, "reason": "This alert is dismissed already"}]
    one = client.get(f"{API}/alerts/{first}", headers=staff).json()
    assert one["status_reason"] == "Known scanner"  # what somebody wrote is not overwritten
    again = bulk(client, staff, loose, "dismissed", reason="Another reason")
    assert (again["changed"], len(again["unchanged"])) == ([], 3)
    assert len(updates(client, admin)) == 3
    assert bulk(client, staff, [first], "acknowledged")["changed"] == [first]
    assert bulk(client, staff, [first], "acknowledged")["unchanged"] == [
        {"id": first, "reason": "This alert is acknowledged already"}
    ]


def test_rsp_06_bulk_an_alert_from_elsewhere_looks_like_one_that_does_not_exist(
    client: TestClient, app: FastAPI, admin: Headers, loose: list[str]
) -> None:
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    stranger = sign_in(client, app, Role.ENTERPRISE, other)
    store(app, failed_logins(T, "eve"), other)
    detect(app, other)
    own = alerts(client, stranger)[0]["id"]
    sent = [loose[0], own, "nope", "'OR(1=1)--"]
    done = bulk(client, stranger, sent, "dismissed", reason="Ours")
    assert done["changed"] == [own]
    assert [u["id"] for u in done["unchanged"]] == [loose[0], "nope", "'OR(1=1)--"]
    assert {u["reason"] for u in done["unchanged"]} == {"No such alert was found"}
    assert [r["target_id"] for r in updates(client, admin)] == [own]
    scoped = {**admin, "X-Organization": other}  # staff who look at one organization
    assert bulk(client, scoped, loose, "acknowledged")["changed"] == []
    assert {a["status"] for a in alerts(client, {**admin, "X-Organization": DEFAULT})} == {"open"}


def test_rsp_06_bulk_staff_who_see_every_organization_can_do_several_at_once(
    client: TestClient, app: FastAPI, admin: Headers, loose: list[str]
) -> None:
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    store(app, failed_logins(T, "eve"), other)
    detect(app, other)
    everyone = [a["id"] for a in alerts(client, admin)]
    assert len(everyone) == 4
    assert bulk(client, admin, everyone, "acknowledged")["changed"] == everyone
    rows = updates(client, admin)
    assert sorted(r["organization_id"] for r in rows) == sorted([DEFAULT] * 3 + [other])


def test_rsp_06_bulk_the_incident_gets_one_line_for_all(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    attack(app)
    [incident] = incidents(client, staff)
    before = kept(client, staff, incident["id"])
    ids = [a["id"] for a in before["alerts"]]
    assert len(ids) >= 3

    bulk(client, staff, ids, "acknowledged", reason="Seen by the night shift")
    after = kept(client, staff, incident["id"])
    [line] = after["activity"][len(before["activity"]) :]
    assert (line["kind"], line["author_email"]) == ("alert", "analyst@example.com")
    assert line["text"].startswith(f"{len(ids)} alerts acknowledged: ")
    assert "DR-011" in line["text"]
    assert "DR-016" in line["text"]
    assert line["text"].endswith("Seen by the night shift")
    same = ("status", "severity", "priority", "title", "entities", "surfaces", "labels")
    assert [after[k] for k in same] == [before[k] for k in same]

    bulk(client, staff, ids[:1], "dismissed", reason="Ours")  # one reads as it does on its own
    [line] = kept(client, staff, incident["id"])["activity"][len(after["activity"]) :]
    assert line["text"].startswith("Alert DR-")
    assert line["text"].endswith(" dismissed: Ours")


def test_rsp_06_bulk_leaves_the_incident_as_one_by_one_does(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    ends = []
    for organization in (DEFAULT, other):
        who = {**admin, "X-Organization": organization}
        attack(app, organization)
        [incident] = incidents(client, who)
        before = kept(client, who, incident["id"])
        gone = [a["id"] for a in before["alerts"] if a["severity"] == "critical"]
        gone += [a["id"] for a in before["alerts"] if a["rule_id"] == "DR-016"]
        assert gone
        assert before["severity"] == "critical"
        if organization == DEFAULT:
            for alert in gone:
                body = {"status": "dismissed", "reason": "Planned"}
                client.patch(f"{API}/alerts/{alert}", json=body, headers=who)
        else:
            bulk(client, who, gone, "dismissed", reason="Planned")
        after = kept(client, who, incident["id"])
        assert after["severity"] != "critical"
        ends.append({
            k: after[k]
            for k in ("status", "severity", "base_severity", "priority", "title", "entities",
                      "surfaces", "labels", "alert_count", "summary", "first_seen", "last_seen")
        })  # fmt: skip
    assert ends[0] == ends[1]


def test_rsp_06_bulk_automatic_response_hears_once_of_an_incident_that_got_worse(
    client: TestClient, app: FastAPI, staff: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    attack(app)
    [incident] = incidents(client, staff)
    ids = [a["id"] for a in kept(client, staff, incident["id"])["alerts"]]
    told: list[str] = []
    monkeypatch.setattr(alert_routes, "tell_response", lambda s, i, *_: told.append(i))
    bulk(client, staff, ids, "dismissed", reason="Planned")
    assert told == []  # nothing of it is left: that is not worse
    bulk(client, staff, ids, "acknowledged")
    assert told == [incident["id"]]


def test_rsp_06_bulk_is_all_or_nothing(
    client: TestClient,
    app: FastAPI,
    staff: Headers,
    admin: Headers,
    loose: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    written = []

    def fails_at_the_third(*args: Any, **more: Any) -> None:
        written.append(args)
        if len(written) == 3:
            raise RuntimeError("the disk is full")

    monkeypatch.setattr(alert_routes, "record", fails_at_the_third)
    careless = TestClient(app, raise_server_exceptions=False)
    bulk(careless, staff, loose, "acknowledged", 500)
    monkeypatch.undo()
    assert {a["status"] for a in alerts(client, staff)} == {"open"}
    assert updates(client, admin) == []


@pytest.mark.parametrize(
    ("ids", "status"),
    [
        ([], "acknowledged"),
        (["a", "b", "a"], "acknowledged"),
        ([f"id-{n}" for n in range(201)], "acknowledged"),
        (["x" * 37], "acknowledged"),
        (["a\x00b"], "acknowledged"),
        ([None], "acknowledged"),
        ("abc", "acknowledged"),
        (["a"], "open"),  # reopening is done one by one
        (["a"], "closed"),
    ],
)
def test_rsp_06_bulk_odd_input_is_refused(
    client: TestClient, staff: Headers, ids: Any, status: str
) -> None:
    bulk(client, staff, ids, status, 422, reason="x")


def test_rsp_06_bulk_takes_two_hundred_and_a_reason_of_five_hundred(
    client: TestClient, staff: Headers, loose: list[str]
) -> None:
    ids = [*loose, *(f"id-{n}" for n in range(197))]
    bulk(client, staff, ids, "dismissed", 422, reason="x" * 501)
    done = bulk(client, staff, ids, "dismissed", reason="x" * 500)
    assert (done["changed"], len(done["unchanged"])) == (loose, 197)


@pytest.mark.parametrize(
    ("role", "own", "want"),
    [
        (Role.ADMIN, False, 200),
        (Role.ANALYST, False, 200),
        (Role.ENTERPRISE, True, 200),
        (Role.VIEWER, False, 403),
        (Role.AUDITOR, False, 403),
        (Role.CUSTOMER, True, 403),
    ],
)
def test_rsp_06_bulk_who_may_is_who_may_change_one(
    client: TestClient, app: FastAPI, loose: list[str], role: Role, own: bool, want: int
) -> None:
    who = sign_in(client, app, role, DEFAULT if own else None, email="someone@example.com")
    one = client.patch(f"{API}/alerts/{loose[0]}", json={"status": "open"}, headers=who)
    assert one.status_code == want
    bulk(client, who, loose, "acknowledged", want)
    assert client.post(f"{API}/alerts/bulk", json={}).status_code == 401


def test_rsp_06_bulk_an_organization_does_not_learn_who_of_the_platform_did_it(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    attack(app)
    add_user(app, email="other@example.com", role=Role.ANALYST)
    boss = sign_in(client, app, Role.ENTERPRISE, DEFAULT, "boss@own.test")
    [incident] = incidents(client, staff)
    ids = [a["id"] for a in kept(client, staff, incident["id"])["alerts"]]
    bulk(client, staff, ids, "acknowledged")
    seen = kept(client, boss, incident["id"])
    assert seen["activity"][-1]["author_email"] == "Platform team"
    assert "example.com" not in str(seen["activity"])
