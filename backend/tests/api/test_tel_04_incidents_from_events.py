"""TEL-04 and TEL-09 with real events, rules and tables: what detection stores, and what it must
leave alone when it runs again."""

from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from incident_helpers import (
    API,
    DEFAULT,
    NOW,
    alerts,
    detect,
    escalation,
    event,
    failed_logins,
    incidents,
    kept,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.db.models import AlertRecord, IncidentActivityRecord, IncidentRecord
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.incidents.detection import RunCounts
from trustgrid.schemas.event import SourceType, Surface
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
NOTHING = (0, 0, 0, 0)


def at(minutes: float) -> Any:
    return T + timedelta(minutes=minutes)


def changes(counts: RunCounts) -> tuple[int, int, int, int]:
    return (
        counts.new_alerts, counts.updated_alerts, counts.new_incidents, counts.updated_incidents,
    )  # fmt: skip


def everything(app: FastAPI) -> list[Any]:
    """Every column of every stored alert, incident and activity row."""
    with session_scope(app.state.session_factory) as session:
        return [
            {c.name: getattr(row, c.name) for c in model.__table__.columns}
            for model in (AlertRecord, IncidentRecord, IncidentActivityRecord)
            for row in session.scalars(select(model).order_by(*model.__table__.primary_key))
        ]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> dict[str, str]:
    return sign_in(client, app)


def patch(client: TestClient, staff: dict[str, str], incident: str, **body: Any) -> dict[str, Any]:
    answer = client.patch(f"{API}/incidents/{incident}", json=body, headers=staff)
    assert answer.status_code == 200, answer.text
    found: dict[str, Any] = answer.json()
    return found


# the acceptance tests, end to end -------------------------------------------------------------
def test_tel_04_t01_three_surfaces_are_one_incident(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    saas = {"source_type": SourceType.SAAS_AUDIT, "source_id": "m365", "surface": Surface.SAAS}
    store(app, [*machine_login(at(0)), *logging_off(at(15)), *failed_logins(at(30), "svc-sync",
                **saas)])  # fmt: skip

    assert changes(detect(app)) == (3, 0, 1, 0)

    [incident] = incidents(client, staff)
    assert incident["surfaces"] == ["cloud", "identity", "saas"]
    assert (incident["alert_count"], incident["entities"]) == (3, ["svc-sync"])
    assert (incident["severity"], incident["base_severity"]) == ("critical", "high")  # T04
    detail = client.get(f"{API}/incidents/{incident['id']}", headers=staff).json()
    assert "Linked by the login svc-sync in 3 alerts." in detail["summary"]
    assert "Raised from high to critical because it covers 3 surfaces." in detail["summary"]
    assert [a["incident_reference"] for a in detail["alerts"]] == ["INC-0001"] * 3
    assert [a["kind"] for a in detail["activity"]] == ["created"]


def test_tel_04_t02_three_hours_apart_are_two(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0)), *logging_off(at(180))])
    detect(app)
    assert [i["alert_count"] for i in incidents(client, staff)] == [1, 1]


def test_tel_04_t03_different_people_are_two(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0), "svc-a"), *logging_off(at(1), "svc-b")])
    detect(app)
    assert len(incidents(client, staff)) == 2


# what joins and what does not -----------------------------------------------------------------
def test_tel_04_an_attacker_address_joins_two_accounts_and_the_summary_names_it(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0), "svc-a", src_ip="203.0.113.66"),
                *logging_off(at(5), "svc-b", src_ip="203.0.113.66")])  # fmt: skip
    detect(app)
    [incident] = incidents(client, staff)
    detail = client.get(f"{API}/incidents/{incident['id']}", headers=staff).json()
    assert "Linked by the address 203.0.113.66 in 2 alerts: svc-a and svc-b." in detail["summary"]


def test_tel_04_an_office_address_does_not_join_the_people_behind_it(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    office = {"src_ip": "203.0.113.5"}
    colleagues = [event(at(n), f"person{n}", "login", **office) for n in range(5)]
    store(app, [*colleagues, *machine_login(at(0), "svc-a", **office),
                *logging_off(at(5), "svc-b", **office)])  # fmt: skip
    detect(app)
    assert len(incidents(client, staff)) == 2


def test_tel_04_a_lone_medium_alert_opens_nothing_until_another_joins_it(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, failed_logins(at(0), "svc-sync"))
    assert changes(detect(app)) == (1, 0, 0, 0)
    assert incidents(client, staff) == []

    store(app, machine_login(at(30)))
    assert changes(detect(app)) == (1, 0, 1, 0)
    assert incidents(client, staff)[0]["alert_count"] == 2


# running again --------------------------------------------------------------------------------
def test_tel_09_running_again_changes_nothing_at_all(app: FastAPI) -> None:
    store(app, [*machine_login(at(0)), *machine_login(at(5)), *logging_off(at(15)),
                *failed_logins(at(30))])  # fmt: skip
    detect(app)
    before = everything(app)
    for later, days in ((0, 7), (60, 7), (60 * 24, 1), (60 * 24, 90)):
        counts = detect(app, now=NOW + timedelta(minutes=later), days=days)
        assert changes(counts) == NOTHING
    assert everything(app) == before


def test_tel_09_an_episode_that_goes_on_updates_its_alert_and_its_incident(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, machine_login(at(0)))
    detect(app)
    store(app, machine_login(at(30), src_ip="203.0.113.9"))  # DR-011's window is an hour
    assert changes(detect(app)) == (0, 1, 0, 1)

    [alert] = alerts(client, staff)
    assert (alert["event_count"], len(alert["event_ids"])) == (2, 2)
    assert "2 login events in 30 minutes, from 203.0.113.9" in alert["message"]
    [incident] = incidents(client, staff)
    assert incident["last_seen"] == alert["last_seen"]


def test_tel_09_a_dismissed_alert_stays_dismissed_and_later_activity_is_a_new_one(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, failed_logins(at(0)))
    detect(app)
    [alert] = alerts(client, staff)
    body = {"status": "dismissed", "reason": "A known script"}
    client.patch(f"{API}/alerts/{alert['id']}", json=body, headers=staff)

    assert changes(detect(app)) == NOTHING
    store(app, failed_logins(at(120)))
    assert changes(detect(app)) == (1, 0, 0, 0)

    assert sorted(a["status"] for a in alerts(client, staff)) == ["dismissed", "open"]


def test_tel_04_a_new_alert_joins_the_open_incident(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, machine_login(at(0)))
    detect(app)
    [first] = incidents(client, staff)
    patch(client, staff, first["id"], status="investigating", title="My name for it")

    store(app, escalation(at(60)))
    assert changes(detect(app)) == (1, 0, 0, 1)

    [incident] = incidents(client, staff)
    assert (incident["id"], incident["status"]) == (first["id"], "investigating")
    assert (incident["severity"], incident["alert_count"]) == ("critical", 2)
    assert incident["title"] == "My name for it"  # what a person wrote stays
    detail = client.get(f"{API}/incidents/{incident['id']}", headers=staff).json()
    assert "alert" in [a["kind"] for a in detail["activity"]]


@pytest.mark.parametrize(
    "more", [lambda: machine_login(at(30)), lambda: logging_off(at(20))], ids=["goes on", "other"]
)
def test_tel_04_a_closed_incident_is_never_changed_by_detection(
    client: TestClient, app: FastAPI, staff: dict[str, str], more: Callable[[], list[Any]]
) -> None:
    store(app, machine_login(at(0)))
    detect(app)
    [first] = incidents(client, staff)
    patch(client, staff, first["id"], status="closed", resolution="False positive")
    with session_scope(app.state.session_factory) as session:  # closed soon after, not today
        session.get_one(IncidentRecord, first["id"]).closed_at = at(10)
    before = kept(client, staff, first["id"])

    store(app, more())
    assert changes(detect(app)) == (1, 0, 1, 0)

    assert kept(client, staff, first["id"]) == before
    assert sorted(i["status"] for i in incidents(client, staff)) == ["closed", "open"]
    assert changes(detect(app)) == NOTHING


def test_tel_09_generated_and_real_activity_stay_apart(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0), synthetic=True), *logging_off(at(5))])
    detect(app)
    assert sorted(i["synthetic"] for i in incidents(client, staff)) == [False, True]


def test_tel_09_hostile_text_in_a_log_is_only_text(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    nasty = "<script>alert(1)</script>'; DROP TABLE alerts;--%_" + "\u202e" + "x" * 150
    store(app, [*machine_login(at(0), nasty), *logging_off(at(5), nasty)])
    detect(app)
    assert changes(detect(app)) == NOTHING
    [incident] = incidents(client, staff)
    assert incident["alert_count"] == 2
    assert len(incident["title"]) <= 200
    assert len(alerts(client, staff, entity="%_")) == 2  # a literal, not a wildcard
    assert alerts(client, staff, entity="%svc") == []


# purge ----------------------------------------------------------------------------------------
def test_tel_04_purging_generated_data_takes_its_alerts_and_incidents(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0), "demo", synthetic=True), *logging_off(at(200), "real")])
    detect(app)
    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("synthetic", None)
    assert [a["entity"] for a in alerts(client, staff)] == ["real"]
    assert [i["synthetic"] for i in incidents(client, staff)] == [False]


def test_tel_04_purging_a_source_takes_what_came_from_it_and_works_out_the_rest(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    joined = {"src_ip": "203.0.113.66"}
    store(app, [*machine_login(at(0), "svc-okta", **joined), *logging_off(at(5), "svc-aws",
                **joined), *machine_login(at(300), "svc-alone")])  # fmt: skip
    detect(app)
    both = next(i for i in incidents(client, staff) if i["alert_count"] == 2)
    events = [e for a in alerts(client, staff) if a["incident_id"] == both["id"]
              for e in a["event_ids"]]  # fmt: skip
    kept = client.post(
        f"{API}/incidents/{both['id']}/evidence", json={"event_ids": events}, headers=staff
    )
    assert len(kept.json()["evidence"]) == 2

    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("real", "okta")

    [left] = incidents(client, staff)
    assert left["id"] == both["id"]
    assert (left["entities"], left["surfaces"]) == (["svc-aws"], ["cloud"])
    assert (left["severity"], left["alert_count"]) == ("high", 1)
    detail = client.get(f"{API}/incidents/{both['id']}", headers=staff).json()
    assert [e["source_id"] for e in detail["evidence"]] == ["aws"]
    assert "svc-okta" not in str(detail)


# organizations --------------------------------------------------------------------------------
def test_tel_04_the_same_name_in_two_organizations_is_two_incidents(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    store(app, machine_login(at(0)))
    store(app, logging_off(at(5)), other)
    assert changes(detect(app)) == (1, 0, 1, 0)
    assert changes(detect(app, other)) == (1, 0, 1, 0)
    found = {i["organization_id"]: i for i in incidents(client, staff)}
    assert set(found) == {DEFAULT, other}
    assert {i["reference"] for i in found.values()} == {"INC-0001"}  # numbered on their own
