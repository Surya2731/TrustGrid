"""TEL-09 and TEL-04: what an independent review of detection found, each as it was reported."""

import json
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import make_app
from incident_helpers import (
    API,
    DEFAULT,
    NOW,
    alerts,
    detect,
    escalation,
    event,
    incidents,
    kept,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.collect.engine import CollectorEngine
from trustgrid.db.models import (
    AlertRecord,
    IncidentRecord,
    RuleSettingRecord,
)
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.incidents import detection
from trustgrid.schemas.event import Outcome, SourceType, Surface
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
Headers = dict[str, str]


def at(minutes: float) -> datetime:
    return T + timedelta(minutes=minutes)


def engine(app: FastAPI) -> CollectorEngine:
    return CollectorEngine(app.state.settings, app.state.session_factory, clock=lambda: NOW)


def rows(app: FastAPI) -> list[AlertRecord]:
    with session_scope(app.state.session_factory) as session:
        found = list(session.scalars(select(AlertRecord).order_by(AlertRecord.first_seen)))
        session.expunge_all()
        return found


def set_rule(app: FastAPI, rule: str, enabled: bool) -> None:
    with session_scope(app.state.session_factory) as session:
        row = session.get(RuleSettingRecord, rule) or RuleSettingRecord(rule_id=rule, params={})
        row.enabled, row.updated_at = enabled, NOW
        session.add(row)


def purge(app: FastAPI, source: str | None) -> None:
    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("real" if source else "synthetic", source)


def failures(minutes: list[float], **more: Any) -> list[Any]:
    return [event(at(m), "ann", "login", outcome=Outcome.FAILURE, **more) for m in minutes]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


def close(client: TestClient, app: FastAPI, staff: Headers, when: datetime) -> str:
    """Close the only incident, as if it had been done at that moment."""
    [one] = incidents(client, staff)
    body = {"status": "closed", "resolution": "Done"}
    assert client.patch(f"{API}/incidents/{one['id']}", json=body, headers=staff).is_success
    with session_scope(app.state.session_factory) as session:
        session.get_one(IncidentRecord, one["id"]).closed_at = when
    return str(one["id"])


# 1 --------------------------------------------------------------------------------------------
def test_tel_09_a_rule_switched_on_during_activity_raises_it(app: FastAPI) -> None:
    look = engine(app)
    set_rule(app, "DR-011", False)
    look.detect_new()
    store(app, [e for m in range(0, 300, 20) for e in machine_login(at(m))])
    look.detect_new()
    assert rows(app) == []
    set_rule(app, "DR-011", True)
    store(app, machine_login(at(300)))
    look.detect_new()
    [alert] = rows(app)
    assert (alert.last_seen, alert.status) == (at(300), "open")


# 3 --------------------------------------------------------------------------------------------
def role(who: str, when: datetime, make: Callable[..., list[Any]]) -> list[Any]:
    arn = f"arn:aws:sts::123456789012:assumed-role/PlatformRole/{who}"
    return make(when, arn, name="PlatformRole", src_ip=f"198.51.100.{len(who)}")


def test_tel_04_people_who_assume_one_role_are_not_one_person(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    store(app, [*role("ann", at(0), logging_off), *role("roberto", at(30), escalation)])
    detect(app)
    assert [i["alert_count"] for i in incidents(client, staff)] == [1, 1]


# 4 --------------------------------------------------------------------------------------------
def test_tel_09_a_late_event_is_found_however_many_newer_ones_there_are(
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = make_app(detect_max_events=1000)
    look = engine(app)
    look.detect_new()
    store(app, [event(at(n / 10), f"p{n}", "view") for n in range(1500)])
    look.detect_new()
    store(app, escalation(NOW - timedelta(days=2), "late"))
    capsys.readouterr()
    look.detect_new()
    assert [a.entity for a in rows(app)] == ["late"]
    printed = capsys.readouterr()
    # What was not read is of a kind that no rule asks for, so nothing was missed.
    assert "detection_truncated" not in printed.out + printed.err


def test_tel_09_what_was_missed_is_said_with_the_rules_that_missed_it(
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = make_app(detect_max_events=1000)
    store(app, [event(at(n / 10), f"p{n}", "login", outcome=Outcome.FAILURE) for n in range(1500)])
    capsys.readouterr()
    detect(app)
    printed = capsys.readouterr()
    lines = [json.loads(x) for x in (printed.out + printed.err).splitlines() if x[:1] == "{"]
    said = [x for x in lines if x["event"] == "detection_truncated"]
    assert said  # nobody is left guessing
    assert all("DR-007" in x["rules"] for x in said)


def test_tel_09_nothing_is_said_to_be_missing_when_nothing_was(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = detection.Detection.find
    truth: list[tuple[bool, bool]] = []

    def find(*args: Any) -> Any:
        found = real(*args)
        truth.append((found.read.left_out, found.truncated))
        return found

    monkeypatch.setattr(detection.Detection, "find", find)
    app = make_app(detect_max_events=1000)
    # Many old events no rule asks for, before a period that fits.
    store(app, [event(at(-600 + n / 10), f"p{n}", "view") for n in range(1500)])
    capsys.readouterr()
    detect(app, days=0.2)
    printed = capsys.readouterr()
    assert (True, False) in truth
    assert (True, True) not in truth
    assert "detection_truncated" not in printed.out + printed.err


# 5 --------------------------------------------------------------------------------------------
def test_tel_09_what_a_purge_leaves_is_looked_at_again(app: FastAPI) -> None:
    look = engine(app)
    look.detect_new()
    store(app, [*failures([0], source_id="vpn"), *failures([n / 10 for n in range(1, 16)])])
    look.detect_new()
    purge(app, "vpn")
    assert rows(app) == []
    look.detect_new()
    [alert] = rows(app)
    assert (alert.event_count, alert.sources) == (15, ["okta"])
    assert look.detect_new() == 0


# 6 --------------------------------------------------------------------------------------------
def test_tel_09_late_logs_from_before_a_closing_are_a_new_alert_that_names_it(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    store(app, machine_login(at(0)))
    detect(app)
    closed = close(client, app, staff, at(240))
    before = kept(client, staff, closed)

    more = {"src_ip": "203.0.113.66", "surface": Surface.SAAS}
    store(app, [e for m in range(1, 200) for e in machine_login(at(m), **more)])
    detect(app)

    assert kept(client, staff, closed) == before
    [new] = alerts(client, staff, status="open")
    assert (new["event_count"], new["surfaces"]) == (199, ["saas"])
    assert "INC-0001" in new["message"]
    [incident] = incidents(client, staff, active=True)
    detail = client.get(f"{API}/incidents/{incident['id']}", headers=staff).json()
    assert "INC-0001" in detail["summary"]
    assert detect(app).new_alerts == 0


# 7 --------------------------------------------------------------------------------------------
def test_tel_09_late_logs_on_both_sides_extend_both_ends(app: FastAPI) -> None:
    store(app, machine_login(at(30)))
    detect(app)
    store(app, [*machine_login(at(0)), *machine_login(at(45))])
    detect(app)
    [alert] = rows(app)
    assert (alert.first_seen, alert.last_seen, alert.event_count) == (at(0), at(45), 3)
    assert alert.fired_at == at(0)


def test_tel_09_late_logs_in_the_middle_can_make_it_fire_earlier(app: FastAPI) -> None:
    store(app, failures([*(n / 10 for n in range(9)), 4]))
    detect(app)
    store(app, failures([1.0, 1.1, 1.2]))
    detect(app)
    [alert] = rows(app)
    assert (alert.event_count, alert.fired_at) == (13, at(1.0))


# 8 --------------------------------------------------------------------------------------------
def test_tel_04_surfaces_and_keys_come_from_every_event_not_the_first_25(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    last = {"surface": Surface.SAAS, "source_id": "m365", "src_ip": "203.0.113.66"}
    store(app, [*failures([n / 10 for n in range(26)]), *failures([2.6, 2.7], **last)])
    store(app, logging_off(at(20), "svc-b", src_ip="203.0.113.66"))
    detect(app)
    long = next(a for a in rows(app) if a.rule_id == "DR-007")
    assert len(long.event_ids) == 25
    assert (long.surfaces, long.sources) == (["identity", "saas"], ["m365", "okta"])
    assert [i["alert_count"] for i in incidents(client, staff)] == [2]


# 9 --------------------------------------------------------------------------------------------
def test_tel_09_generated_and_real_events_are_never_in_one_alert(app: FastAPI) -> None:
    store(app, machine_login(at(0), synthetic=True))
    detect(app)
    store(app, machine_login(at(10)))
    detect(app)
    assert [(a.synthetic, a.event_count) for a in rows(app)] == [(True, 1), (False, 1)]


def test_tel_04_purging_generated_data_works_out_a_mixed_incident_again(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    """Incidents stored before they were kept apart can hold both."""
    store(app, [*machine_login(at(0), synthetic=True), *logging_off(at(3), synthetic=True)])
    detect(app)
    with session_scope(app.state.session_factory) as session:
        for alert in session.scalars(select(AlertRecord).where(AlertRecord.rule_id == "DR-011")):
            alert.synthetic = False
        session.scalars(select(IncidentRecord)).one().synthetic = False
    purge(app, None)
    [left] = incidents(client, staff)
    assert (left["surfaces"], left["alert_count"]) == (["identity"], 1)
    assert (left["severity"], left["last_seen"]) == ("high", left["first_seen"])


# 10 -------------------------------------------------------------------------------------------
def test_tel_09_a_dismissed_alert_cannot_absorb_an_attack_that_goes_on(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    store(app, failures([n / 10 for n in range(10)]))
    detect(app)
    [first] = alerts(client, staff)
    body = {"status": "dismissed", "reason": "A script"}
    client.patch(f"{API}/alerts/{first['id']}", json=body, headers=staff)
    [row] = rows(app)
    assert row.status_at is not None

    store(app, failures([3 + n / 100 for n in range(300)]))
    detect(app)
    old, new = rows(app)
    assert (old.status, old.event_count) == ("dismissed", 10)
    assert (new.status, new.event_count, new.first_seen) == ("open", 300, at(3))
    assert "dismissed" in new.message
    assert detect(app).new_alerts == 0


# 11 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "more", [lambda: escalation(at(70)), lambda: machine_login(at(50))], ids=["another", "grows"]
)
def test_tel_04_activity_after_containment_reopens_the_investigation(
    client: TestClient, app: FastAPI, staff: Headers, more: Callable[[], list[Any]]
) -> None:
    store(app, machine_login(at(0)))
    detect(app)
    [one] = incidents(client, staff)
    url = f"{API}/incidents/{one['id']}"
    for status in ("investigating", "contained"):
        client.patch(url, json={"status": status}, headers=staff)
    with session_scope(app.state.session_factory) as session:
        session.get_one(IncidentRecord, one["id"]).contained_at = at(40)

    store(app, machine_login(at(20)))  # from before: it stays contained
    detect(app)
    assert client.get(url, headers=staff).json()["status"] == "contained"
    store(app, more())
    detect(app)
    after = client.get(url, headers=staff).json()
    assert (after["status"], after["contained_at"]) == ("investigating", None)
    [why] = [a for a in after["activity"] if a["kind"] == "status" and a["author_email"] is None]
    assert why["text"].startswith("Activity at ")  # shown after "Moved by TRUSTGRID: "


# what a purge does to what people wrote -------------------------------------------------------
def test_rsp_06_a_purge_erases_what_people_wrote_in_the_incidents_it_touches(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    joined = {"src_ip": "203.0.113.66"}
    store(app, [*machine_login(at(0), "svc-okta", **joined), *logging_off(at(5), "svc-aws",
                **joined), *logging_off(at(300), "svc-alone")])  # fmt: skip
    detect(app)
    both = next(i for i in incidents(client, staff) if i["alert_count"] == 2)
    alone = next(i for i in incidents(client, staff) if i["alert_count"] == 1)
    for one in (both, alone):
        url = f"{API}/incidents/{one['id']}"
        client.patch(url, json={"title": "Ann Lee again"}, headers=staff)
        client.post(f"{url}/notes", json={"text": "Ann Lee did it"}, headers=staff)
    ours = next(a for a in alerts(client, staff, entity="svc-aws"))
    ids = {"event_ids": ours["event_ids"], "note": "Ann Lee here"}
    client.post(f"{API}/incidents/{both['id']}/evidence", json=ids, headers=staff)
    body = {"status": "dismissed", "reason": "Ann Lee said so"}
    client.patch(f"{API}/alerts/{ours['id']}", json=body, headers=staff)
    body = {"status": "closed", "resolution": "Ann Lee left"}
    client.patch(f"{API}/incidents/{both['id']}", json=body, headers=staff)

    purge(app, "okta")

    left = client.get(f"{API}/incidents/{both['id']}", headers=staff)
    assert left.status_code == 200
    assert "Ann Lee" not in left.text
    assert left.json()["status"] == "closed"
    kinds = [a["kind"] for a in left.json()["activity"]]
    assert {"note", "edited", "evidence", "status", "alert"} <= set(kinds)  # that it was done stays
    untouched = client.get(f"{API}/incidents/{alone['id']}", headers=staff).json()
    assert untouched["title"] == "Ann Lee again"


# more than one source of names ----------------------------------------------------------------
def test_tel_04_the_system_account_of_two_hosts_is_not_one_person(
    client: TestClient, app: FastAPI, staff: Headers
) -> None:
    system = {"source_type": SourceType.ENDPOINT, "source_id": "edr"}  # the same id everywhere
    name = "NT AUTHORITY\\SYSTEM"
    store(app, [*logging_off(at(0), name, device_id="h1", source_id="edr"),
                *machine_login(at(5), name, device_id="h2", **system)])  # fmt: skip
    detect(app)
    assert len(incidents(client, staff)) == 2


def test_tel_09_two_organizations_do_not_share_what_was_decided(
    client: TestClient, app: FastAPI
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    for organization in (DEFAULT, other):
        store(app, machine_login(at(0)), organization)
        detect(app, organization)
    mine = next(a for a in alerts(client, admin) if a["organization_id"] == DEFAULT)
    body = {"status": "dismissed", "reason": "x"}
    client.patch(f"{API}/alerts/{mine['id']}", json=body, headers=admin)
    store(app, machine_login(at(10)), other)
    detect(app, other)
    assert [a.event_count for a in rows(app) if a.organization_id == other] == [2]
