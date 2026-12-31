"""TEL-08, TEL-10-T03, DR-029: timing, labels and the composite finding, over stored events."""

from collections.abc import Callable
from datetime import datetime, timedelta
from itertools import permutations
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from helpers import add_user
from incident_helpers import (
    API,
    NOW,
    alerts,
    detect,
    event,
    incidents,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.rule_setting_repository import RuleSettingRepository
from trustgrid.db.session import session_scope
from trustgrid.incidents import hook
from trustgrid.schemas.event import Event, SourceType, Surface, Target
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

START = NOW - timedelta(hours=8)
WHO = "svc-sync"


def at(minutes: float) -> datetime:
    return START + timedelta(minutes=minutes)


def on_host(when: datetime, action: str, target: str | None = None, **more: Any) -> Event:
    more = {"source_id": "edr", "device_id": "ws-1", **more}
    return event(
        when, more.pop("who", WHO), action, source_type=SourceType.ENDPOINT,
        surface=Surface.ENDPOINT, target=Target(type="file", id=target) if target else None, **more,
    )  # fmt: skip


def theft(when: datetime, who: str = WHO) -> list[Event]:
    """DR-014, high, exfiltration, endpoint and network: it fires at `when`."""
    upload = event(
        when, who, "put", source_type=SourceType.PROXY, source_id="squid", device_id="ws-1",
        surface=Surface.NETWORK, attributes={"bytes_sent": 300_000_000, "domain": "files.example"},
    )  # fmt: skip
    return [on_host(when - timedelta(minutes=8), "file_create", "C:/tmp/all.zip", who=who), upload]


def note(when: datetime) -> list[Event]:
    """DR-014B, high, impact, endpoint."""
    return [on_host(when, "file_create", "C:/share/HOW_TO_DECRYPT.txt")]


def no_backup(when: datetime) -> list[Event]:
    """DR-015, critical, impact, endpoint."""
    line = {"command_line": "vssadmin delete shadows /all /quiet"}
    return [on_host(when, "process_create", attributes=line)]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> dict[str, str]:
    return sign_in(client, app)


def whole() -> list[list[Event]]:
    return [machine_login(at(0)), logging_off(at(20)), theft(at(58))]


def chains(client: TestClient, staff: dict[str, str]) -> list[dict[str, Any]]:
    return alerts(client, staff, rule_id="DR-029")


def detail(client: TestClient, staff: dict[str, str], incident_id: str) -> dict[str, Any]:
    answer = client.get(f"{API}/incidents/{incident_id}", headers=staff)
    assert answer.status_code == 200, answer.text
    found: dict[str, Any] = answer.json()
    return found


def patch(client: TestClient, staff: dict[str, str], alert_id: str, **body: Any) -> None:
    answer = client.patch(f"{API}/alerts/{alert_id}", headers=staff, json=body)
    assert answer.status_code == 200, answer.text


def test_tel_08_t01_the_incident_says_how_long_it_took(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [e for part in whole() for e in part])
    counts = detect(app)
    [found] = incidents(client, staff)
    assert found["time_to_exfil_minutes"] == 58
    assert found["faster_than_benchmark"] is True
    assert found["labels"] == ["fast_exfiltration"]
    shown = detail(client, staff, found["id"])
    assert datetime.fromisoformat(shown["compromised_at"]) == at(0)
    assert datetime.fromisoformat(shown["exfiltrated_at"]) == at(58)
    assert {a["rule_id"]: a["tactic"] for a in shown["alerts"]} == {
        "DR-011": "initial_access",
        "DR-016": "defense_evasion",
        "DR-014": "exfiltration",
        "DR-029": None,
    }
    assert counts.new_alerts == 4
    [chain] = [a for a in shown["alerts"] if a["rule_id"] == "DR-029"]
    assert (chain["severity"], chain["incident_id"]) == ("critical", found["id"])
    assert "data left 58 minutes after the first compromise" in chain["message"]
    assert found["severity"] == "critical"
    assert found["title"].startswith("Multi-surface chain inside 72 minutes: svc-sync")
    assert "Not every alert shares" not in shown["summary"]
    said = [a["text"] for a in shown["activity"] if "DR-029" in a["text"]]
    assert said == [
        "DR-029 Multi-surface chain inside 72 minutes raised: "
        "data left 58 min after the first compromise"
    ]


def test_tel_08_t02_no_exfiltration_is_null(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0)), *logging_off(at(20)), *note(at(30))])
    detect(app)
    [found] = incidents(client, staff)
    assert found["time_to_exfil_minutes"] is None
    assert (found["faster_than_benchmark"], found["labels"]) == (False, [])
    assert detail(client, staff, found["id"])["exfiltrated_at"] is None
    assert chains(client, staff) == []


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_dr_029_is_raised_once_whatever_the_order(
    client: TestClient, app: FastAPI, staff: dict[str, str], order: tuple[int, ...]
) -> None:
    parts = whole()
    for n in order:
        store(app, parts[n])
        detect(app)
    assert detect(app).new_alerts == 0
    [found] = incidents(client, staff)
    [chain] = chains(client, staff)
    assert chain["incident_id"] == found["id"]
    assert (found["time_to_exfil_minutes"], found["labels"]) == (58, ["fast_exfiltration"])
    assert found["severity"] == "critical"
    # What came later belongs to the same finding, and changes nothing about it.
    store(app, note(at(70)))
    detect(app)
    assert [a["id"] for a in chains(client, staff)] == [chain["id"]]


def test_tel_08_late_logs_correct_the_time_and_take_dr_029_back(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [e for part in whole() for e in part])
    detect(app)
    store(app, logging_off(at(-10)))  # 68 minutes
    detect(app)
    [found] = incidents(client, staff)
    [chain] = chains(client, staff)
    assert found["time_to_exfil_minutes"] == 68
    assert "68 minutes after" in chain["message"]
    store(app, machine_login(at(-30)))  # 88
    detect(app)
    [found] = incidents(client, staff)
    assert (found["time_to_exfil_minutes"], found["labels"]) == (88, [])
    assert chains(client, staff) == []
    texts = [a["text"] for a in detail(client, staff, found["id"])["activity"]]
    assert sum("DR-029" in t and "taken back" in t for t in texts) == 1


def test_dr_029_a_person_acknowledged_stays_when_late_logs_disagree(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [e for part in whole() for e in part])
    detect(app)
    [chain] = chains(client, staff)
    patch(client, staff, chain["id"], status="acknowledged")
    store(app, machine_login(at(-30)))
    detect(app)
    assert [a["id"] for a in chains(client, staff)] == [chain["id"]]


def test_dr_029_dismissed_is_not_raised_again(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [e for part in whole() for e in part])
    detect(app)
    [chain] = chains(client, staff)
    patch(client, staff, chain["id"], status="dismissed", reason="A red team exercise")
    store(app, note(at(70)))
    detect(app)
    [still] = chains(client, staff)
    assert (still["id"], still["status"]) == (chain["id"], "dismissed")


def test_dr_029_follows_what_people_dismiss(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [e for part in whole() for e in part])
    detect(app)
    [stolen] = alerts(client, staff, rule_id="DR-014")
    patch(client, staff, stolen["id"], status="dismissed", reason="The backup job")
    [found] = incidents(client, staff)
    assert (found["time_to_exfil_minutes"], found["labels"]) == (None, [])
    assert chains(client, staff) == []
    assert "Multi-surface" not in found["title"]
    patch(client, staff, stolen["id"], status="open")
    [found] = incidents(client, staff)
    assert found["time_to_exfil_minutes"] == 58
    assert len(chains(client, staff)) == 1


def test_dr_029_can_be_switched_off(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    with session_scope(app.state.session_factory) as session:
        user = add_user(app, email="boss@example.com", role=Role.ADMIN)
        RuleSettingRepository(session).save(
            "DR-029", enabled=False, params=None, user_id=str(getattr(user, "id", user))
        )
    store(app, [e for part in whole() for e in part])
    detect(app)
    assert chains(client, staff) == []
    [found] = incidents(client, staff)
    assert found["labels"] == ["fast_exfiltration"]  # a fact, whatever rules are on


def test_dr_029_does_not_touch_a_closed_incident(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [*machine_login(at(0)), *logging_off(at(20))])
    detect(app)
    [found] = incidents(client, staff)
    url = f"{API}/incidents/{found['id']}"
    body = {"status": "closed", "resolution": "False positive"}
    assert client.patch(url, headers=staff, json={"status": "investigating"}).status_code == 200
    assert client.patch(url, headers=staff, json=body).status_code == 200
    store(app, theft(at(58)))
    detect(app)
    assert chains(client, staff) == []
    assert detail(client, staff, found["id"])["status"] == "closed"


def test_dr_029_two_organizations_never_make_one_chain(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    with session_scope(app.state.session_factory) as session:
        other = OrganizationRepository(session).add(Organization(name="Fabrikam")).id
    store(app, [*machine_login(at(0)), *logging_off(at(20))])
    store(app, theft(at(58)), other)
    detect(app)
    detect(app, other)
    assert chains(client, staff) == []


def test_dr_029_goes_with_the_logs_it_rests_on(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    store(app, [e for part in whole() for e in part])
    detect(app)
    [chain] = chains(client, staff)
    patch(client, staff, chain["id"], status="acknowledged")
    with session_scope(app.state.session_factory) as session:
        IncidentRepository(session).purge(synthetic=False, source="aws")
    assert chains(client, staff) == []
    [found] = incidents(client, staff)
    assert "cloud" not in found["surfaces"]


@pytest.mark.parametrize(
    ("parts", "labels"),
    [
        (lambda: [*theft(at(58)), *note(at(60))], ["data_extortion", "fast_exfiltration"]),
        (lambda: [*no_backup(at(55)), *note(at(60))], ["ransomware"]),
        (lambda: [*theft(at(58)), *no_backup(at(55))], ["fast_exfiltration"]),
        (lambda: note(at(60)), []),
    ],
)
def test_tel_10_t03_the_incident_is_labelled(
    client: TestClient,
    app: FastAPI,
    staff: dict[str, str],
    parts: Callable[[], list[Event]],
    labels: list[str],
) -> None:
    store(app, [*machine_login(at(0)), *parts()])
    detect(app)
    # A note names only the device, which the login does not.
    found = [i for i in incidents(client, staff) if "endpoint" in i["surfaces"]]
    assert [i["labels"] for i in found] == [labels]


def test_rsp_03_the_hook_is_called_once_with_the_final_state(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, str, list[str], set[str]]] = []

    def spy(session: Session, incident_id: str, **more: Any) -> list[str]:
        assert more["settings"] is app.state.settings
        repository = IncidentRepository(session)
        incident = repository.incident(incident_id)
        assert incident is not None
        rules = {row.alert.rule_id for row in repository.alerts_of(incident_id)}
        seen.append((incident_id, incident.severity, list(incident.labels), rules))
        return []

    monkeypatch.setattr(hook, "on_incident", spy)
    store(app, machine_login(at(0)))
    detect(app)
    [(first, severity, labels, rules)] = seen
    assert (severity, labels, rules) == ("high", [], {"DR-011"})
    seen.clear()
    store(app, [*logging_off(at(20)), *theft(at(58))])
    detect(app)
    assert seen == [
        (first, "critical", ["fast_exfiltration"], {"DR-011", "DR-016", "DR-014", "DR-029"})
    ]
    seen.clear()
    store(app, logging_off(at(21)))  # more of the same: not worse
    detect(app)
    assert seen == []


def test_dr_029_in_an_incident_a_person_opens(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    app.state.settings.incident_window_minutes = 1  # so that nothing joins by itself
    store(app, [*machine_login(at(0)), *logging_off(at(20)), *theft(at(58))])
    detect(app)
    ids = [a["id"] for a in alerts(client, staff)]
    with session_scope(app.state.session_factory) as session:
        repository = IncidentRepository(session)
        repository.change_alerts(ids, {"incident_id": None})
    body = {"alert_ids": ids, "title": "My case"}
    answer = client.post(f"{API}/incidents", headers=staff, json=body)
    assert answer.status_code == 201, answer.text
    assert answer.json()["title"] == "My case"
    assert answer.json()["labels"] == ["fast_exfiltration"]
    assert len(chains(client, staff)) == 1
