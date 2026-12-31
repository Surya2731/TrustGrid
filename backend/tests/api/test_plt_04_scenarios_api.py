"""PLT-04 over the API: list the scenarios, replay one in memory, play one into an organization."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import make_app
from incident_helpers import API, sign_in
from trustgrid.api.routes import detection
from trustgrid.db.models import (
    AlertRecord,
    AuditRecord,
    EventRecord,
    IdentityRecord,
    IncidentRecord,
    IntegrationRecord,
    ReferenceEntryRecord,
)
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

URL = f"{API}/scenarios"
STORED = (EventRecord, AlertRecord, IncidentRecord, IdentityRecord, IntegrationRecord,
          ReferenceEntryRecord)  # fmt: skip


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return sign_in(client, app)


def counts(app: FastAPI, organization: str | None = None) -> list[int]:
    with session_scope(app.state.session_factory) as session:
        scope_session(session, organization)
        return [session.scalar(select(func.count()).select_from(m)) or 0 for m in STORED]


def other_organization(app: FastAPI) -> str:
    with session_scope(app.state.session_factory) as session:
        return OrganizationRepository(session).add(Organization(name="Fabrikam")).id


def play(client: TestClient, headers: dict[str, str], name: str = "SC-02") -> Any:
    return client.post(f"{URL}/{name}/play", headers=headers)


def test_plt_04_the_list_says_what_each_scenario_is_and_expects(
    client: TestClient, analyst: dict[str, str]
) -> None:
    items = client.get(URL, headers=analyst).json()["items"]
    assert [i["id"] for i in items] == [f"SC-{n:02d}" for n in range(1, 13)]
    assert [i["id"] for i in items if i["benign"]] == ["SC-12"]
    assert all(i["name"] and i["narrative"] and i["expected_outcome"] for i in items)
    by_id = {i["id"]: i for i in items}
    assert by_id["SC-01"]["expected_rules"] == ["DR-004", "DR-005", "DR-013", "DR-030"]
    assert by_id["SC-07"]["surfaces"] == ["hypervisor"]  # and no workstation
    assert by_id["SC-12"]["expected_rules"] == []


def test_plt_04_t01_a_replay_is_scored_and_stores_nothing(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    before = counts(app)
    answer = client.post(f"{URL}/SC-01/replay", headers=analyst)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert (body["passed"], body["missed_rules"], body["recall"]) == (True, [], 1.0)
    assert body["expected_rules"] == body["fired_rules"]
    minutes = [a["minutes"] for a in body["alerts"]]
    assert minutes == sorted(minutes)
    assert all(a["expected"] and a["message"] and a["rule_name"] for a in body["alerts"])
    assert counts(app) == before


def test_plt_04_a_replay_uses_the_rules_as_they_are_set_here(
    client: TestClient, app: FastAPI
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    switched = client.patch(f"{API}/rules/DR-024", headers=admin, json={"enabled": False})
    assert switched.status_code == 200, switched.text
    body = client.post(f"{URL}/SC-05/replay", headers=admin).json()
    assert (body["passed"], body["missed_rules"], body["recall"]) == (False, ["DR-024"], 0.5)
    assert body["false_negatives"] == 1


def test_plt_04_a_false_alarm_of_an_expected_rule_is_not_shown_as_expected(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = client.post(f"{URL}/SC-05/replay", headers=analyst).json()
    honest = [a for a in body["alerts"] if a["entity"] == "sharp"]
    assert [(a["rule_id"], a["expected"]) for a in honest] == [("DR-023", False)]
    assert honest[0]["minutes"] < 0  # before the attack began
    assert body["false_positives"] == 1


def test_plt_04_playing_a_scenario_gives_incidents_that_end_a_few_minutes_ago(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    answer = play(client, analyst)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["events"] > 100
    assert body["new_alerts"] >= 4
    assert body["incident_ids"]
    shown = client.get(f"{API}/incidents/{body['incident_ids'][0]}", headers=analyst).json()
    assert shown["severity"] == "critical"
    with session_scope(app.state.session_factory) as session:
        last = session.scalar(select(func.max(EventRecord.ts)))
        assert last is not None
        assert timedelta(0) < datetime.now(UTC) - last < timedelta(minutes=10)
        for model in STORED:
            assert session.scalar(
                select(func.count()).select_from(model).where(model.synthetic.is_(False))
            ) == 0  # fmt: skip


def test_plt_04_playing_twice_adds_nothing_and_shows_the_same_incidents(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    first = play(client, analyst).json()
    before = counts(app)
    second = play(client, analyst).json()
    assert (second["events"], second["new_alerts"]) == (0, 0)
    assert second["incident_ids"] == first["incident_ids"]
    assert counts(app) == before


def test_plt_04_after_a_purge_a_scenario_can_be_played_again(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    first = play(client, analyst).json()
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        PurgeRepository(session).delete_dataset("synthetic", None)
    again = play(client, analyst).json()
    assert (again["events"], again["new_alerts"]) == (first["events"], first["new_alerts"])


def test_plt_04_a_purge_takes_what_playing_put_on_the_lists(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    before = counts(app)
    for name in ("SC-05", "SC-12"):
        assert play(client, analyst, name).status_code < 300
    assert counts(app)[-1] > before[-1]  # the lists: otherwise this shows nothing
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        PurgeRepository(session).delete_dataset("synthetic", None)
    assert counts(app) == before


def test_plt_04_playing_the_normal_week_opens_no_incident(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = play(client, analyst, "SC-12").json()
    assert body["events"] > 1000
    assert body["incident_ids"] == []


def test_plt_04_playing_is_audited_with_who_and_what(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    body = play(client, analyst).json()
    with session_scope(app.state.session_factory) as session:
        [entry] = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "scenario.played")
        )
        assert (entry.target_id, entry.organization_id) == ("SC-02", DEFAULT)
        assert entry.actor_email == "analyst@example.com"
        assert entry.after["events"] == body["events"]


def test_plt_04_a_scenario_is_played_into_the_named_organization_only(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    other = other_organization(app)
    body = play(client, {**analyst, "X-Organization": other}).json()
    assert counts(app, DEFAULT) == [0] * len(STORED)
    assert counts(app, other)[0] == body["events"]
    # The same scenario in two organizations: two sets of events, and neither sees the other's.
    mine = play(client, {**analyst, "X-Organization": DEFAULT}).json()
    assert mine["events"] == body["events"]
    assert not set(mine["incident_ids"]) & set(body["incident_ids"])


def test_plt_04_an_enterprise_admin_plays_into_their_own_organization_whatever_they_name(
    client: TestClient, app: FastAPI
) -> None:
    own = other_organization(app)
    boss = sign_in(client, app, Role.ENTERPRISE, organization=own)
    answer = play(client, {**boss, "X-Organization": DEFAULT})
    assert answer.status_code == 200, answer.text
    assert counts(app, own)[0] == answer.json()["events"] > 100
    assert counts(app, DEFAULT) == [0] * len(STORED)


def test_plt_04_staff_must_name_an_organization_when_there_are_several(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    other_organization(app)
    before = counts(app)
    assert play(client, analyst).status_code == 422  # as for every change of this kind
    assert counts(app) == before


def test_plt_04_nothing_is_played_in_real_data_mode() -> None:
    app = make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)
        app.state.settings = app.state.settings.model_copy(update={"real_data_mode": True})
        answer = play(client, headers)
        assert (answer.status_code, answer.json()["code"]) == (409, "conflict")
        assert counts(app) == [0] * len(STORED)
        assert client.post(f"{URL}/SC-02/replay", headers=headers).status_code == 200


@pytest.mark.parametrize("name", ["SC-99", "sc-02", "SC-02%00", "%27%20OR%201=1", "x" * 3000])
def test_plt_04_an_unknown_scenario_is_not_found(
    client: TestClient, app: FastAPI, analyst: dict[str, str], name: str
) -> None:
    for verb in ("replay", "play"):
        answer = client.post(f"{URL}/{name}/{verb}", headers=analyst)
        assert answer.status_code == 404, answer.text
    assert counts(app) == [0] * len(STORED)


INFORMATION = """
id: MINE
name: Every sign-in
severity: info
type: threshold
match: {action: login, outcome: success}
group_by: actor.id
threshold: 1
window: 1h
"""


def test_plt_04_a_rule_of_ones_own_with_severity_info_counts_as_low(tmp_path: Path) -> None:
    (tmp_path / "mine.yaml").write_text(INFORMATION)
    app = make_app(rules_dir=tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app)
        replayed = client.post(f"{URL}/SC-02/replay", headers=headers)
        assert replayed.status_code == 200, replayed.text
        mine = {a["severity"] for a in replayed.json()["alerts"] if a["rule_id"] == "MINE"}
        assert mine == {"low"}  # as in the list of alerts
        assert play(client, headers).status_code == 200


def test_plt_04_a_fault_of_our_own_is_not_called_an_unknown_scenario(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*_: Any, **__: Any) -> None:
        raise KeyError("something else")

    monkeypatch.setattr(detection, "replay", broken)
    app = make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        answer = client.post(f"{URL}/SC-02/replay", headers=sign_in(client, app))
    assert answer.status_code == 500


@pytest.mark.parametrize("role", list(Role))
def test_plt_04_who_may_list_replay_and_play(client: TestClient, app: FastAPI, role: Role) -> None:
    from trustgrid.auth.permissions import ROLE_PERMISSIONS, Permission

    holds = ROLE_PERMISSIONS[role]
    own = DEFAULT if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
    headers = sign_in(client, app, role, organization=own)
    may_read, may_play = Permission.RULES_READ in holds, Permission.EVENTS_WRITE in holds
    assert client.get(URL, headers=headers).status_code == (200 if may_read else 403)
    replayed = client.post(f"{URL}/SC-05/replay", headers=headers)
    assert replayed.status_code == (200 if may_read else 403)
    assert play(client, headers, "SC-05").status_code == (200 if may_play else 403)


def test_plt_04_nobody_does_it_without_signing_in(client: TestClient) -> None:
    assert client.get(URL).status_code == 401
    assert client.post(f"{URL}/SC-01/replay").status_code == 401
    assert client.post(f"{URL}/SC-01/play").status_code == 401
