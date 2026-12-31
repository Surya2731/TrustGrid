"""TEL-06, TEL-07: the coverage routes and the surfaces of an incident, over stored events."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import (
    API,
    DEFAULT,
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
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.rule_setting_repository import RuleSettingRepository
from trustgrid.db.session import session_scope
from trustgrid.schemas.event import Event, SourceType, Surface, Target
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role

ATTACK, SURFACES = f"{API}/coverage/attack", f"{API}/coverage/surfaces"


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> dict[str, str]:
    return sign_in(client, app)


def other_organization(app: FastAPI) -> str:
    with session_scope(app.state.session_factory) as session:
        return OrganizationRepository(session).add(Organization(name="Fabrikam")).id


def get(client: TestClient, url: str, headers: dict[str, str]) -> dict[str, Any]:
    answer = client.get(url, headers=headers)
    assert answer.status_code == 200, answer.text
    found: dict[str, Any] = answer.json()
    return found


def technique(found: dict[str, Any], name: str) -> dict[str, Any]:
    return next(t for t in found["techniques"] if t["id"] == name)


def surface(found: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in found["surfaces"] if s["surface"] == name)


def remote_tool(when: datetime, host: str = "ws-1") -> Event:
    """DR-018, high, endpoint: one event."""
    return event(
        when, "ann", "software_installed", source_type=SourceType.ENDPOINT, source_id="edr",
        surface=Surface.ENDPOINT, device_id=host, attributes={"product": "AnyDesk"},
        target=Target(type="software", id="AnyDesk"),
    )  # fmt: skip


@pytest.mark.parametrize("url", [ATTACK, SURFACES])
def test_tel_06_tel_07_who_may_read_coverage(client: TestClient, app: FastAPI, url: str) -> None:
    from trustgrid.auth.permissions import ROLE_PERMISSIONS, Permission

    assert client.get(url).status_code == 401
    for role in Role:
        mine = None if role not in ORGANIZATION_ROLES else DEFAULT
        expected = 200 if Permission.INCIDENTS_READ in ROLE_PERMISSIONS[role] else 403
        assert client.get(url, headers=sign_in(client, app, role, mine)).status_code == expected


def test_tel_06_the_matrix_follows_logs_and_switches(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    now = datetime.now(UTC)
    empty = get(client, ATTACK, staff)
    assert (empty["covered"], empty["top_covered"], empty["top_total"]) == (0, 0, 31)
    assert empty["total"] == len(empty["techniques"])
    assert technique(empty, "T1566")["status"] == "gap"
    assert technique(empty, "T1562")["status"] == "no_data"
    assert "cloud_audit" in technique(empty, "T1562")["missing_sources"]

    store(app, logging_off(now - timedelta(days=2)))
    detect(app, now=now)
    found = get(client, ATTACK, staff)
    row = technique(found, "T1562")
    assert (row["status"], row["alerts_30d"], row["top"]) == ("covered", 1, True)
    assert {r["id"] for r in row["rules"]} == {"DR-016", "DR-016B"}
    assert found["covered"] > 0
    assert found["rules_without_technique"] == []

    with session_scope(app.state.session_factory) as session:
        for rule_id in ("DR-016", "DR-016B"):
            RuleSettingRepository(session).save(rule_id, enabled=False, params=None, user_id="u")
    row = technique(get(client, ATTACK, staff), "T1562")
    assert (row["status"], [r["enabled"] for r in row["rules"]]) == ("off", [False, False])


def test_tel_07_logs_older_than_30_days_do_not_count(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    now = datetime.now(UTC)
    store(app, [*logging_off(now - timedelta(days=31)), *machine_login(now - timedelta(days=29))])
    found = get(client, SURFACES, staff)
    assert (found["covered"], found["total"], found["score"]) == (1, 11, 9)
    assert "cloud" in found["blind_spots"]
    assert "identity" not in found["blind_spots"]
    identity = surface(found, "identity")
    assert (identity["events_30d"], identity["sources"]) == (1, ["okta"])
    assert identity["rules"] > 5
    assert technique(get(client, ATTACK, staff), "T1490")["status"] == "no_data"


def test_tel_06_tel_07_nothing_of_another_organization(client: TestClient, app: FastAPI) -> None:
    now = datetime.now(UTC)
    other = other_organization(app)
    store(app, logging_off(now - timedelta(hours=5)), other)
    detect(app, other, now=now)
    theirs = sign_in(client, app, Role.ENTERPRISE, DEFAULT, "own@example.com")
    found = get(client, SURFACES, theirs)
    assert (found["covered"], surface(found, "cloud")["incidents_30d"]) == (0, 0)
    assert sum(t["alerts_30d"] for t in get(client, ATTACK, theirs)["techniques"]) == 0
    mine = sign_in(client, app, Role.ENTERPRISE, other, "other@example.com")
    cloud = surface(get(client, SURFACES, mine), "cloud")
    assert (cloud["covered"], cloud["incidents_30d"], cloud["sources"]) == (True, 1, ["aws"])


def test_tel_07_t01_t02_the_surfaces_of_an_incident(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    start = NOW - timedelta(hours=8)
    store(
        app,
        [
            *machine_login(start, device_id="ws-1"),
            remote_tool(start + timedelta(minutes=5)),
            *logging_off(start + timedelta(minutes=10)),
            # Somebody else's, an hour later: the logs were there. The day before does not count.
            event(start + timedelta(hours=1), "bob", "get", source_type=SourceType.PROXY,
                  source_id="squid", surface=Surface.NETWORK),
            event(start - timedelta(days=1), "bob", "file_download",
                  source_type=SourceType.SAAS_AUDIT, source_id="m365", surface=Surface.SAAS),
        ],
    )  # fmt: skip
    other = other_organization(app)
    build = event(start, "ci", "x", source_type=SourceType.BUILD, surface=Surface.BUILD)
    store(app, [build], other)
    detect(app)
    [found] = incidents(client, staff)
    shown = get(client, f"{API}/incidents/{found['id']}", staff)["surface_coverage"]
    assert len(shown) == 11
    assert {s["surface"] for s in shown if s["seen"]} == {"identity", "endpoint", "cloud"}
    assert {s["surface"] for s in shown if s["logs"]} == {
        "identity", "endpoint", "cloud", "network",
    }  # fmt: skip
    assert next(s["label"] for s in shown if s["surface"] == "saas") == "SaaS apps"


def test_tel_09_stored_detection_uses_the_lists_of_its_own_organization(
    client: TestClient, app: FastAPI, staff: dict[str, str]
) -> None:
    other = other_organization(app)
    url = f"{API}/reference-lists/approved_remote_tools/entries"
    boss = sign_in(client, app, Role.ADMIN)
    for organization, value in ((DEFAULT, "anydesk"),):
        headers = {**boss, "X-Organization": organization}
        answer = client.post(url, headers=headers, json={"value": value})
        assert answer.status_code == 201, answer.text
    for organization in (DEFAULT, other):
        store(app, [remote_tool(NOW - timedelta(hours=3))], organization)
        detect(app, organization)
    assert [a["organization_id"] for a in alerts(client, staff, rule_id="DR-018")] == [other]
