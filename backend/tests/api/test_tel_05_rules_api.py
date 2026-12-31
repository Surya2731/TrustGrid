"""TEL-05: list, validate, change and try the detection rules."""

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.db.models import RuleSettingRecord
from trustgrid.db.session import session_scope
from trustgrid.detect.store import RuleStore
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
RULES = f"{API}/rules"
BUILTIN = Path(__file__).parent.parent.parent / "src" / "trustgrid" / "detect" / "builtin"
SHIPPED = {
    "DR-001", "DR-002", "DR-003", "DR-003B", "DR-004", "DR-005", "DR-005B",
    "DR-006", "DR-007", "DR-007B", "DR-008", "DR-009", "DR-010", "DR-010B",
    "DR-011", "DR-012", "DR-013", "DR-013B", "DR-014", "DR-014B", "DR-015", "DR-015B",
    "DR-016", "DR-016B", "DR-017", "DR-018", "DR-019", "DR-020", "DR-021",
    "DR-022", "DR-022B", "DR-023", "DR-024", "DR-025", "DR-026", "DR-026B", "DR-027",
    "DR-027B", "DR-027C", "DR-027D", "DR-028", "DR-030", "DR-031", "DR-031B", "DR-031C",
}  # fmt: skip


def login(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    organization = DEFAULT_ORGANIZATION_ID if role is Role.CUSTOMER else None
    add_user(app, email=email, role=role, organization_id=organization)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ADMIN)


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login(client, app, Role.ANALYST)


@pytest.fixture(autouse=True)
def own_rules(app: FastAPI, tmp_path: Path) -> Path:
    """Shipped rules plus an empty folder of the test's own."""
    folder = tmp_path / "rules"
    folder.mkdir()
    app.state.rule_store = RuleStore(BUILTIN, folder)
    return folder


def failed_logins(client: TestClient, headers: dict[str, str], count: int, when: datetime) -> None:
    lines = [
        {
            "uuid": f"f-{n}",
            "published": (when + timedelta(seconds=n * 15)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "eventType": "user.session.start",
            "actor": {"id": "00ubrute", "type": "User", "alternateId": "brute@example.test"},
            "client": {"ipAddress": "203.0.113.50"},
            "outcome": {"result": "FAILURE"},
        }
        for n in range(count)
    ]
    response = client.post(
        f"{API}/events/ingest",
        params={"parser": "okta", "source_id": "okta-prod"},
        content=json.dumps(lines),
        headers={**headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 202
    assert response.json()["accepted"] == count


def by_id(client: TestClient, headers: dict[str, str]) -> dict[str, dict]:  # type: ignore[type-arg]
    return {r["id"]: r for r in client.get(RULES, headers=headers).json()["items"]}


# list ----------------------------------------------------------------------------------------
def test_tel_05_the_rules_are_listed_with_their_status(
    client: TestClient, analyst: dict[str, str]
) -> None:
    response = client.get(RULES, headers=analyst)

    assert response.status_code == 200
    body = response.json()
    assert {r["id"] for r in body["items"]} == SHIPPED | {"DR-029"}  # not a file
    assert body["problems"] == []
    brute = by_id(client, analyst)["DR-007"]
    assert brute["enabled"] is True
    assert brute["source"] == "builtin"
    assert brute["tuned"] is False
    assert brute["params"] == {"threshold": 10, "window": "5m"}
    assert brute["detection_id"] == "DR-007"
    assert brute["technique"].startswith("T1110")
    assert len(brute["version"]) == 12


@pytest.mark.parametrize("role", [Role.ADMIN, Role.ANALYST, Role.VIEWER, Role.AUDITOR])
def test_tel_05_staff_roles_can_read_the_rules(
    client: TestClient, app: FastAPI, role: Role
) -> None:
    assert client.get(RULES, headers=login(client, app, role)).status_code == 200


def test_tel_05_a_customer_and_an_anonymous_caller_cannot_read_them(
    client: TestClient, app: FastAPI
) -> None:
    assert client.get(RULES).status_code == 401
    assert client.get(RULES, headers=login(client, app, Role.CUSTOMER)).status_code == 403


# validate ------------------------------------------------------------------------------------
GOOD = (
    "id: X-1\nname: Test\nseverity: low\ntype: threshold\nmatch: {action: login}\n"
    "threshold: 3\nwindow: 1m\n"
)


def test_tel_05_validate_says_a_good_rule_is_good_and_stores_nothing(
    client: TestClient, admin: dict[str, str], own_rules: Path
) -> None:
    response = client.post(f"{RULES}/validate", json={"yaml": GOOD}, headers=admin)

    assert response.status_code == 200
    assert response.json() == {
        "valid": True,
        "errors": [],
        "rule": {
            "id": "X-1", "name": "Test", "type": "threshold", "severity": "low", "technique": "",
        },
    }  # fmt: skip
    assert list(own_rules.iterdir()) == []
    assert "X-1" not in by_id(client, admin)


def test_tel_05_t03_validate_returns_the_line_of_each_problem(
    client: TestClient, admin: dict[str, str]
) -> None:
    bad = GOOD.replace("threshold: 3", "threshold: many")

    body = client.post(f"{RULES}/validate", json={"yaml": bad}, headers=admin).json()

    assert body["valid"] is False
    assert body["rule"] is None
    assert [(e["line"], e["path"]) for e in body["errors"]] == [(6, "threshold")]
    broken = client.post(f"{RULES}/validate", json={"yaml": "match: [a"}, headers=admin).json()
    assert broken["valid"] is False
    assert broken["errors"][0]["line"] >= 1


def test_tel_05_only_an_admin_can_validate_or_change(
    client: TestClient, analyst: dict[str, str]
) -> None:
    assert client.post(f"{RULES}/validate", json={"yaml": GOOD}, headers=analyst).status_code == 403
    assert (
        client.patch(f"{RULES}/DR-007", json={"enabled": False}, headers=analyst).status_code == 403
    )


# change --------------------------------------------------------------------------------------
def test_tel_05_an_admin_turns_a_rule_off_and_back_on(
    client: TestClient, admin: dict[str, str]
) -> None:
    off = client.patch(f"{RULES}/DR-007", json={"enabled": False}, headers=admin)

    assert off.status_code == 200
    assert off.json()["enabled"] is False
    assert off.json()["default_enabled"] is True
    assert by_id(client, admin)["DR-007"]["enabled"] is False
    on = client.patch(f"{RULES}/DR-007", json={"enabled": True}, headers=admin)
    assert on.json()["enabled"] is True


def test_tel_05_a_rule_can_be_tuned_and_the_change_is_checked(
    client: TestClient, admin: dict[str, str]
) -> None:
    tuned = client.patch(
        f"{RULES}/DR-007", json={"params": {"threshold": 3, "window": "2m"}}, headers=admin
    ).json()

    assert tuned["params"] == {"threshold": 3, "window": "2m"}
    assert tuned["tuned"] is True
    assert tuned["defaults"] == {"threshold": 10, "window": "5m"}
    for bad in ({"threshold": 0}, {"window": "soon"}, {"sigma": 3}, {"match": "x"}):
        response = client.patch(f"{RULES}/DR-007", json={"params": bad}, headers=admin)
        assert response.status_code == 422, bad
    assert (
        by_id(client, admin)["DR-007"]["params"]["threshold"] == 3
    )  # refused edits changed nothing


def test_tel_05_reset_goes_back_to_the_rule_file(
    client: TestClient, admin: dict[str, str], app: FastAPI
) -> None:
    client.patch(
        f"{RULES}/DR-007", json={"enabled": False, "params": {"threshold": 3}}, headers=admin
    )

    reset = client.patch(f"{RULES}/DR-007", json={"reset": True}, headers=admin).json()

    assert reset["enabled"] is True
    assert reset["tuned"] is False
    with session_scope(app.state.session_factory) as session:
        assert session.get(RuleSettingRecord, "DR-007") is None  # nothing left stored
    mixed = client.patch(f"{RULES}/DR-007", json={"reset": True, "enabled": False}, headers=admin)
    assert mixed.status_code == 422


def test_tel_05_an_unknown_rule_is_not_found(client: TestClient, admin: dict[str, str]) -> None:
    assert client.patch(f"{RULES}/NOPE", json={"enabled": False}, headers=admin).status_code == 404
    assert client.get(f"{RULES}/NOPE/alerts", headers=admin).status_code == 404


def test_tel_05_a_change_is_in_the_audit_log_with_before_and_after(
    client: TestClient, admin: dict[str, str]
) -> None:
    client.patch(
        f"{RULES}/DR-007", json={"params": {"threshold": 4}, "enabled": False}, headers=admin
    )

    rows = client.get(f"{API}/audit", headers=admin, params={"action": "rule.updated"}).json()

    (row,) = rows["items"]
    assert (row["target_type"], row["target_id"]) == ("rule", "DR-007")
    assert row["before"] == {"enabled": True, "params": {}}
    assert row["after"] == {"enabled": False, "params": {"threshold": 4}}


def test_tel_05_a_saved_change_that_no_longer_fits_is_ignored_and_says_so(
    client: TestClient, admin: dict[str, str], app: FastAPI
) -> None:
    with session_scope(app.state.session_factory) as session:
        session.add(
            RuleSettingRecord(
                rule_id="DR-007", enabled=None, params={"sigma": 9}, updated_at=datetime.now(UTC)
            )
        )

    rule = by_id(client, admin)["DR-007"]

    assert rule["params"]["threshold"] == 10
    assert rule["tuned"] is False
    assert "ignored" in rule["problem"]


# hot reload (T06), bad files, own rules --------------------------------------------------------
def test_tel_05_t06_a_rule_file_edited_on_disk_is_live_without_a_restart(
    client: TestClient, admin: dict[str, str], own_rules: Path
) -> None:
    (own_rules / "mine.yaml").write_text(GOOD)
    first = by_id(client, admin)["X-1"]
    assert first["source"] == "custom"
    assert first["params"]["threshold"] == 3

    path = own_rules / "mine.yaml"
    path.write_text(GOOD.replace("threshold: 3", "threshold: 8"))
    stat = path.stat()
    import os

    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))
    second = by_id(client, admin)["X-1"]

    assert second["params"]["threshold"] == 8
    assert second["version"] != first["version"]


def test_tel_05_a_broken_file_is_listed_with_its_line_and_the_rest_keep_working(
    client: TestClient, admin: dict[str, str], own_rules: Path
) -> None:
    (own_rules / "broken.yaml").write_text(GOOD.replace("window: 1m", "window: whenever"))

    body = client.get(RULES, headers=admin).json()

    assert {r["id"] for r in body["items"]} == SHIPPED | {"DR-029"}  # not a file
    (problem,) = body["problems"]
    assert problem["file"] == "broken.yaml"
    assert problem["source"] == "custom"
    assert [(e["line"], e["path"]) for e in problem["errors"]] == [(7, "window")]


def test_tel_05_a_rule_of_your_own_with_a_shipped_id_replaces_it(
    client: TestClient, admin: dict[str, str], own_rules: Path
) -> None:
    (own_rules / "mine.yaml").write_text(GOOD.replace("X-1", "DR-007"))

    rule = by_id(client, admin)["DR-007"]

    assert rule["source"] == "custom"
    assert rule["params"]["threshold"] == 3


# alerts --------------------------------------------------------------------------------------
def test_tel_05_alerts_come_from_the_events_held_one_per_episode(
    client: TestClient, analyst: dict[str, str]
) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    failed_logins(client, analyst, 40, now - timedelta(hours=2))

    body = client.get(f"{RULES}/DR-007/alerts", headers=analyst).json()

    assert body["enabled"] is True
    assert body["scanned_events"] == 40
    assert body["truncated"] is False
    (alert,) = body["alerts"]
    assert alert["entity"] == "brute"  # the account, however the log writes it
    assert alert["count"] == 40
    assert alert["severity"] == "medium"
    assert alert["rule_version"] == by_id(client, analyst)["DR-007"]["version"]
    assert alert["organization_id"] == DEFAULT_ORGANIZATION_ID
    assert len(alert["event_ids"]) == 25
    assert client.get(f"{RULES}/DR-001/alerts", headers=analyst).json()["alerts"] == []


def test_tel_05_a_rule_that_is_off_raises_nothing_and_tuning_changes_what_fires(
    client: TestClient, admin: dict[str, str]
) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    failed_logins(client, admin, 6, now - timedelta(hours=1))
    url = f"{RULES}/DR-007/alerts"
    assert client.get(url, headers=admin).json()["alerts"] == []  # 6 < 10

    client.patch(f"{RULES}/DR-007", json={"params": {"threshold": 5}}, headers=admin)
    assert len(client.get(url, headers=admin).json()["alerts"]) == 1

    client.patch(f"{RULES}/DR-007", json={"enabled": False}, headers=admin)
    off = client.get(url, headers=admin).json()
    assert off["enabled"] is False
    assert off["alerts"] == []
    assert off["scanned_events"] == 0


def test_tel_05_the_period_is_checked_and_limits_what_is_reported(
    client: TestClient, analyst: dict[str, str]
) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    failed_logins(client, analyst, 12, now - timedelta(days=3))
    url = f"{RULES}/DR-007/alerts"

    assert len(client.get(url, headers=analyst).json()["alerts"]) == 1
    recent = {"since": (now - timedelta(days=1)).isoformat()}
    assert client.get(url, headers=analyst, params=recent).json()["alerts"] == []
    backwards = {"since": now.isoformat(), "until": (now - timedelta(days=1)).isoformat()}
    assert client.get(url, headers=analyst, params=backwards).status_code == 422
    huge = {"since": (now - timedelta(days=400)).isoformat()}
    assert client.get(url, headers=analyst, params=huge).status_code == 422


def test_tel_05_one_organizations_events_do_not_add_up_with_anothers(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    from trustgrid.db.models import OrganizationRecord

    with session_scope(app.state.session_factory) as session:
        session.add(
            OrganizationRecord(
                id="org-b",
                name="Org B",
                active=True,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
    now = datetime.now(UTC).replace(microsecond=0)
    start = now - timedelta(hours=1)
    failed_logins(client, {**analyst, "X-Organization": DEFAULT_ORGANIZATION_ID}, 6, start)
    other = {**analyst, "X-Organization": "org-b"}
    lines = [
        {
            "uuid": f"b-{n}",
            "published": (start + timedelta(seconds=n * 15 + 7)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "eventType": "user.session.start",
            "actor": {"id": "00ubrute", "type": "User", "alternateId": "brute@example.test"},
            "outcome": {"result": "FAILURE"},
        }
        for n in range(6)
    ]
    client.post(
        f"{API}/events/ingest",
        params={"parser": "okta", "source_id": "okta-b"},
        content=json.dumps(lines),
        headers={**other, "Content-Type": "application/json"},
    )

    body = client.get(f"{RULES}/DR-007/alerts", headers=analyst).json()

    assert body["scanned_events"] == 12
    assert body["alerts"] == []


@pytest.mark.parametrize(
    ("rule_id", "good", "bad"),
    [
        (
            "DR-016B",
            {"hours": "08:00-18:00", "time_zone": "Europe/Berlin"},
            {"time_zone": "Mars/X"},
        ),
        ("DR-016B", {"days": "mon-sat"}, {"hours": "late"}),
        ("DR-014", {"threshold": 5_000_000, "window": "1h"}, {"threshold": 0}),
        ("DR-019", {"history": "7d"}, {"history": "1d"}),
        ("DR-026", {"above_peak": 10, "min_count": 1000}, {"above_peak": 0}),
        ("DR-018", {"window": "2h"}, {"hours": "08:00-18:00"}),  # it has none to tune
    ],
)
def test_tel_05_the_numbers_of_the_new_kinds_of_rule_can_be_tuned(
    client: TestClient,
    admin: dict[str, str],
    rule_id: str,
    good: dict[str, Any],
    bad: dict[str, Any],
) -> None:
    before = by_id(client, admin)[rule_id]["params"]

    assert (
        client.patch(f"{RULES}/{rule_id}", json={"params": bad}, headers=admin).status_code == 422
    )
    assert by_id(client, admin)[rule_id]["params"] == before
    answer = client.patch(f"{RULES}/{rule_id}", json={"params": good}, headers=admin)
    assert answer.status_code == 200, answer.text
    assert by_id(client, admin)[rule_id]["params"] == {**before, **good}


def test_tel_05_a_hostile_rule_text_is_refused_quickly(
    client: TestClient, admin: dict[str, str]
) -> None:
    before = time.process_time()
    for text in ("[" * 3000, "[" * 60_000, "- " * 8000):
        answer = client.post(f"{RULES}/validate", json={"yaml": text}, headers=admin)
        assert answer.status_code == 200, answer.text
        assert answer.json()["valid"] is False
    assert time.process_time() - before < 5  # the first alone took fifteen seconds
