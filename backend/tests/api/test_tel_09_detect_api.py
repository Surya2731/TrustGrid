"""TEL-09 through the API: run detection by hand, and the most urgent alert first."""

from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import make_app
from incident_helpers import (
    API,
    alerts,
    escalation,
    event,
    failed_logins,
    machine_login,
    sign_in,
    store,
)
from trustgrid.schemas.user import Role

COUNTS = ("new_alerts", "updated_alerts", "new_incidents", "updated_incidents")


def test_tel_09_detect_covers_the_organization_asked_for_or_all(
    client: TestClient, app: FastAPI
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    when = datetime.now(UTC) - timedelta(hours=1)
    store(app, machine_login(when))
    store(app, machine_login(when), other)

    def run(headers: dict[str, str]) -> tuple[int, ...]:
        found = client.post(f"{API}/alerts/detect", headers={**admin, **headers})
        assert found.status_code == 200, found.text
        return tuple(found.json()[name] for name in COUNTS)

    assert run({"X-Organization": other}) == (1, 0, 1, 0)
    assert {a["organization_id"] for a in alerts(client, admin)} == {other}
    assert run({}) == (1, 0, 1, 0)  # the other one, which was not looked at yet
    assert run({}) == (0, 0, 0, 0)


def test_tel_09_t02_the_most_urgent_alert_is_listed_first_with_its_reasons(
    client: TestClient, app: FastAPI
) -> None:
    who = sign_in(client, app)
    when = datetime.now(UTC) - timedelta(hours=1)
    store(app, [*failed_logins(when, "ann"), *machine_login(when, "svc-a"),
                *escalation(when, "root-admin")])  # fmt: skip
    client.post(f"{API}/alerts/detect", headers=who)
    found = alerts(client, who)
    assert [a["severity"] for a in found] == ["critical", "high", "medium"]
    for alert in found:
        assert alert["priority"] == min(100, sum(r["points"] for r in alert["priority_reasons"]))
        assert alert["priority_reasons"][0]["text"].startswith("Severity of the rule")


def test_tel_09_it_says_when_there_were_too_many_events_to_read() -> None:
    app = make_app(detect_max_events=1000)
    with TestClient(app) as client:
        who = sign_in(client, app)
        when = datetime.now(UTC) - timedelta(hours=1)
        store(app, [event(when, f"p{n}", "view") for n in range(1001)])
        found = client.post(f"{API}/alerts/detect", headers=who).json()
    assert (found["scanned_events"], found["truncated"]) == (1000, True)
