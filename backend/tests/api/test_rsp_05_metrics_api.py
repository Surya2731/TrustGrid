"""RSP-05 through the API: the times come from the events and the moves, not from the batch run."""

from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, detect, event, incidents, sign_in, store
from trustgrid.db.models import IncidentRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.event import Geo, Outcome


def metrics(client: TestClient, who: dict[str, str], weeks: int = 4) -> dict[str, object]:
    answer = client.get(f"{API}/incidents/metrics", params={"weeks": weeks}, headers=who)
    assert answer.status_code == 200, answer.text
    found: dict[str, object] = answer.json()
    return found


def test_rsp_05_nothing_yet_is_null_and_never_zero(client: TestClient, app: FastAPI) -> None:
    found = metrics(client, sign_in(client, app))
    assert (found["mttd_minutes"], found["mttr_minutes"], found["detected"]) == (None, None, 0)
    weeks = found["weeks"]
    assert isinstance(weeks, list)
    assert len(weeks) == 4
    assert all(w["mttd_minutes"] is None and w["mttr_minutes"] is None for w in weeks)


def test_rsp_05_t01_t02_from_events_to_containment(client: TestClient, app: FastAPI) -> None:
    who = sign_in(client, app)
    now = datetime.now(UTC)
    start = now - timedelta(hours=2)

    def at(minutes: float) -> datetime:
        return start + timedelta(minutes=minutes)

    deny = "user_mfa_okta_verify_deny_push"
    prompts = [event(at(n), "ann", deny, outcome=Outcome.FAILURE) for n in range(4)]
    store(app, [*prompts, event(at(4), "ann", "login")])  # DR-002 fires at minute four
    detect(app, now=now)
    [incident] = incidents(client, who)
    assert metrics(client, who)["mttd_minutes"] == 4  # though the batch ran two hours later
    assert metrics(client, who)["mttr_minutes"] is None

    for status in ("investigating", "contained"):
        client.patch(f"{API}/incidents/{incident['id']}", json={"status": status}, headers=who)
    with session_scope(app.state.session_factory) as session:
        row = session.get_one(IncidentRecord, incident["id"])
        assert row.contained_at is not None
        row.contained_at = row.detected_at + timedelta(minutes=26)
    found = metrics(client, who)
    assert (found["mttr_minutes"], found["contained"], found["open_incidents"]) == (26, 1, 1)


def test_rsp_05_the_owners_own_sign_in_is_not_time_we_took(
    client: TestClient, app: FastAPI
) -> None:
    """A stolen session: its alert begins with the owner, three hours before the thief."""
    who = sign_in(client, app)
    now = datetime.now(UTC)
    owner, thief = now - timedelta(hours=5), now - timedelta(hours=2)
    more = {"session_id": "s-1"}
    store(
        app,
        [
            event(owner, "ann", "login", geo=Geo(country="US"), device_id="ws-ann", **more),
            event(thief, "ann", "login", geo=Geo(country="RO"), device_id="fp-1", **more),
        ],
    )
    detect(app, now=now)
    [incident] = incidents(client, who)
    assert datetime.fromisoformat(incident["first_seen"]) == owner
    assert metrics(client, who)["mttd_minutes"] == 0

    detail = client.get(f"{API}/incidents/{incident['id']}", headers=who).json()
    assert datetime.fromisoformat(detail["compromised_at"]) == thief
    for alert in detail["alerts"]:
        body = {"status": "dismissed", "reason": "They were travelling"}
        client.patch(f"{API}/alerts/{alert['id']}", headers=who, json=body)
    assert metrics(client, who)["mttd_minutes"] == 180  # no compromise: from the first event
