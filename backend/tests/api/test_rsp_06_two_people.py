"""RSP-06: two people with one incident open. Who comes second is told, and overwrites nothing."""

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
    detect,
    escalation,
    incidents,
    kept,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from trustgrid.db.models import IncidentRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
Json = dict[str, Any]
Headers = dict[str, str]


@pytest.fixture
def ann(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, email="ann@example.com")


@pytest.fixture
def bob(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, email="bob@example.com")


@pytest.fixture
def incident(client: TestClient, app: FastAPI, ann: Headers) -> str:
    store(app, machine_login(T))
    detect(app)
    return str(incidents(client, ann)[0]["id"])


def seen(client: TestClient, who: Headers, incident: str) -> str:
    return str(kept(client, who, incident)["updated_at"])


def patch(client: TestClient, who: Headers, incident: str, want: int = 200, **body: Any) -> Json:
    answer = client.patch(f"{API}/incidents/{incident}", json=body, headers=who)
    assert answer.status_code == want, answer.text
    found: Json = answer.json()
    return found


def person(app: FastAPI, name: str) -> str:
    return str(add_user(app, email=f"{name}@example.com", role=Role.ANALYST))


def test_rsp_06_the_second_of_two_assignments_is_refused_and_told_of_the_first(
    client: TestClient, app: FastAPI, ann: Headers, bob: Headers, incident: str
) -> None:
    carl, dora = person(app, "carl"), person(app, "dora")
    both = seen(client, ann, incident)
    patch(client, ann, incident, assignee_id=carl, seen_updated_at=both)
    before = kept(client, ann, incident)

    refused = patch(
        client, bob, incident, 409, assignee_id=dora, title="Bob's", seen_updated_at=both
    )
    assert refused["code"] == "incident_changed"
    assert "Nothing was saved" in refused["message"]
    [change] = refused["details"]["changes"]
    assert change["field"] == "assignee_id"
    assert change["text"] == "Given to carl@example.com"
    assert change["author_email"] == "ann@example.com"
    assert refused["details"]["updated_at"] == before["updated_at"]
    assert kept(client, ann, incident) == before  # the title was not saved either

    # having looked again, it goes through
    patch(client, bob, incident, assignee_id=dora, seen_updated_at=before["updated_at"])


@pytest.mark.parametrize(
    ("first", "second", "field"),
    [
        ({"status": "investigating"}, {"status": "contained"}, "status"),
        ({"title": "Ann's"}, {"title": "Bob's"}, "title"),
        (
            {"status": "closed", "resolution": "Ann's"},
            {"status": "closed", "resolution": "Bob's"},
            "status",
        ),
    ],
)
def test_rsp_06_each_field_is_watched(
    client: TestClient,
    ann: Headers,
    bob: Headers,
    incident: str,
    first: Json,
    second: Json,
    field: str,
) -> None:
    both = seen(client, ann, incident)
    patch(client, ann, incident, **first)
    before = kept(client, ann, incident)
    refused = patch(client, bob, incident, 409, **second, seen_updated_at=both)
    assert refused["code"] == "incident_changed"
    assert [c["field"] for c in refused["details"]["changes"]] == [field]
    assert kept(client, ann, incident) == before


def test_rsp_06_a_changed_resolution_is_watched(
    client: TestClient, ann: Headers, bob: Headers, incident: str
) -> None:
    patch(client, ann, incident, status="closed", resolution="First")
    both = seen(client, ann, incident)
    patch(client, ann, incident, resolution="Second")
    refused = patch(client, bob, incident, 409, resolution="Third", seen_updated_at=both)
    assert [c["field"] for c in refused["details"]["changes"]] == ["resolution"]


def test_rsp_06_only_the_fields_that_are_sent_count(
    client: TestClient, app: FastAPI, ann: Headers, bob: Headers, incident: str
) -> None:
    both = seen(client, ann, incident)
    patch(client, ann, incident, status="investigating", title="Ann's")
    client.post(f"{API}/incidents/{incident}/notes", json={"text": "Called"}, headers=ann)
    after = patch(client, bob, incident, assignee_id=person(app, "carl"), seen_updated_at=both)
    assert (after["status"], after["title"]) == ("investigating", "Ann's")
    assert after["assignee_email"] == "carl@example.com"


def test_rsp_06_a_new_alert_does_not_block_a_person(
    client: TestClient, app: FastAPI, ann: Headers, incident: str
) -> None:
    before = kept(client, ann, incident)
    store(app, [*logging_off(T + timedelta(minutes=5)), *escalation(T + timedelta(minutes=9))])
    detect(app)
    now = kept(client, ann, incident)
    assert now["alert_count"] > before["alert_count"]
    old = before["updated_at"]
    body: Json = {"assignee_id": person(app, "carl"), "status": "investigating", "title": "Mine"}
    assert patch(client, ann, incident, **body, seen_updated_at=old)["title"] == "Mine"


def test_rsp_06_who_closes_what_went_on_meanwhile_is_told(
    client: TestClient, app: FastAPI, ann: Headers, incident: str
) -> None:
    """TRUSTGRID takes "contained" back when activity goes on: that is a field that was sent."""
    patch(client, ann, incident, status="investigating")
    both = patch(client, ann, incident, status="contained")["updated_at"]
    with session_scope(app.state.session_factory) as session:
        session.get_one(IncidentRecord, incident).contained_at = T + timedelta(minutes=40)
    store(app, escalation(T + timedelta(minutes=70)))
    detect(app)
    closing = {"status": "closed", "resolution": "Over", "seen_updated_at": both}
    refused = patch(client, ann, incident, 409, **closing)
    [change] = refused["details"]["changes"]
    assert (change["field"], change["author_email"]) == ("status", None)
    assert "after it was contained" in change["text"]
    patch(client, ann, incident, assignee_id=person(app, "carl"), seen_updated_at=both)
    patch(client, ann, incident, **{**closing, "seen_updated_at": seen(client, ann, incident)})


def test_rsp_06_sending_what_is_there_already_is_no_conflict(
    client: TestClient, app: FastAPI, ann: Headers, bob: Headers, incident: str
) -> None:
    """Both gave it to the same person, or an answer got lost and the same is sent again."""
    carl = person(app, "carl")
    both = seen(client, ann, incident)
    first = patch(client, ann, incident, assignee_id=carl, seen_updated_at=both)
    again = patch(client, bob, incident, assignee_id=carl, seen_updated_at=both)
    assert again["activity"] == first["activity"]


def test_rsp_06_without_the_time_it_works_as_before(
    client: TestClient, ann: Headers, bob: Headers, incident: str
) -> None:
    patch(client, ann, incident, title="Ann's")
    assert patch(client, bob, incident, title="Bob's")["title"] == "Bob's"
    assert patch(client, bob, incident, title="Bob", seen_updated_at=None)["title"] == "Bob"


def test_rsp_06_an_organization_is_told_as_much_as_it_may_see(
    client: TestClient, app: FastAPI, ann: Headers, incident: str
) -> None:
    boss = sign_in(client, app, Role.ENTERPRISE, DEFAULT, "boss@own.test")
    both = seen(client, boss, incident)
    patch(client, ann, incident, assignee_id=person(app, "carl"))
    refused = client.patch(
        f"{API}/incidents/{incident}",
        json={"assignee_id": "", "seen_updated_at": both},
        headers=boss,
    )
    assert refused.status_code == 409
    [change] = refused.json()["details"]["changes"]
    assert (change["author_email"], change["text"]) == ("Platform team", "Given to Platform team")
    assert "example.com" not in refused.text


def test_rsp_06_another_organizations_incident_is_not_found_whatever_was_seen(
    client: TestClient, app: FastAPI, ann: Headers, incident: str
) -> None:
    admin = sign_in(client, app, Role.ADMIN)
    other = client.post(f"{API}/organizations", json={"name": "B"}, headers=admin).json()["id"]
    stranger = sign_in(client, app, Role.ENTERPRISE, other)
    patch(client, ann, incident, title="Ann's")
    old = "2020-01-01T00:00:00Z"
    patch(client, stranger, incident, 404, title="Mine", seen_updated_at=old)


def test_rsp_06_odd_times_are_refused_and_a_time_without_a_zone_is_utc(
    client: TestClient, ann: Headers, bob: Headers, incident: str
) -> None:
    both = seen(client, ann, incident)
    assert both.endswith("Z")
    patch(client, ann, incident, title="Ann's")
    for odd in ("yesterday", "", "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-12:00"):
        patch(client, bob, incident, 422, title="Bob's", seen_updated_at=odd)
    bare = both.removesuffix("Z")
    refused = patch(client, bob, incident, 409, title="Bob's", seen_updated_at=bare)
    assert refused["code"] == "incident_changed"


def test_rsp_06_what_was_seen_last_is_never_older_than_a_change(
    client: TestClient, app: FastAPI, ann: Headers, bob: Headers, incident: str
) -> None:
    """Detection can start before a person's change and finish after it. The time of the incident
    does not go back then, or that person's next change would be refused because of their own."""
    changed = patch(client, ann, incident, title="Ann's")["updated_at"]
    store(app, logging_off(T + timedelta(minutes=5)))
    detect(app)  # its clock says the day before
    now = seen(client, ann, incident)
    assert now >= changed
    patch(client, ann, incident, title="Ann's own", seen_updated_at=now)


def test_rsp_06_the_list_says_when_an_incident_last_changed(
    client: TestClient, ann: Headers, incident: str
) -> None:
    assert incidents(client, ann)[0]["updated_at"] == seen(client, ann, incident)
