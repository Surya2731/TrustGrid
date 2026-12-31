"""RSP-06: people and detection acting at the same moment, on a real database file with threads."""

import threading
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import add_user, make_app
from incident_helpers import (
    API,
    NOW,
    alerts,
    detect,
    failed_logins,
    incidents,
    machine_login,
    sign_in,
    store,
)
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=8)
AT_ONCE = 6


@pytest.fixture
def world(tmp_path: Path) -> Iterator[tuple[FastAPI, TestClient, dict[str, str]]]:
    app = make_app(db_url=f"sqlite:///{tmp_path}/race.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        yield app, client, sign_in(client, app)
    app.state.engine.dispose()


def together(work: list[Callable[[], Any]]) -> list[Any]:
    """Run them all at the same moment and return what each gave. An error in one is an error."""
    ready = threading.Barrier(len(work))
    results: list[Any] = [None] * len(work)
    errors: list[BaseException] = []

    def run(n: int) -> None:
        try:
            ready.wait()
            results[n] = work[n]()
        except BaseException as error:  # a thread would only print it
            errors.append(error)

    threads = [threading.Thread(target=run, args=(n,)) for n in range(len(work))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    if errors:
        raise errors[0]
    assert not any(thread.is_alive() for thread in threads)
    return results


def test_rsp_06_an_error_in_one_of_the_threads_fails_the_test() -> None:
    def fail() -> None:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError, match="no"):
        together([fail, lambda: None])


def test_rsp_06_only_one_of_two_different_moves_wins(world: Any) -> None:
    app, client, staff = world
    store(app, machine_login(T))
    detect(app)
    incident = incidents(client, staff)[0]["id"]
    url = f"{API}/incidents/{incident}"
    client.patch(url, json={"status": "investigating"}, headers=staff)

    bodies = [{"status": "contained"}, {"status": "closed", "resolution": "x"}] * (AT_ONCE // 2)
    answers = together(
        [lambda body=body: client.patch(url, json=body, headers=staff) for body in bodies]
    )

    assert {a.status_code for a in answers} <= {200, 409}
    end = client.get(url, headers=staff).json()
    assert end["status"] == "closed"  # legal from both, so it always gets there
    moves = [a["text"] for a in end["activity"] if a["kind"] == "status"]
    contained = "Contained" in moves
    assert moves == ["Investigation started", *(["Contained"] if contained else []), "Closed: x"]
    assert (end["contained_at"] is not None) == contained


def test_rsp_06_one_alert_opens_one_incident_however_many_ask(world: Any) -> None:
    app, client, staff = world
    store(app, failed_logins(T))
    detect(app)
    body = {"alert_ids": [alerts(client, staff)[0]["id"]]}
    answers = together(
        [lambda: client.post(f"{API}/incidents", json=body, headers=staff)] * AT_ONCE
    )
    assert sorted(a.status_code for a in answers) == [201] + [409] * (AT_ONCE - 1)
    assert len(incidents(client, staff)) == 1


def test_tel_09_detection_twice_at_once_stores_everything_once(world: Any) -> None:
    app, client, staff = world
    store(app, [e for n in range(5) for e in machine_login(T, f"svc-{n}")])
    together([lambda: detect(app)] * 3)
    assert len(alerts(client, staff)) == len(incidents(client, staff)) == 5
    assert {a["event_count"] for a in alerts(client, staff)} == {1}
    assert sorted(i["reference"] for i in incidents(client, staff)) == [
        f"INC-000{n}" for n in range(1, 6)
    ]


def test_rsp_06_notes_at_once_are_all_kept(world: Any) -> None:
    app, client, staff = world
    store(app, machine_login(T))
    detect(app)
    url = f"{API}/incidents/{incidents(client, staff)[0]['id']}"
    answers = together(
        [
            lambda n=n: client.post(f"{url}/notes", json={"text": f"n{n}"}, headers=staff)
            for n in range(AT_ONCE)
        ]
    )
    assert {a.status_code for a in answers} == {201}
    activity = client.get(url, headers=staff).json()["activity"]
    assert {a["text"] for a in activity if a["kind"] == "note"} == {f"n{n}" for n in range(AT_ONCE)}


def test_rsp_06_one_of_many_who_assign_from_the_same_page_wins(world: Any) -> None:
    app, client, staff = world
    store(app, machine_login(T))
    detect(app)
    url = f"{API}/incidents/{incidents(client, staff)[0]['id']}"
    people = [add_user(app, email=f"p{n}@example.com", role=Role.ANALYST) for n in range(AT_ONCE)]
    seen = client.get(url, headers=staff).json()["updated_at"]
    answers = together(
        [
            lambda who=who: client.patch(
                url, json={"assignee_id": who, "seen_updated_at": seen}, headers=staff
            )
            for who in people
        ]
    )
    assert sorted(a.status_code for a in answers) == [200] + [409] * (AT_ONCE - 1)
    [won] = [a.json() for a in answers if a.status_code == 200]
    assert client.get(url, headers=staff).json()["assignee_id"] == won["assignee_id"]
    told = {a.json()["details"]["changes"][0]["text"] for a in answers if a.status_code == 409}
    assert told == {f"Given to {won['assignee_email']}"}


def test_rsp_06_many_alerts_triaged_by_several_at_once_change_once(world: Any) -> None:
    app, client, staff = world
    store(app, [e for n in range(5) for e in failed_logins(T, f"user-{n}")])
    detect(app)
    ids = [a["id"] for a in alerts(client, staff)]
    body = {"status": "dismissed", "reason": "A test"}
    answers = together(
        [
            lambda sent=sent: client.post(
                f"{API}/alerts/bulk", json={"ids": sent, **body}, headers=staff
            )
            for sent in (ids, ids[::-1], ids)
        ]
    )
    assert {a.status_code for a in answers} == {200}
    assert sorted(len(a.json()["changed"]) for a in answers) == [0, 0, len(ids)]
