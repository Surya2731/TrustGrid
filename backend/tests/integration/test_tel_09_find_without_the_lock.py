"""TEL-09: while the rules run, which can take long, everybody else can work; and what a purge
removes meanwhile is in no alert. A real database file, the real routes, and threads."""

import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import GOOD_PASSWORD, make_app
from incident_helpers import API, alerts, event, failed_logins, machine_login, sign_in, store
from trustgrid.api.locks import bulk_write_lock
from trustgrid.collect.engine import CollectorEngine
from trustgrid.db.models import AlertRecord, EventRecord
from trustgrid.db.session import session_scope
from trustgrid.incidents import detection
from trustgrid.schemas.event import Outcome
from trustgrid.schemas.user import Role

T = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=8)
QUICK = 2.0  # seconds; the database gives up waiting after 5


@pytest.fixture
def world(tmp_path: Path) -> Iterator[tuple[FastAPI, TestClient, dict[str, str]]]:
    app = make_app(db_url=f"sqlite:///{tmp_path}/find.db", data_dir=tmp_path / "data")
    with TestClient(app) as client:
        yield app, client, sign_in(client, app, Role.ADMIN)
    app.state.engine.dispose()


class Slow:
    """The rules, stopped in the middle of the first find until `go`."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.running, self.go = threading.Event(), threading.Event()
        self.finds = 0
        real_find, real = detection.Detection.find, detection.evaluate

        def find(run: detection.Detection, *args: Any) -> Any:
            self.finds += 1
            return real_find(run, *args)

        def evaluate(*args: Any, **more: Any) -> Any:
            self.running.set()
            assert self.go.wait(30)
            return real(*args, **more)

        monkeypatch.setattr(detection.Detection, "find", find)
        monkeypatch.setattr(detection, "evaluate", evaluate)

    def during(self, look: Callable[[], Any], work: Callable[[], None]) -> Any:
        """Do the work while the look is in the middle of its rules; give what the look gave."""
        out: list[Any] = []
        errors: list[BaseException] = []

        def run() -> None:
            try:
                out.append(look())
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        thread.start()
        try:
            assert self.running.wait(10)
            work()
        finally:
            self.go.set()
            thread.join(30)
        if errors:
            raise errors[0]
        return out[0]


def looks(app: FastAPI, client: TestClient, staff: dict[str, str]) -> dict[str, Callable[[], Any]]:
    engine = CollectorEngine(app.state.settings, app.state.session_factory)
    return {
        "scheduler": engine.detect_new,
        "route": lambda: client.post(f"{API}/alerts/detect", headers=staff),
    }


@pytest.mark.parametrize("who", ["scheduler", "route"])
def test_tel_09_people_sign_in_and_import_while_the_rules_run(
    world: Any, monkeypatch: pytest.MonkeyPatch, who: str
) -> None:
    app, client, staff = world
    store(app, machine_login(T))
    slow = Slow(monkeypatch)
    took: list[float] = []

    def work() -> None:
        assert not bulk_write_lock.locked()
        began = time.perf_counter()
        body = {"email": "admin@example.com", "password": GOOD_PASSWORD}
        assert client.post(f"{API}/auth/login", json=body).status_code == 200
        sent = client.post(
            f"{API}/events/ingest",
            params={"parser": "okta", "source_id": "okta-prod"},
            json={"published": "2026-12-01T00:00:00Z", "eventType": "a.b", "actor": {"id": "u"}},
            headers=staff,
        )
        assert sent.json()["accepted"] == 1, sent.text
        took.append(time.perf_counter() - began)
        store(app, machine_login(T + timedelta(hours=3), "svc-later"))

    look = looks(app, client, staff)[who]
    slow.during(look, work)
    assert took[0] < QUICK
    assert {a["entity"] for a in alerts(client, staff)} >= {"svc-sync"}
    look()  # what arrived meanwhile is seen next time
    assert {a["entity"] for a in alerts(client, staff)} == {"svc-sync", "svc-later"}


@pytest.mark.parametrize("who", ["scheduler", "route"])
def test_tel_09_a_purge_while_the_rules_run_leaves_no_alert_about_what_it_took(
    world: Any, monkeypatch: pytest.MonkeyPatch, who: str
) -> None:
    app, client, staff = world
    fails = [
        event(T + timedelta(seconds=n), "ann", "login", outcome=Outcome.FAILURE, source_id=source)
        for n, source in enumerate(["vpn", "okta"] * 12)
    ]
    store(app, [*machine_login(T, "svc-vpn", source_id="vpn"), *machine_login(T, "svc-okta")])
    store(app, fails)
    slow = Slow(monkeypatch)

    def work() -> None:
        query = {"kind": "real", "source": "vpn", "confirm": "vpn"}
        assert client.delete(f"{API}/datasets", params=query, headers=staff).status_code == 200

    slow.during(looks(app, client, staff)[who], work)

    assert slow.finds == 2  # it saw that events were gone and looked again
    found = alerts(client, staff)
    assert {a["entity"]: a["event_count"] for a in found} == {"svc-okta": 1, "ann": 12}
    assert {s for a in found for s in a["sources"]} == {"okta"}
    with session_scope(app.state.session_factory) as session:
        there = set(session.scalars(select(EventRecord.id)))
    assert {i for a in found for i in a["event_ids"]} <= there


def test_tel_09_a_purge_takes_events_that_an_earlier_decision_covered(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The planned change is only about the new events; the old alert goes with the purge, so what
    is stored is worked out again, and must not bring its events back."""
    app, client, staff = world

    def fails(source: str, start: int, n: int) -> list[Any]:
        return [
            event(T + timedelta(minutes=start, seconds=6 * k), "ann", "login",
                  outcome=Outcome.FAILURE, source_id=source)
            for k in range(n)
        ]  # fmt: skip

    store(app, fails("vpn", 0, 12))
    look = looks(app, client, staff)["route"]
    look()
    [old] = alerts(client, staff)
    body = {"status": "dismissed", "reason": "A forgotten password"}
    assert client.patch(f"{API}/alerts/{old['id']}", headers=staff, json=body).status_code == 200
    with session_scope(app.state.session_factory) as session:  # decided before the others came
        session.get_one(AlertRecord, old["id"]).status_at = T + timedelta(minutes=3)
    store(app, fails("okta", 4, 14))
    slow = Slow(monkeypatch)
    slow.go.set()
    real = detection.Detection.find

    def find(run: detection.Detection, *args: Any) -> Any:
        found = real(run, *args)
        if slow.finds == 1:  # read, and not stored yet
            query = {"kind": "real", "source": "vpn", "confirm": "vpn"}
            assert client.delete(f"{API}/datasets", params=query, headers=staff).status_code == 200
        return found

    monkeypatch.setattr(detection.Detection, "find", find)
    look()

    with session_scope(app.state.session_factory) as session:
        there = set(session.scalars(select(EventRecord.id)))
    found = alerts(client, staff)
    assert found
    for alert in found:
        assert set(alert["event_ids"]) <= there
        assert (alert["sources"], alert["event_count"]) == (["okta"], 14)


def test_tel_09_a_look_that_changes_nothing_takes_no_lock(world: Any) -> None:
    app, client, staff = world
    store(app, [*machine_login(T), *failed_logins(T)])
    look = looks(app, client, staff)["route"]
    first = look().json()
    assert first["new_alerts"] == 2
    with bulk_write_lock:  # an import is running
        again = look()
    assert again.status_code == 200
    assert (again.json()["new_alerts"], again.json()["updated_alerts"]) == (0, 0)


def test_tel_09_the_route_records_the_run_once_at_its_end(world: Any) -> None:
    app, client, staff = world
    client.post(f"{API}/organizations", json={"name": "B"}, headers=staff)
    store(app, machine_login(T))
    ran = client.post(f"{API}/alerts/detect", headers=staff).json()
    rows = client.get(f"{API}/audit", headers=staff, params={"page_size": 200}).json()["items"]
    [entry] = [r for r in rows if r["action"] == "detection.run"]
    assert entry["after"]["new_alerts"] == ran["new_alerts"] == 1
