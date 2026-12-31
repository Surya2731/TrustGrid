"""TEL-09: detection by itself after the collectors have run."""

import threading
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy import event as sql_event
from sqlalchemy import func, select

from helpers import make_app
from incident_helpers import DEFAULT, NOW, escalation, logging_off, machine_login, store
from trustgrid.collect.engine import CollectorEngine, Scheduler
from trustgrid.db.models import AlertRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.incidents import detection
from trustgrid.schemas.organization import Organization

T = NOW - timedelta(hours=8)


class World:
    def __init__(self, tmp: Path, **settings: Any) -> None:
        self.app: FastAPI = make_app(
            db_url=f"sqlite:///{tmp / 'auto.db'}", data_dir=tmp / "data", **settings
        )
        self.now = NOW
        self.engine = self.fresh_engine()

    def fresh_engine(self) -> CollectorEngine:
        """What a restart gives."""
        return CollectorEngine(
            self.app.state.settings, self.app.state.session_factory, clock=lambda: self.now
        )

    def organization(self, name: str) -> str:
        with session_scope(self.app.state.session_factory) as session:
            return OrganizationRepository(session).add(Organization(name=name)).id

    def alerts(self, organization: str = DEFAULT) -> int:
        with session_scope(self.app.state.session_factory) as session:
            return (
                session.scalar(
                    select(func.count())
                    .select_from(AlertRecord)
                    .where(AlertRecord.organization_id == organization)
                )
                or 0
            )


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    made = World(tmp_path)
    yield made
    made.app.state.engine.dispose()


def test_tel_09_new_events_are_looked_at_once(world: World) -> None:
    assert world.engine.detect_new() == 0
    store(world.app, machine_login(T))
    assert world.engine.detect_new() == 1
    assert world.alerts() == 1
    assert world.engine.detect_new() == 0


def test_tel_09_nothing_new_costs_one_small_query_an_organization(world: World) -> None:
    store(world.app, machine_login(T))
    world.organization("B")
    world.engine.detect_new()
    seen: list[str] = []
    sql_event.listen(world.app.state.engine, "before_cursor_execute", lambda *a: seen.append(a[2]))
    assert world.engine.detect_new() == 0
    assert len([s for s in seen if s.lstrip().upper().startswith("SELECT")]) == 3
    assert all(s.lstrip().upper().startswith("SELECT") for s in seen)


def test_tel_09_logs_that_arrive_weeks_late_are_still_looked_at(world: World) -> None:
    store(world.app, machine_login(T))
    world.engine.detect_new()
    store(world.app, logging_off(NOW - timedelta(days=60), "old-bot"))
    world.engine.detect_new()
    assert world.alerts() == 2


def test_tel_09_a_restart_finds_nothing_twice(world: World) -> None:
    store(world.app, [*machine_login(T), *escalation(T, "b")])
    world.engine.detect_new()
    world.engine = world.fresh_engine()
    assert world.engine.detect_new() == 1  # it does look
    assert world.alerts() == 2


def test_tel_09_events_after_a_purge_are_looked_at(world: World) -> None:
    store(world.app, machine_login(T, source_id="gone"))
    world.engine.detect_new()
    with session_scope(world.app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("real", "gone")
    store(world.app, machine_login(T, "svc-new"))
    world.engine.detect_new()
    assert world.alerts() == 1


def test_tel_09_after_a_purge_late_logs_are_not_forgotten(world: World) -> None:
    """Both at once: it looks back as far as the older of the two asks for."""
    store(world.app, [*machine_login(T, source_id="gone"), *machine_login(T, "svc-stays")])
    world.engine.detect_new()
    with session_scope(world.app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("real", "gone")
    store(world.app, logging_off(NOW - timedelta(days=60), "old-bot"))
    world.engine.detect_new()
    assert world.alerts() == 2


def test_tel_09_one_failing_organization_does_not_stop_the_others_and_is_tried_again(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = world.organization("B")
    for organization in (DEFAULT, other):
        store(world.app, machine_login(T), organization)
    real = detection.Detection.find
    broken = True

    def find(self: detection.Detection, *args: Any) -> Any:
        if broken and self._organization_id == DEFAULT:
            raise RuntimeError("no")
        return real(self, *args)

    monkeypatch.setattr(detection.Detection, "find", find)
    assert world.engine.detect_new() == 1
    assert (world.alerts(), world.alerts(other)) == (0, 1)
    broken = False
    assert world.engine.detect_new() == 1
    assert (world.alerts(), world.alerts(other)) == (1, 1)


def test_tel_09_it_can_be_turned_off(tmp_path: Path) -> None:
    world = World(tmp_path, detect_auto=False)
    store(world.app, machine_login(T))
    assert world.engine.detect_new() == 0
    assert world.alerts() == 0


def test_tel_09_a_failing_look_does_not_stop_the_collectors(world: World) -> None:
    ran: list[str] = []
    enough = threading.Event()

    def detect() -> int:
        raise RuntimeError("no")

    def collect() -> int:
        ran.append("collect")
        if len(ran) == 3:
            enough.set()
        return 0

    world.engine.detect_new = detect  # type: ignore[method-assign]
    world.engine.run_due = collect  # type: ignore[method-assign]
    scheduler = Scheduler(world.engine, poll_seconds=0.01)
    scheduler.start()
    try:
        assert enough.wait(5)
    finally:
        scheduler.stop()
