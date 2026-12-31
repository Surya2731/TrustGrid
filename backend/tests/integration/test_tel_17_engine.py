"""TEL-17: the engine: files and APIs in, checkpoints kept, failures contained."""

import gzip
import json
import os
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from helpers import make_settings
from trustgrid.api.locks import bulk_write_lock
from trustgrid.auth.secret_box import box_for_session
from trustgrid.collect import engine as engine_module
from trustgrid.collect.engine import CollectorEngine, Scheduler
from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.db.base import Base
from trustgrid.db.collector_repository import KEEP_RUNS, CollectorRepository
from trustgrid.db.models import (
    CollectorRecord,
    CollectorRunRecord,
    EventRecord,
    OrganizationRecord,
    QuarantineRecord,
)
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.ingest import event_service
from trustgrid.schemas.collector import Collector, RunStatus, Transport, Trigger
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

MANUAL = Trigger.MANUAL


def okta(n: int, when: str = "2026-12-25T10:00:00Z") -> dict[str, Any]:
    return {
        "uuid": f"u{n}",
        "published": when,
        "eventType": "user.session.start",
        "actor": {"id": f"00u{n}", "alternateId": f"p{n}@example.test", "type": "User"},
        "outcome": {"result": "SUCCESS"},
    }


class World:
    def __init__(self, tmp: Path, **settings: Any) -> None:
        self.settings = make_settings(
            db_url=f"sqlite:///{tmp / 'test.db'}", data_dir=tmp / "data", **settings
        )
        self.db = create_db_engine(self.settings.db_url)
        Base.metadata.create_all(self.db)
        self.sessions = make_session_factory(self.db)
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.answers: list[HttpResponse] = []
        self.asked: list[HttpRequest] = []
        self.engine = CollectorEngine(
            self.settings,
            self.sessions,
            fetch=self._fetch,
            sleep=lambda _s: None,
            clock=lambda: self.now,
        )

    def _fetch(self, request: HttpRequest) -> HttpResponse:
        self.asked.append(request)
        return self.answers.pop(0)

    def add(self, name: str = "okta", **more: Any) -> str:
        values: dict[str, Any] = {
            "organization_id": DEFAULT_ORGANIZATION_ID,
            "name": name,
            "pack_id": "okta",
            "source_id": name,
            "transport": Transport.FOLDER,
            "interval_minutes": 15,
            "next_run_at": self.now,
            **more,
        }
        with session_scope(self.sessions) as session:
            sealed = (
                box_for_session(session, self.settings).seal("s3cr3t-value")
                if values["transport"] is Transport.API
                else None
            )
            return CollectorRepository(session).add(Collector(**values), sealed).id

    def add_api(self, name: str = "live", **more: Any) -> str:
        return self.add(
            name,
            transport=Transport.API,
            settings={"domain": "acme.okta.com"},
            checkpoint=self.now,
            **more,
        )

    def drop(self, collector: str, name: str, *events: object) -> None:
        self.engine.folder_of(collector).put(name, json.dumps(events).encode())

    def get(self, collector: str) -> Collector:
        with self.sessions() as session:
            found = CollectorRepository(session).get(collector)
            assert found is not None
            return found

    def count(self, model: Any) -> int:
        with self.sessions() as session:
            return session.scalar(select(func.count()).select_from(model)) or 0

    def answer(self, *events: object, status: int = 200) -> None:
        self.answers.append(HttpResponse(status, {}, json.dumps(events).encode()))


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    made = World(tmp_path, allow_external_calls=True)
    yield made
    made.db.dispose()


# Files ------------------------------------------------------------------------------------------
def test_tel_17_t01_files_in_the_inbox_become_events_once(world: World) -> None:
    one = world.add()
    world.drop(one, "a.json", okta(1), okta(2))
    world.drop(one, "b.json", okta(2), okta(3), {"no": "time"})

    run = world.engine.run(one, MANUAL)

    assert (run.status, run.batches) == (RunStatus.OK, 2)
    assert (run.received, run.accepted, run.duplicates, run.quarantined) == (5, 3, 1, 1)
    folder = world.engine.folder_of(one)
    assert folder.counts() == (0, 0)
    assert len(list(folder.processed.iterdir())) == 2
    again = world.engine.run(one, MANUAL)
    assert (again.status, again.batches) == (RunStatus.EMPTY, 0)
    found = world.get(one)
    assert found.next_run_at == world.now + timedelta(minutes=15)
    assert found.last_event_at == datetime(2026, 12, 25, 10, tzinfo=UTC)
    assert found.lag_minutes is not None


def test_tel_17_an_uploaded_file_is_read_even_if_the_clock_was_stepped_back(world: World) -> None:
    one = world.add()
    world.drop(one, "a.json", okta(1))
    world.now -= timedelta(seconds=30)

    assert world.engine.run(one, MANUAL).accepted == 1


def test_tel_17_t02_a_file_that_cannot_be_read_does_not_stop_the_others(world: World) -> None:
    one = world.add()
    inbox = world.engine.folder_of(one)
    inbox.put("a.exe", b"MZ")
    inbox.put("b.json.gz", b"not gzip at all")
    world.drop(one, "c.json", okta(1))

    run = world.engine.run(one, MANUAL)

    assert (run.status, run.batches, run.failed_batches) == (RunStatus.PARTIAL, 3, 2)
    assert (run.accepted, run.error_code) == (1, "file_type")
    assert inbox.counts() == (0, 2)
    inbox.put("d.json.gz", b"junk")
    assert world.engine.run(one, MANUAL).status is RunStatus.FAILED


def test_tel_17_t03_compressed_files_are_read_but_not_without_a_limit(tmp_path: Path) -> None:
    world = World(tmp_path, collect_max_file_bytes=2000)
    one = world.add()
    inbox = world.engine.folder_of(one)
    inbox.put("ok.json.gz", gzip.compress(json.dumps([okta(1)]).encode()))
    inbox.put("bomb.json.gz", gzip.compress(b"0" * 1_000_000))
    inbox.put("big.json", b"0" * 2001)
    run = world.engine.run(one, MANUAL)
    assert (run.accepted, run.failed_batches, run.error_code) == (1, 2, "too_large")
    world.db.dispose()


def test_tel_17_t04_a_file_still_being_written_a_link_and_a_hidden_file_are_left_alone(
    world: World, tmp_path: Path
) -> None:
    one = world.add()
    folder = world.engine.folder_of(one)
    folder.prepare()
    (folder.inbox / "growing.json").write_text(json.dumps([okta(1)]))
    os.utime(folder.inbox / "growing.json", (world.now.timestamp(), world.now.timestamp()))
    (folder.inbox / ".hidden.json").write_text("[]")
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps([okta(2)]))
    (folder.inbox / "link.json").symlink_to(outside)
    os.utime(outside, (0, 0))

    assert world.engine.run(one, MANUAL).status is RunStatus.EMPTY
    world.now += timedelta(seconds=10)
    run = world.engine.run(one, MANUAL)
    assert (run.batches, run.accepted) == (1, 1)
    assert outside.exists()


def test_tel_17_a_file_name_cannot_leave_the_inbox(world: World) -> None:
    folder = world.engine.folder_of(world.add())
    for name in ("../../evil.json", "/etc/passwd", "..", "a\x00b\n.json", ".hidden"):
        folder.put(name, b"[]")
    assert folder.counts() == (5, 0)
    assert not list(folder.root.parent.glob("*.json"))


def test_tel_17_raw_files_are_deleted_a_week_after_they_were_read(world: World) -> None:
    one = world.add()
    world.drop(one, "a.json", okta(1))
    world.engine.run(one, MANUAL)
    done = world.engine.folder_of(one).processed
    world.now += timedelta(days=6)
    world.engine.run(one, MANUAL)
    assert len(list(done.iterdir())) == 1
    world.now += timedelta(days=2)
    world.engine.run(one, MANUAL)
    assert list(done.iterdir()) == []


def test_tel_17_t05_a_crash_before_the_save_loses_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    one = world.add()
    world.drop(one, "a.json", okta(1))
    real = engine_module.save_batch

    def crash(*args: Any) -> None:
        real(*args)
        raise RuntimeError("s3cr3t-value in the text")

    monkeypatch.setattr(engine_module, "save_batch", crash)
    run = world.engine.run(one, MANUAL)
    assert (run.status, run.error_code) == (RunStatus.FAILED, "internal")
    assert "s3cr3t" not in (run.error or "")
    assert world.count(EventRecord) == 0
    monkeypatch.undo()
    assert world.engine.run(one, MANUAL).accepted == 1


# API --------------------------------------------------------------------------------------------
def test_tel_17_t06_an_api_collector_moves_its_checkpoint_only_when_saved(world: World) -> None:
    one = world.add_api()
    start = world.now
    world.now += timedelta(minutes=15)
    world.answer(okta(1))
    assert world.engine.run(one, MANUAL).accepted == 1
    assert world.get(one).checkpoint == world.now
    moved = world.now
    world.now += timedelta(minutes=15)
    world.answer(status=401)
    failed = world.engine.run(one, MANUAL)
    assert (failed.status, failed.error_code) == (RunStatus.FAILED, "credential_refused")
    assert world.get(one).checkpoint == moved > start


def test_tel_17_an_overlap_repeats_neither_events_nor_quarantined_records(world: World) -> None:
    one = world.add_api()
    for _ in range(3):
        world.now += timedelta(minutes=5)
        world.answer(okta(1), {"no": "time", "eventType": "x"})
        world.engine.run(one, MANUAL)
    assert world.count(EventRecord) == 1
    # a record with no time cannot be parsed, so it has no original to compare; one with an
    # unbelievable time does
    before = world.count(QuarantineRecord)
    for _ in range(3):
        world.now += timedelta(minutes=5)
        world.answer(okta(9, "1990-01-01T00:00:00Z"))
        world.engine.run(one, MANUAL)
    assert world.count(QuarantineRecord) == before + 1


def test_tel_17_t07_live_collection_is_blocked_unless_outbound_calls_are_allowed(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    one = world.add_api()
    run = world.engine.run(one, MANUAL)
    assert (run.status, run.error_code) == (RunStatus.BLOCKED, "outbound_off")
    assert world.asked == []
    world.db.dispose()


def test_tel_17_a_credential_sealed_with_another_key_must_be_entered_again(world: World) -> None:
    one = world.add_api()
    with session_scope(world.sessions) as session:
        CollectorRepository(session).change(one, {"credential_sealed": "garbage"})
    assert world.engine.run(one, MANUAL).error_code == "no_credential"
    assert world.asked == []


# Schedule ---------------------------------------------------------------------------------------
def test_tel_15_t04_one_failing_collector_does_not_touch_the_others(world: World) -> None:
    good, bad, last = world.add("good"), world.add_api("bad"), world.add("last")
    world.drop(good, "a.json", okta(1))
    world.drop(last, "a.json", okta(2))
    world.answer(status=401)

    assert world.engine.run_due() == 3

    assert [world.get(c).last_status for c in (good, bad, last)] == [
        RunStatus.OK,
        RunStatus.FAILED,
        RunStatus.OK,
    ]
    assert world.count(EventRecord) == 2


def test_tel_17_t08_a_failing_collector_is_tried_less_and_less_often(world: World) -> None:
    one = world.add_api()
    waits = []
    for _ in range(7):
        world.answer(status=401)
        world.engine.run(one, MANUAL)
        waits.append((world.get(one).next_run_at - world.now).total_seconds() / 60)  # type: ignore[operator]
    assert waits == [30, 60, 120, 240, 360, 360, 360]
    world.answer(okta(1))
    world.engine.run(one, MANUAL)
    found = world.get(one)
    assert (found.failures, found.last_error) == (0, None)
    assert found.next_run_at == world.now + timedelta(minutes=15)


def test_tel_17_a_vendor_that_says_when_to_come_back_is_obeyed(world: World) -> None:
    one = world.add_api()
    world.answers.append(HttpResponse(429, {"retry-after": "7200"}, b""))
    assert world.engine.run(one, MANUAL).error_code == "rate_limited"
    assert world.get(one).next_run_at == world.now + timedelta(hours=2)


def test_tel_17_only_what_is_due_runs(world: World) -> None:
    world.add("paused", enabled=False)
    world.add("later", next_run_at=world.now + timedelta(minutes=1))
    with session_scope(world.sessions) as session:
        session.add(
            OrganizationRecord(
                id="closed", name="Closed", active=False, created_at=world.now, updated_at=world.now
            )
        )
    world.add("closed", organization_id="closed")
    assert world.engine.run_due() == 0
    world.now += timedelta(minutes=2)
    assert world.engine.run_due() == 1


def test_tel_17_t09_a_collector_runs_once_at_a_time(world: World) -> None:
    one = world.add()
    with session_scope(world.sessions) as session:
        assert CollectorRepository(session).claim(one, world.now, world.now + timedelta(minutes=30))
    with pytest.raises(ConflictError):
        world.engine.run(one, MANUAL)
    assert world.engine.run_due() == 0
    # its process died: once the claim runs out, someone else may take it
    world.now += timedelta(minutes=31)
    assert world.engine.run(one, MANUAL).status is RunStatus.EMPTY


def test_tel_17_a_run_cut_off_with_its_process_is_closed_as_interrupted(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    one = world.add()

    class Killed(BaseException):
        pass

    def killed(*_args: Any) -> None:
        raise Killed

    world.drop(one, "a.json", okta(1))
    monkeypatch.setattr(engine_module, "save_batch", killed)
    with pytest.raises(Killed):
        world.engine.run(one, MANUAL)
    monkeypatch.undo()
    world.now += timedelta(minutes=31)
    assert world.engine.run(one, MANUAL).accepted == 1
    with world.sessions() as session:
        runs = CollectorRepository(session).runs(one, 10)
    assert [r.error_code for r in runs] == [None, "interrupted"]


def test_tel_17_events_go_to_the_collectors_own_organization(world: World) -> None:
    with session_scope(world.sessions) as session:
        session.add(
            OrganizationRecord(
                id="b", name="Beta", active=True, created_at=world.now, updated_at=world.now
            )
        )
    one = world.add(organization_id="b")
    world.drop(one, "a.json", okta(1))
    world.engine.run(one, MANUAL)
    with world.sessions() as session:
        assert list(session.scalars(select(EventRecord.organization_id))) == ["b"]


def test_tel_17_run_history_is_kept_to_a_limit(world: World) -> None:
    one = world.add()
    with session_scope(world.sessions) as session:
        for n in range(KEEP_RUNS + 5):
            when = world.now - timedelta(days=1, minutes=n)
            session.add(
                CollectorRunRecord(
                    id=f"r{n}",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    collector_id=one,
                    trigger="schedule",
                    status="ok",
                    started_at=when,
                    batches=0,
                    failed_batches=0,
                    received=0,
                    accepted=0,
                    duplicates=0,
                    quarantined=0,
                )
            )
    world.engine.run(one, MANUAL)
    assert world.count(CollectorRunRecord) == KEEP_RUNS


def test_tel_17_a_collector_that_is_gone_or_whose_pack_is_gone(world: World) -> None:
    with pytest.raises(NotFoundError):
        world.engine.run("nope", MANUAL)
    assert world.engine.run(world.add(pack_id="retired"), MANUAL).error_code == "no_pack"


def test_tel_17_the_scheduler_runs_what_is_due_and_survives_trouble(world: World) -> None:
    one = world.add()
    world.drop(one, "a.json", okta(1))
    calls: list[int] = []
    done = threading.Event()
    real = world.engine.run_due

    def shaky() -> int:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("the database is busy")
        ran = real()
        done.set()
        return ran

    world.engine.run_due = shaky  # type: ignore[method-assign]
    scheduler = Scheduler(world.engine, 0.01)
    scheduler.start()
    assert done.wait(10)
    scheduler.stop()
    stopped = len(calls)
    time.sleep(0.05)
    assert len(calls) == stopped
    assert world.count(EventRecord) == 1


def test_tel_17_a_crash_in_one_scheduled_run_does_not_stop_the_rest(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = world.add("a"), world.add("b", next_run_at=world.now)
    real = world.engine.run

    def run(collector: str, trigger: Trigger) -> Any:
        if collector == first:
            raise RuntimeError("boom")
        return real(collector, trigger)

    monkeypatch.setattr(world.engine, "run", run)
    assert world.engine.run_due() == 1
    assert world.get(second).last_status is RunStatus.EMPTY
    assert world.count(CollectorRecord) == 2


def test_tel_17_a_collector_reads_its_batch_before_it_takes_the_write_lock(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    held: dict[str, bool] = {}

    def watched(name: str, real: Any) -> Any:
        def call(*args: Any, **more: Any) -> Any:
            held[name] = bulk_write_lock.locked()
            return real(*args, **more)

        return call

    for name in ("parse_logs", "normalize"):
        monkeypatch.setattr(event_service, name, watched(name, getattr(event_service, name)))
    insert = event_service.EventRepository.insert_new
    monkeypatch.setattr(event_service.EventRepository, "insert_new", watched("insert", insert))
    one = world.add()
    world.drop(one, "a.json", okta(1))

    assert world.engine.run(one, MANUAL).accepted == 1
    assert held == {"parse_logs": False, "normalize": False, "insert": True}
