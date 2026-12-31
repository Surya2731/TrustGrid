"""RSP-01 and RSP-03 on a real database file, with real threads: several people deciding at once,
the worker that does the runs, and a server that stops in the middle of one."""

import contextlib
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from helpers import make_app
from incident_helpers import API, NOW, machine_login, sign_in
from response_helpers import (
    Odd,
    T,
    act,
    ask,
    incident,
    playbook,
    run,
    state,
    statuses,
    targets,
    use,
    wait_until_over,
    write,
)
from trustgrid.api.locks import bulk_write_lock
from trustgrid.db.models import AuditRecord, PlaybookRunRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response.automatic import on_incident
from trustgrid.response.store import PlaybookStore
from trustgrid.response.worker import ResponseRuntime, runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

AT_ONCE = 6
World = tuple[FastAPI, TestClient, dict[str, str]]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    folder = tmp_path / "playbooks"
    write(folder, playbook())
    app = make_app(
        db_url=f"sqlite:///{tmp_path}/race.db", action_mode="approval", playbooks_dir=folder
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        targets(app, ("account", "svc-sync"))
        yield app, client, sign_in(client, app, Role.ADMIN)
    runtime_of(app).stop()
    app.state.engine.dispose()


def together(work: list[Callable[[], Any]]) -> list[Any]:
    """Run them all at the same moment and return what each gave. An error in one is an error."""
    ready = threading.Barrier(len(work))
    results: list[Any] = [None] * len(work)
    errors: list[BaseException] = []

    def go(n: int) -> None:
        try:
            ready.wait()
            results[n] = work[n]()
        except BaseException as error:  # a thread would only print it
            errors.append(error)

    threads = [threading.Thread(target=go, args=(n,)) for n in range(len(work))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    if errors:
        raise errors[0]
    assert not any(thread.is_alive() for thread in threads)
    return results


def audited(app: FastAPI, action: str) -> int:
    with session_scope(app.state.session_factory) as session:
        return len(list(session.scalars(select(AuditRecord).where(AuditRecord.action == action))))


def started(app: FastAPI, *odd: Odd) -> ResponseRuntime:
    """The runtime as main starts it with the app."""
    runtime_of(app).stop()
    runtime = use(app, *odd)
    runtime.start()
    assert runtime._threads
    return runtime


@pytest.mark.parametrize("with_worker", [True, False])
def test_rsp_03_approving_twice_starts_one_run(world: World, with_worker: bool) -> None:
    app, client, admin = world
    slow = Odd("disable_account", lambda _t, go: (time.sleep(0.05), go())[1])
    if with_worker:
        started(app, slow)
    else:
        runtime_of(app).stop()
        use(app, slow)
    waiting = ask(client, admin, incident(app))
    url = f"{API}/runs/{waiting['id']}/approve"
    answers = together([lambda: client.post(url, headers=admin)] * AT_ONCE)
    assert sorted(a.status_code for a in answers) == [200] + [409] * (AT_ONCE - 1)
    done = wait_until_over(client, admin, waiting["id"])
    assert (done["status"], statuses(done)) == ("done", ["done"] * 3)
    assert slow.calls == 1
    assert audited(app, "playbook.run_approved") == 1
    assert audited(app, "playbook.run_finished") == 1


def test_rsp_03_approving_against_rejecting(world: World) -> None:
    app, client, admin = world
    started(app)
    case = incident(app)
    for _ in range(4):
        waiting = ask(client, admin, case)
        url = f"{API}/runs/{waiting['id']}"
        before = state(app, "account", "svc-sync")
        answers = together(
            [
                lambda url=url: client.post(f"{url}/approve", headers=admin),
                lambda url=url: client.post(f"{url}/reject", json={"reason": "x"}, headers=admin),
            ]
            * 2
        )
        assert sorted(a.status_code for a in answers) == [200, 409, 409, 409]
        end = wait_until_over(client, admin, waiting["id"])
        approved = 200 in {answers[0].status_code, answers[2].status_code}
        assert end["status"] == ("done" if approved else "rejected")
        if approved:
            act(client, admin, waiting["id"], "rollback")
        else:
            assert state(app, "account", "svc-sync") == before
            assert statuses(end) == ["skipped"] * 3


def test_rsp_04_undoing_twice_undoes_once(world: World) -> None:
    app, client, admin = world
    waiting = ask(client, admin, incident(app))
    act(client, admin, waiting["id"], "approve")
    wait_until_over(client, admin, waiting["id"])
    url = f"{API}/runs/{waiting['id']}/rollback"
    answers = together([lambda: client.post(url, json={"reason": "x"}, headers=admin)] * AT_ONCE)
    assert sorted(a.status_code for a in answers) == [200] + [409] * (AT_ONCE - 1)
    assert audited(app, "playbook.action_undone") == audited(app, "playbook.run_rolled_back") == 1


def test_rsp_01_asking_at_once_numbers_every_run(world: World) -> None:
    app, client, admin = world
    case = incident(app)
    body = {"incident_id": case, "dry_run": True}
    url = f"{API}/playbooks/T-1/run"
    answers = together([lambda: client.post(url, json=body, headers=admin)] * AT_ONCE)
    assert {a.status_code for a in answers} == {202}
    assert sorted(a.json()["reference"] for a in answers) == [
        f"RUN-000{n}" for n in range(1, AT_ONCE + 1)
    ]


def test_rsp_01_a_run_can_be_followed_and_holds_no_lock(world: World) -> None:
    app, client, admin = world
    entered, go_on = threading.Event(), threading.Event()

    def waits(_target: Any, go: Any) -> Any:
        entered.set()
        assert go_on.wait(10)
        return go()

    started(app, Odd("disable_account", waits))
    case = incident(app)
    waiting = ask(client, admin, case)
    answer = act(client, admin, waiting["id"], "approve")
    assert answer["status"] == "running"  # the answer does not wait for the end
    assert entered.wait(10)
    halfway = run(client, admin, waiting["id"])
    assert (halfway["status"], statuses(halfway)) == ("running", ["done", "running", "waiting"])
    assert state(app, "account", "svc-sync")["sessions"] == 0  # the first step is there to see
    # Others write meanwhile, and at once.
    assert bulk_write_lock.acquire(timeout=1)
    bulk_write_lock.release()
    start = time.monotonic()
    note = client.post(f"{API}/incidents/{case}/notes", json={"text": "n"}, headers=admin)
    assert (note.status_code, time.monotonic() - start < 3) == (201, True)
    # Another run is not kept waiting by this one.
    other = ask(client, admin, case, "PB-006")
    act(client, admin, other["id"], "approve")
    assert wait_until_over(client, admin, other["id"])["status"] == "done"
    go_on.set()
    assert statuses(wait_until_over(client, admin, waiting["id"])) == ["done"] * 3


def test_rsp_01_a_step_that_hangs_ends_its_run_only(world: World, tmp_path: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: disable_account, target: '${incident.actor}', timeout: 1s}
  - {action: revoke_sessions, target: '${incident.actor}'}
"""
    write(tmp_path / "playbooks", playbook(steps))
    never = threading.Event()
    started(app, Odd("disable_account", lambda _t, go: (never.wait(30), go())[1]))
    waiting = ask(client, admin, incident(app))
    act(client, admin, waiting["id"], "approve")
    end = wait_until_over(client, admin, waiting["id"])
    assert (end["status"], statuses(end)) == ("failed", ["timed_out", "skipped"])
    never.set()
    time.sleep(0.2)
    assert state(app, "account", "svc-sync")["enabled"] is True


class Crash(BaseException):
    """Not an Exception: nothing in the engine may catch it, as nothing catches a power cut."""


@pytest.mark.parametrize("when", ["between two steps", "during a step", "before the first"])
def test_rsp_01_a_server_that_stops_in_the_middle(
    world: World, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    app, client, admin = world
    runtime_of(app).stop()
    runtime = use(app)
    case = incident(app)
    waiting = ask(client, admin, case)
    engine, real, calls = runtime.engine, runtime.engine._step, []

    def step(*args: Any) -> str:
        calls.append(1)
        if len(calls) == 2 and when == "between two steps":
            raise Crash
        return real(*args)

    def dies(*_: Any) -> Any:
        raise Crash

    monkeypatch.setattr(runtime, "begin", lambda _run_id: None)
    act(client, admin, waiting["id"], "approve")
    monkeypatch.setattr(engine, "_step", step)
    if when == "during a step":
        monkeypatch.setattr("trustgrid.response.engine.call", dies)
    if when != "before the first":  # there it stops between the approval and the worker
        with pytest.raises(Crash):
            engine.execute(waiting["id"])
    monkeypatch.undo()
    assert run(client, admin, waiting["id"])["status"] == "running"

    runtime = started(app)  # the server comes back
    end = run(client, admin, waiting["id"])
    assert (end["status"], end["finished_at"] is not None) == ("failed", True)
    stopped = "The server stopped before this step"
    if when == "between two steps":
        assert statuses(end) == ["done", "skipped", "skipped"]
        assert [a["reason"] for a in end["actions"][1:]] == [stopped] * 2
        assert state(app, "account", "svc-sync")["sessions"] == 0
    elif when == "during a step":
        assert statuses(end) == ["failed", "skipped", "skipped"]
        assert end["actions"][0]["reason"] == "It was cut off. The target was not changed"
        assert state(app, "account", "svc-sync")["sessions"] == 3
    else:
        assert statuses(end) == ["skipped"] * 3
    assert state(app, "account", "svc-sync")["enabled"] is True
    told = client.get(f"{API}/incidents/{case}", headers=admin).json()["activity"][-1]["text"]
    assert told.startswith("RUN-0001 Test failed. ")
    assert ("Nothing was contained" in told) == (when != "between two steps")
    time.sleep(1.2)  # and the worker does not take it up again
    assert run(client, admin, waiting["id"]) == end
    assert runtime.engine.recover() == 0


def test_rsp_01_stopping_the_server_finishes_the_step(world: World) -> None:
    app, client, admin = world
    entered = threading.Event()

    def takes_a_while(_target: Any, go: Any) -> Any:
        entered.set()
        time.sleep(0.4)
        return go()

    runtime = started(app, Odd("disable_account", takes_a_while))
    waiting = ask(client, admin, incident(app))
    act(client, admin, waiting["id"], "approve")
    assert entered.wait(10)
    runtime.stop()
    end = run(client, admin, waiting["id"])
    assert (end["status"], statuses(end)) == ("failed", ["done", "done", "skipped"])
    assert end["actions"][2]["reason"] == "The server stopped before this step"


def test_rsp_03_the_worker_finds_what_detection_wrote(tmp_path: Path) -> None:
    folder = tmp_path / "playbooks"
    write(folder, playbook(mode="auto"))
    app = make_app(db_url=f"sqlite:///{tmp_path}/auto.db", action_mode="auto", playbooks_dir=folder)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, *(("account", f"svc-{n}") for n in range(3)))
        started(app)
        cases = [incident(app, machine_login(T - timedelta(days=n), f"svc-{n}")) for n in range(3)]
        found = client.get(f"{API}/runs", headers=admin).json()["items"]
        assert {r["incident_id"] for r in found} == set(cases)
        for one in found:  # nobody woke the workers: they look by themselves
            assert wait_until_over(client, admin, one["id"])["status"] == "done"
        assert audited(app, "playbook.run_finished") == 3
    runtime_of(app).stop()
    app.state.engine.dispose()


def test_rsp_01_a_server_that_starts_without_its_database(world: World) -> None:
    """The app starts all the same, and closes what was left once the database is back."""
    app, client, admin = world
    runtime_of(app).stop()
    case = incident(app)
    left, fresh = ask(client, admin, case), ask(client, admin, case)
    away = threading.Event()
    away.set()

    def sessions() -> Any:
        if away.is_set():
            raise OperationalError("SELECT 1", {}, Exception("away"))
        return app.state.session_factory()

    use(app).begin = lambda _run_id: None  # type: ignore[method-assign]  # approved, then stopped
    act(client, admin, left["id"], "approve")
    runtime = app.state.response = ResponseRuntime(app.state.settings, sessions)
    runtime.start()
    try:
        assert runtime._threads
        time.sleep(0.2)
        assert run(client, admin, left["id"])["status"] == "running"
        act(client, admin, fresh["id"], "approve")  # by now the API can reach it again
        away.clear()
        assert wait_until_over(client, admin, fresh["id"])["status"] == "done"
        end = run(client, admin, left["id"])
        assert (end["status"], statuses(end)) == ("failed", ["skipped"] * 3)
    finally:
        runtime.stop()


def test_rsp_01_a_second_server_ends_a_run_safely(world: World) -> None:
    """There should be one. If there are two, no step is done that nobody can see."""
    app, client, admin = world
    entered, go_on = threading.Event(), threading.Event()

    def waits(_target: Any, go: Any) -> Any:
        entered.set()
        go_on.wait(10)
        return go()

    first = started(app, Odd("disable_account", waits))
    waiting = ask(client, admin, incident(app))
    act(client, admin, waiting["id"], "approve")
    assert entered.wait(10)
    second = ResponseRuntime(app.state.settings, app.state.session_factory)
    second.start()
    second.stop()
    go_on.set()
    time.sleep(0.3)
    end = run(client, admin, waiting["id"])
    assert (end["status"], statuses(end)) == ("failed", ["done", "failed", "skipped"])
    assert state(app, "account", "svc-sync")["enabled"] is True  # as the run says
    first.stop()


# While somebody else writes ---------------------------------------------------------------------
def importing(app: FastAPI, seconds: float) -> threading.Thread:
    """An import: it holds the lock and a write transaction for that long."""
    path = app.state.engine.url.database
    begun = threading.Event()

    def write_rows() -> None:
        with bulk_write_lock:
            connection = sqlite3.connect(path, isolation_level=None)
            connection.execute("BEGIN IMMEDIATE")
            begun.set()
            time.sleep(seconds)
            connection.execute("ROLLBACK")
            connection.close()

    thread = threading.Thread(target=write_rows)
    thread.start()
    assert begun.wait(5)
    return thread


@pytest.mark.parametrize("what", ["ask", "approve", "reject", "rollback"])
def test_rsp_01_a_request_waits_for_an_import(world: World, what: str) -> None:
    app, client, admin = world
    case = incident(app)
    waiting = ask(client, admin, case)
    if what == "rollback":
        act(client, admin, waiting["id"], "approve")
        wait_until_over(client, admin, waiting["id"])
    thread = importing(app, 6)  # longer than the database itself waits
    start = time.monotonic()
    if what == "ask":
        assert ask(client, admin, case, dry_run=True)["status"] == "done"
    else:
        act(client, admin, waiting["id"], what)
    assert time.monotonic() - start > 4
    thread.join()


def test_rsp_01_waiting_for_the_database_is_not_the_steps_time(
    world: World, tmp_path: Path
) -> None:
    app, client, admin = world
    write(tmp_path / "playbooks", playbook(
        "\n  - {action: disable_account, target: '${incident.actor}', timeout: 1s}"
    ))  # fmt: skip
    runtime = started(app, Odd("disable_account", lambda _t, go: (time.sleep(0.05), go())[1]))
    real = runtime.engine._step
    waiting = ask(client, admin, incident(app))

    def step(*args: Any) -> str:
        thread = importing(app, 1.4)
        try:
            return real(*args)
        finally:
            thread.join()

    runtime.engine._step = step  # type: ignore[method-assign]
    act(client, admin, waiting["id"], "approve")
    end = wait_until_over(client, admin, waiting["id"])
    assert (end["status"], statuses(end)) == ("done", ["done"])


def test_rsp_01_a_run_that_could_not_be_closed_is_closed_later(world: World) -> None:
    """Nothing can be stored in the middle of it, not even that it failed. No restart needed."""
    app, client, admin = world
    runtime = started(app)
    engine, units, away = runtime.engine, runtime.engine._units, threading.Event()
    real, calls = engine._step, []
    abandon, given_up = engine._abandon, threading.Event()

    def unit() -> Any:
        if away.is_set():
            raise OperationalError("BEGIN", {}, Exception("database is locked"))
        return units()

    def step(*args: Any) -> str:
        calls.append(1)
        if len(calls) == 2:
            away.set()
        return real(*args)

    def last_try(*args: Any) -> None:
        abandon(*args)
        given_up.set()

    engine._units, engine._step = unit, step  # type: ignore[method-assign]
    engine._abandon = last_try  # type: ignore[method-assign]
    waiting = ask(client, admin, incident(app))
    act(client, admin, waiting["id"], "approve")
    assert given_up.wait(5)
    assert run(client, admin, waiting["id"])["status"] == "running"
    away.clear()
    closed = wait_until_over(client, admin, waiting["id"])
    assert (closed["status"], statuses(closed)) == ("failed", ["done", "skipped", "skipped"])
    assert closed["can_roll_back"] is False  # ended sessions cannot be put back
    assert audited(app, "playbook.run_finished") == 1


def test_rsp_01_detection_reads_no_files_while_the_worker_does(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It holds the database's only lock: a folder of hostile files would stop all other work."""
    from trustgrid.response import store as module

    app, _, _ = world
    runtime = started(app)
    real, readers = module.load, []

    def load(text: str) -> Any:
        readers.append(threading.get_ident())
        return real(text)

    monkeypatch.setattr(module, "load", load)
    case = incident(app)
    for n in range(5):
        write(tmp_path / "playbooks", playbook(id=f"M-{n}"), f"m{n}.yaml")
        with session_scope(app.state.session_factory) as session:
            on_incident(session, case, settings=app.state.settings, playbooks=runtime.store)
    assert threading.get_ident() not in readers


# One organization and the others ----------------------------------------------------------------
def test_rsp_01_hanging_steps_of_one_organization_hold_up_nobody_else(
    world: World, tmp_path: Path
) -> None:
    app, client, admin = world
    write(tmp_path / "playbooks", playbook(
        "\n  - {action: disable_account, target: '${incident.actor}', timeout: 60s}"
    ))  # fmt: skip
    with session_scope(app.state.session_factory) as session:
        other = OrganizationRepository(session).add(Organization(name="Other")).id
    here, there = ({**admin, "X-Organization": i} for i in (DEFAULT, other))
    never = threading.Event()
    slow = Odd("disable_account", lambda t, go: (t.ref == "ok" or never.wait(30), go())[1])
    started(app, slow)
    names = [f"a{n}" for n in range(5)]
    targets(app, *(("account", n) for n in names))
    targets(app, ("account", "ok"), organization=other)
    runs = []
    for n, name in enumerate(names):
        case = incident(app, machine_login(T - timedelta(hours=9 * (n + 1)), name))
        runs.append(ask(client, here, case)["id"])
        act(client, here, runs[-1], "approve")
    end = time.monotonic() + 5
    while slow.calls < 2:
        assert time.monotonic() < end
        time.sleep(0.02)
    quick = ask(client, there, incident(app, machine_login(T, "ok"), other))
    act(client, there, quick["id"], "approve")
    assert wait_until_over(client, there, quick["id"], 5)["status"] == "done"
    time.sleep(1.2)  # another look: still two at once
    assert slow.calls == 3
    never.set()
    for one in runs:  # and the rest is not forgotten
        assert wait_until_over(client, here, one, 15)["status"] == "done"


def test_rsp_03_the_limit_holds_for_runs_that_start_at_the_same_moment(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _, _ = world
    runtime_of(app).stop()
    monkeypatch.setattr("trustgrid.incidents.detection.tell_response", lambda *_, **__: None)
    folder = tmp_path / "auto"
    write(folder, playbook("\n  - {action: disable_account, target: '${incident.actor}'}",
                           mode="auto"))  # fmt: skip
    names = [f"svc-{n}" for n in range(8)]
    targets(app, *(("account", n) for n in names))
    cases = [
        incident(app, machine_login(T - timedelta(hours=9 * n), name, src_ip=f"203.0.113.{n + 1}"))
        for n, name in enumerate(names)
    ]
    assert len(set(cases)) == len(names)
    settings = app.state.settings.model_copy(
        update={"action_mode": "auto", "max_actions_per_hour": 3}
    )
    books = PlaybookStore(folder, tmp_path / "none")
    books.entries()

    # Everybody counts before anybody stores, unless they take turns.
    counted = threading.Barrier(len(cases))
    real = ResponseRepository.automatic_actions

    def count(self: ResponseRepository, *args: Any) -> int:
        found = real(self, *args)
        with contextlib.suppress(threading.BrokenBarrierError):
            counted.wait(0.2)
        return found

    monkeypatch.setattr(ResponseRepository, "automatic_actions", count)

    def start(case: str) -> list[str]:
        with session_scope(app.state.session_factory) as session:
            return on_incident(session, case, settings=settings, playbooks=books, now=NOW)

    together([lambda case=case: start(case) for case in cases])
    with session_scope(app.state.session_factory) as session:
        found = sorted(session.scalars(select(PlaybookRunRecord.status)))
    assert found == ["blocked"] * 5 + ["running"] * 3
