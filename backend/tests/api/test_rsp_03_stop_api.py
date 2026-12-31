"""RSP-03: the emergency stop, and stopping one run."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from helpers import make_app
from incident_helpers import API, NOW, sign_in
from live_helpers import World as RealWorld
from live_helpers import ada_events, starter
from response_helpers import (
    Odd,
    act,
    activity,
    ask,
    incident,
    opened,
    playbook,
    run,
    state,
    statuses,
    targets,
    use,
    world_with,
    write,
)
from trustgrid.audit.recorder import AuditActor, bind_actor
from trustgrid.db.models import PlatformSettingRecord
from trustgrid.db.platform_setting_repository import PlatformSettingRepository
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response import stop
from trustgrid.response.runs import stop_run
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

STOP = f"{API}/response/stop"
TWO = """
  - {action: disable_account, target: '${incident.actor}'}
  - {action: block_address, target: '${incident.addresses}'}
"""
World = tuple[FastAPI, TestClient, dict[str, str]]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    write(tmp_path / "playbooks", playbook(TWO))
    app = make_app(action_mode="approval", playbooks_dir=tmp_path / "playbooks")
    with TestClient(app, raise_server_exceptions=False) as client:
        targets(app, ("account", "svc-sync"), ("address", "203.0.113.9"))
        yield app, client, sign_in(client, app, Role.ADMIN)


def put(client: TestClient, headers: dict[str, str], stopped: bool, status: int = 200) -> Any:
    body = {"stopped": stopped, "reason": "drill"}
    answer = client.put(STOP, json=body, headers=headers)
    assert answer.status_code == status, answer.text
    return answer.json()


def pull(app: FastAPI) -> None:
    """The emergency stop, from inside a step."""
    with session_scope(app.state.session_factory) as session:
        bind_actor(session, AuditActor(None, "admin@example.com", "admin"))
        stop.change(session, True, "drill", NOW)


def audited(client: TestClient, headers: dict[str, str], action: str) -> list[dict[str, Any]]:
    found = client.get(f"{API}/audit", params={"action": action}, headers=headers).json()["items"]
    return list(found)


# Who may ----------------------------------------------------------------------------------------
def test_rsp_03_who_may_stop_and_who_may_lift_it(world: World) -> None:
    app, client, admin = world
    none = {"stopped": False, "since": None, "by": None, "reason": None}
    for role, mine in ((Role.VIEWER, None), (Role.ANALYST, None), (Role.AUDITOR, None),
                       (Role.ENTERPRISE, DEFAULT)):  # fmt: skip
        headers = sign_in(client, app, role, mine)
        assert client.get(STOP, headers=headers).json() == none
        put(client, headers, True, 403)
    on = put(client, admin, True)
    assert (on["stopped"], on["by"], on["reason"]) == (True, "admin@example.com", "drill")
    assert on["since"]
    assert client.get(STOP, headers=admin).json() == on
    theirs = client.get(STOP, headers=headers).json()  # an organization's own people
    assert (theirs["stopped"], theirs["by"]) == (True, "Platform team")
    put(client, headers, False, 403)
    assert put(client, admin, True) == on  # again changes nothing
    assert put(client, admin, False) == none
    assert client.get(STOP, headers=admin).json() == none
    assert client.get(STOP).status_code == 401
    blank = {"stopped": True, "reason": "  "}
    assert client.put(STOP, json=blank, headers=admin).status_code == 422
    assert [len(audited(client, admin, f"response.{a}")) for a in ("stopped", "resumed")] == [1, 1]


# What it stops ----------------------------------------------------------------------------------
def test_rsp_03_nothing_acts_while_stopped_and_undo_still_works(world: World) -> None:
    app, client, admin = world
    case = incident(app)
    done = act(client, admin, ask(client, admin, case)["id"], "approve")
    assert statuses(done) == ["done", "done"]
    act(client, admin, done["id"], "rollback")
    done = act(client, admin, ask(client, admin, case)["id"], "approve")
    waiting = ask(client, admin, case)
    put(client, admin, True)
    refused = act(client, admin, waiting["id"], "approve", 409)
    assert (refused["code"], "emergency stop" in refused["message"]) == ("response_stopped", True)
    assert ask(client, admin, case, status=409)["code"] == "response_stopped"
    assert ask(client, admin, case, dry_run=True)["status"] == "done"  # that changes nothing
    act(client, admin, waiting["id"], "reject")
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"
    assert state(app, "account", "svc-sync")["enabled"] is True


def test_rsp_03_it_stops_a_run_in_the_middle(world: World) -> None:
    app, client, admin = world

    def pulled(_target: Any, real: Any) -> Any:
        pull(app)
        return real()

    use(app, Odd("disable_account", pulled))
    case = incident(app)
    ended = act(client, admin, ask(client, admin, case)["id"], "approve")
    assert (ended["status"], statuses(ended)) == ("failed", ["done", "skipped"])
    assert "emergency stop" in ended["actions"][1]["reason"]
    assert state(app, "address", "203.0.113.9")["blocked"] is False


def test_rsp_03_an_approved_run_that_had_not_begun_does_not_begin(world: World) -> None:
    app, client, admin = world
    waiting = ask(client, admin, incident(app))
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            waiting["id"], "waiting_approval", {"status": "running", "decided_by": "a@b.example"}
        )
    pull(app)
    use(app).run_pending()  # as after a start
    ended = run(client, admin, waiting["id"])
    assert (ended["status"], statuses(ended)) == ("failed", ["skipped", "skipped"])
    put(client, admin, False)
    runtime_of(app).run_pending()  # it does not come back to life
    assert run(client, admin, waiting["id"])["status"] == "failed"


def test_rsp_03_automatic_runs_are_blocked_while_stopped(tmp_path: Path) -> None:
    app = world_with(tmp_path / "p", playbook(TWO, mode="auto"))
    with TestClient(app) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"), ("address", "203.0.113.9"))
        put(client, admin, True)
        case = incident(app)
        opened(app, case)
        [found] = client.get(f"{API}/runs", headers=admin).json()["items"]
        assert found["status"] == "blocked"
        assert any("emergency stop" in why for why in found["blocked_reasons"])
        assert state(app, "account", "svc-sync")["enabled"] is True


@pytest.mark.parametrize("how", ["odd", "away"])
def test_rsp_03_when_it_cannot_be_read_nothing_acts(
    world: World, how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, client, admin = world
    waiting = ask(client, admin, incident(app))
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            waiting["id"], "waiting_approval", {"status": "running", "decided_by": "a@b.example"}
        )
        if how == "odd":
            session.add(
                PlatformSettingRecord(key=stop.KEY, value=7, updated_by="x", updated_at=NOW)
            )

    def away(*_: Any) -> Any:
        raise RuntimeError("away")

    if how == "away":
        monkeypatch.setattr(PlatformSettingRepository, "get", away)
    runtime_of(app).run_pending()
    monkeypatch.undo()
    ended = run(client, admin, waiting["id"])
    assert (ended["status"], statuses(ended)) == ("failed", ["skipped", "skipped"])
    assert state(app, "account", "svc-sync")["enabled"] is True
    if how == "odd":
        assert client.get(STOP, headers=admin).json()["stopped"] is True
        assert put(client, admin, False)["stopped"] is False


def test_rsp_03_the_settings_page_knows_nothing_of_it(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    app, client, admin = world
    pull(app)
    assert client.get(f"{API}/settings", headers=admin).status_code == 200
    assert "stored_setting_ignored" not in capsys.readouterr().out


# Real systems -----------------------------------------------------------------------------------
@pytest.fixture
def real() -> RealWorld:
    return RealWorld()


@pytest.fixture
def make(tmp_path: Path, real: RealWorld) -> Iterator[Any]:
    yield from starter(tmp_path, real)


def test_rsp_03_no_request_to_a_real_system_but_for_an_undo(make: Any, real: RealWorld) -> None:
    user = real.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    ask(client, admin, case, live=True, dry_run=True)
    waiting = ask(client, admin, case, live=True)
    later = ask(client, admin, case, live=True)
    put(client, admin, True)
    real.calls.clear()
    for refused in (
        act(client, admin, waiting["id"], "approve", 409),
        ask(client, admin, case, live=True, dry_run=True, status=409),
        ask(client, admin, case, live=True, status=409),
    ):
        assert refused["code"] == "response_stopped"
    assert not real.calls
    put(client, admin, False)
    assert statuses(act(client, admin, waiting["id"], "approve")) == ["done"]
    put(client, admin, True)
    assert act(client, admin, waiting["id"], "rollback")["status"] == "rolled_back"
    assert user["accountEnabled"] is True
    act(client, admin, later["id"], "stop")


def test_rsp_03_between_reading_and_changing_a_real_account(make: Any, real: RealWorld) -> None:
    user = real.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    ask(client, admin, case, live=True, dry_run=True)
    waiting = ask(client, admin, case, live=True)
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            waiting["id"], "waiting_approval", {"status": "running", "decided_by": "a@b.example"}
        )
    real.changes.clear()
    real.instead("GET /", lambda: pull(app))
    runtime_of(app).run_pending()
    ended = run(client, admin, waiting["id"])
    assert ended["status"] == "failed"
    assert "emergency stop" in ended["actions"][0]["reason"]
    assert (real.changes, user["accountEnabled"]) == ([], True)


# One run ----------------------------------------------------------------------------------------
def test_rsp_03_a_waiting_run_can_be_taken_back(world: World) -> None:
    app, client, admin = world
    analyst = sign_in(client, app, Role.ANALYST)
    other = sign_in(client, app, Role.ANALYST, None, "other@example.com")
    viewer = sign_in(client, app, Role.VIEWER)
    theirs = sign_in(client, app, Role.ENTERPRISE, DEFAULT)
    case = incident(app)
    waiting = ask(client, analyst, case)
    url = f"{API}/runs/{waiting['id']}/stop"
    for headers, reason, status in ((viewer, "no", 403), (other, "no", 403), (analyst, " ", 422)):
        assert client.post(url, json={"reason": reason}, headers=headers).status_code == status
    ended = act(client, analyst, waiting["id"], "stop")
    assert (ended["status"], ended["decided_by"]) == ("rejected", "analyst@example.com")
    assert ended["decision_reason"] == "a reason"
    assert statuses(ended) == ["skipped", "skipped"]
    act(client, admin, waiting["id"], "stop", 409)
    act(client, admin, "nope", "stop", 404)
    [entry] = audited(client, admin, "playbook.run_stopped")
    assert entry["after"]["status"] == "rejected"
    # An organization's own approver, for a run of somebody else.
    assert act(client, theirs, ask(client, analyst, case)["id"], "stop")["status"] == "rejected"


def test_rsp_03_only_an_approver_stops_a_running_run(world: World) -> None:
    app, client, admin = world
    analyst = sign_in(client, app, Role.ANALYST)
    waiting = ask(client, analyst, incident(app))
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            waiting["id"], "waiting_approval", {"status": "running", "decided_by": "a@b.example"}
        )
    act(client, analyst, waiting["id"], "stop", 403)
    assert act(client, admin, waiting["id"], "stop")["status"] == "running"
    runtime_of(app).run_pending()
    ended = run(client, admin, waiting["id"])
    assert (ended["status"], statuses(ended)) == ("failed", ["skipped", "skipped"])


@pytest.mark.parametrize("mine", [None, DEFAULT])
@pytest.mark.parametrize("which", ["disable_account", "block_address"])
def test_rsp_03_a_running_run_ends_after_the_step_under_way(
    world: World, mine: str | None, which: str
) -> None:
    app, client, admin = world
    who = "boss@example.com"
    sign_in(client, app, Role.ENTERPRISE if mine else Role.ANALYST, mine, who)
    case = incident(app)
    waiting = ask(client, admin, case)

    def stopped(_target: Any, real: Any) -> Any:
        with session_scope(app.state.session_factory) as session:
            bind_actor(session, AuditActor(None, who, "analyst"))
            stop_run(
                session, runtime_of(app).engine, waiting["id"], "wrong one", NOW, approver=True
            )
        return real()

    use(app, Odd(which, stopped))
    ended = act(client, admin, waiting["id"], "approve")
    first = which == "disable_account"
    assert ended["status"] == "failed"
    assert statuses(ended) == (["done", "skipped"] if first else ["done", "done"])
    shown = who if mine else "the platform team"
    if first:
        assert ended["actions"][1]["reason"] == f"Not done: stopped by {shown}: wrong one"
    assert any(f"stopped by {shown}" in text for text in activity(client, admin, case))
    [entry] = audited(client, admin, "playbook.run_stopped")
    assert entry["after"]["status"] == "running"
    assert entry["actor"]["email"] == who
    assert act(client, admin, waiting["id"], "rollback")["status"] == "rolled_back"
