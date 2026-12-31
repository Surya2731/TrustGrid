"""RSP-10: what must never happen on a real system, whoever approves it. All of them are
stand-ins."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from helpers import add_user
from incident_helpers import API, NOW, sign_in
from live_helpers import (
    ADA,
    ARN,
    DISABLE,
    KEY,
    LOGIN,
    World,
    ada_events,
    aws_events,
    connect,
    live_app,
)
from response_helpers import act, ask, incident, playbook, run, statuses, targets, write
from trustgrid.db.models import IncidentRecord, LiveConnectionRecord, PlaybookRunRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response.runs import NOT_READY
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.user import Role

ALL = """
  - {action: disable_account, target: '${incident.actor}'}
  - {action: revoke_sessions, target: '${incident.actor}'}
  - {action: rotate_key, target: '${incident.keys}'}
"""


@pytest.fixture
def world() -> World:
    found = World()
    found.user()
    found.okta_user()
    found.iam_user()
    return found


@pytest.fixture
def setup(tmp_path: Path, world: World) -> Any:
    app = live_app(tmp_path / "p", world)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield app, client, sign_in(client, app, Role.ADMIN), world


Setup = tuple[FastAPI, TestClient, dict[str, str], World]


def dry_then_ask(client: TestClient, headers: dict[str, str], case: str) -> dict[str, Any]:
    ask(client, headers, case, live=True, dry_run=True)
    return ask(client, headers, case, live=True)


# T01 --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("dry_run", [True, False])
def test_rsp_10_t01_by_default_a_real_action_is_refused_and_says_how_to_enable_it(
    tmp_path: Path, world: World, dry_run: bool
) -> None:
    app = live_app(tmp_path / "p", world, enable_live_actions=False, allow_external_calls=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        case = incident(app, ada_events())
        told = ask(client, admin, case, live=True, dry_run=dry_run, status=409)["message"]
        for word in ("TRUSTGRID_ENABLE_LIVE_ACTIONS=true", "TRUSTGRID_ALLOW_EXTERNAL_CALLS=true",
                     "Live connections"):  # fmt: skip
            assert word in told
        assert client.get(f"{API}/runs", headers=admin).json()["total"] == 0
    assert not world.calls


@pytest.mark.parametrize("off", ["enable_live_actions", "allow_external_calls"])
def test_rsp_10_t01_one_of_the_two_settings_is_not_enough(
    tmp_path: Path, world: World, off: str
) -> None:
    app = live_app(tmp_path / "p", world, **{off: False})
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        told = ask(client, admin, incident(app, ada_events()), live=True, status=409)["message"]
        assert f"TRUSTGRID_{off.upper()}" in told
    assert not world.calls


def test_rsp_10_t01_without_an_enabled_connection_that_can_do_it(setup: Setup) -> None:
    app, client, admin, world = setup
    case = incident(app, ada_events())
    told = ask(client, admin, case, live=True, dry_run=True, status=409)["message"]
    assert "Disable the account" in told
    assert "Entra ID, Okta or AWS" in told
    connect(client, admin, "okta", on=False)
    ask(client, admin, case, live=True, dry_run=True, status=409)
    assert not world.changes


# T02 --------------------------------------------------------------------------------------------
def test_rsp_10_t02_without_a_dry_run_on_the_real_systems_it_is_refused(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "okta")
    case = incident(app, ada_events())
    told = ask(client, admin, case, live=True, status=409)["message"]
    assert "no dry run on the real systems" in told
    targets(app, ("account", LOGIN))
    ask(client, admin, case, dry_run=True)  # one on the simulated systems does not count
    ask(client, admin, case, live=True, status=409)
    ask(client, admin, case, live=True, dry_run=True)
    assert ask(client, admin, case, live=True)["status"] == "waiting_approval"
    assert not world.changes


def test_rsp_10_t02_a_dry_run_counts_for_a_day(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "okta")
    case = incident(app, ada_events())
    waiting = dry_then_ask(client, admin, case)

    def older(by: timedelta) -> None:
        with session_scope(app.state.session_factory) as session:
            for row in session.scalars(select(PlaybookRunRecord).where(PlaybookRunRecord.dry_run)):
                row.finished_at = (row.finished_at or NOW) - by

    older(timedelta(hours=23, minutes=50))
    ask(client, admin, case, live=True)
    older(timedelta(minutes=20))
    ask(client, admin, case, live=True, status=409)
    # Nor may the one that was asked for in time be approved now.
    assert "24 hours" in act(client, admin, waiting["id"], "approve", 409)["message"]
    assert run(client, admin, waiting["id"])["status"] == "waiting_approval"
    assert not world.changes


def test_rsp_10_t02_a_dry_run_that_found_something_else_does_not_count(
    setup: Setup, tmp_path: Path
) -> None:
    app, client, admin, world = setup
    connect(client, admin, "okta")
    case = incident(app, ada_events())
    waiting = dry_then_ask(client, admin, case)
    # The login now belongs to somebody else: another account under the same name.
    user = world.okta.pop("00uADA00000000000001")
    world.okta["00uEVE00000000000009"] = {**user, "id": "00uEVE00000000000009"}
    told = ask(client, admin, case, live=True, status=409)["message"]
    assert "not what the last dry run" in told
    act(client, admin, waiting["id"], "approve", 409)
    # And a playbook that was changed since is another one.
    world.okta["00uADA00000000000001"] = world.okta.pop("00uEVE00000000000009")
    world.okta["00uADA00000000000001"]["id"] = "00uADA00000000000001"
    ask(client, admin, case, live=True)
    write(tmp_path / "p", playbook(DISABLE, name="Another"))
    runtime_of(app).store.look()
    ask(client, admin, case, live=True, status=409)
    assert not world.changes


# T03 --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("listed", ["break_glass_accounts", "protected_accounts"])
@pytest.mark.parametrize(
    "name",
    [
        LOGIN, "ADA@corp.example", "CORP\\ada",
        # Names that only the real system knows her by:
        "emergency-1@corp.example", "E-7", "Ada King", "spare@home.example",
    ],
)  # fmt: skip
def test_rsp_10_t03_a_break_glass_account_is_blocked_even_with_approval(
    tmp_path: Path, name: str, listed: str
) -> None:
    world = World()
    world.user(
        otherMails=["spare@home.example"], employeeId="E-7",
        proxyAddresses=["SMTP:ada@corp.example", "smtp:emergency-1@corp.example"],
    )  # fmt: skip
    app = live_app(tmp_path / "p", world, **{listed: [name]})
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, "entra")
        waiting = dry_then_ask(client, admin, incident(app, ada_events()))
        assert statuses(waiting) == ["skipped"]
        assert "Left alone: this is a protected account" in waiting["actions"][0]["reason"]
        assert statuses(act(client, admin, waiting["id"], "approve")) == ["skipped"]
    assert not world.changes
    assert world.entra[ADA]["accountEnabled"] is True


def test_rsp_10_t03_protected_between_the_approval_and_the_change(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    waiting = dry_then_ask(client, admin, incident(app, ada_events()))
    world.calls.clear()
    seen: list[int] = []

    def protect() -> None:  # the last read before the change
        seen.append(1)
        if len(seen) == 2:
            app.state.settings.break_glass_accounts = [LOGIN]

    world.instead("GET /users/", protect, 5)
    done = act(client, admin, waiting["id"], "approve")
    assert len(seen) == 2  # once to approve, once to do
    assert statuses(done) == ["skipped"]
    assert "protected account" in done["actions"][0]["reason"]
    assert (done["actions"][0]["before"], done["actions"][0]["after"]) == (None, None)
    assert not world.changes


def test_rsp_10_t03_an_administrator_and_the_key_of_a_protected_one(
    tmp_path: Path, world: World
) -> None:
    app = live_app(tmp_path / "p", world, ALL, protected_accounts=[ARN])
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, "aws", "okta")
        waiting = dry_then_ask(client, admin, incident(app, aws_events()))
        done = act(client, admin, waiting["id"], "approve")
        assert statuses(done) == ["skipped"] * 3
        assert "it belongs to, or is, a protected account" in done["actions"][2]["reason"]
        assert not world.changes
        add_user(app, email=LOGIN, role=Role.ADMIN)
        waiting = dry_then_ask(client, admin, incident(app, ada_events()))
        done = act(client, admin, waiting["id"], "approve")
        assert "administrator of TRUSTGRID" in done["actions"][0]["reason"]
    assert not world.changes


def test_rsp_10_t03_undo_does_not_touch_a_protected_account_either(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    waiting = dry_then_ask(client, admin, incident(app, ada_events()))
    act(client, admin, waiting["id"], "approve")
    assert len(world.changes) == 1
    app.state.settings.break_glass_accounts = [LOGIN]
    undone = act(client, admin, waiting["id"], "rollback")
    assert undone["actions"][0]["rollback"] == "failed"
    assert "protected account" in undone["actions"][0]["rollback_reason"]
    assert len(world.changes) == 1


# The three switches -----------------------------------------------------------------------------
def _settings_off(app: FastAPI, name: str) -> None:
    setattr(app.state.settings, name, False)


def _connection_off(app: FastAPI, _: str) -> None:
    with app.state.session_factory() as session:
        session.execute(update(LiveConnectionRecord).values(enabled=False))
        session.commit()


def _connection_gone(app: FastAPI, _: str) -> None:
    with app.state.session_factory() as session:
        session.execute(LiveConnectionRecord.__table__.delete())  # type: ignore[attr-defined]
        session.commit()


SWITCHES = [
    pytest.param(_settings_off, "enable_live_actions", id="live-actions"),
    pytest.param(_settings_off, "allow_external_calls", id="outside-calls"),
    pytest.param(_connection_off, "", id="connection"),
    pytest.param(_connection_gone, "", id="connection-removed"),
]


@pytest.mark.parametrize(("switch", "name"), SWITCHES)
def test_rsp_10_a_run_that_waits_when_a_switch_goes_off_is_refused(
    setup: Setup, switch: Any, name: str
) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    waiting = dry_then_ask(client, admin, incident(app, ada_events()))
    world.calls.clear()
    switch(app, name)
    act(client, admin, waiting["id"], "approve", 409)
    assert run(client, admin, waiting["id"])["status"] == "waiting_approval"
    assert not world.calls
    assert act(client, admin, waiting["id"], "reject")["status"] == "rejected"  # always works


@pytest.mark.parametrize(("switch", "name"), SWITCHES)
def test_rsp_10_a_switch_that_goes_off_during_a_run_stops_the_next_request(
    tmp_path: Path, world: World, switch: Any, name: str
) -> None:
    app = live_app(tmp_path / "p", world, ALL.replace("actor", "actors"), more="on_error: continue")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, "entra")
        write(tmp_path / "p", playbook("""
  - {action: disable_account, target: '${incident.actor}'}
  - {action: revoke_sessions, target: '${incident.actor}'}
""", more="on_error: continue"))  # fmt: skip
        runtime_of(app).store.look()
        waiting = dry_then_ask(client, admin, incident(app, ada_events()))
        # The first change is made, and at that moment somebody pulls the switch.
        world.instead("PATCH", lambda: switch(app, name))
        done = act(client, admin, waiting["id"], "approve")
        assert statuses(done) == ["done", "failed"]
        assert "switched off" in done["actions"][1]["reason"] or (
            "no longer connected" in done["actions"][1]["reason"]
        )
        assert done["status"] == "failed"
        assert world.calls[-1].what.startswith("PATCH")  # not even a read came after it


def test_rsp_10_a_switch_between_the_last_read_and_the_change(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    waiting = dry_then_ask(client, admin, incident(app, ada_events()))
    seen: list[int] = []

    def off() -> None:
        seen.append(1)
        if len(seen) == 2:
            _connection_off(app, "")

    world.instead("GET /users/", off, 5)
    done = act(client, admin, waiting["id"], "approve")
    assert statuses(done) == ["failed"]
    assert "switched off" in done["actions"][0]["reason"]
    assert not world.changes


# Never automatic --------------------------------------------------------------------------------
def test_rsp_10_an_automatic_run_never_acts_on_a_real_system(tmp_path: Path, world: World) -> None:
    app = live_app(tmp_path / "p", world, action_mode="auto")
    write(tmp_path / "p", playbook(DISABLE, mode="auto"))
    runtime_of(app).store.look()
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, "entra", "okta")
        world.calls.clear()
        targets(app, ("account", LOGIN))
        case = incident(app, ada_events())
        runtime_of(app).run_pending()  # detection wrote it down
        [started] = client.get(f"{API}/runs", headers=admin).json()["items"]
        found = run(client, admin, started["id"])
        assert (found["live"], found["status"]) == (False, "done")  # on the simulated ones
        assert not world.calls
        # With the mode on auto, asking for a live run still waits for a person.
        assert dry_then_ask(client, admin, case)["status"] == "waiting_approval"
    assert not world.changes


@pytest.mark.parametrize(
    "values", [{"decided_by": None}, {"started_by_rule": True}, {"dry_run": True}]
)
def test_rsp_10_a_live_run_that_nobody_approved_is_closed_and_not_done(
    setup: Setup, values: dict[str, Any]
) -> None:
    """Whatever wrote it: a mistake in a later version, or a hand in the database."""
    app, client, admin, world = setup
    connect(client, admin, "entra")
    waiting = dry_then_ask(client, admin, incident(app, ada_events()))
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            waiting["id"], "waiting_approval",
            {"status": "running", "decided_by": "admin@example.com", **values},
        )  # fmt: skip
    world.calls.clear()
    assert runtime_of(app).run_pending() == 1
    found = run(client, admin, waiting["id"])
    assert (found["status"], statuses(found)) == ("failed", ["skipped"])
    assert "needs a person who approves it" in found["actions"][0]["reason"]
    assert not world.calls


def test_rsp_10_dry_run_mode_refuses_a_real_run_and_allows_a_dry_one(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    case = incident(app, ada_events())
    waiting = dry_then_ask(client, admin, case)
    app.state.settings.action_mode = "dry_run"
    assert ask(client, admin, case, live=True, dry_run=True)["status"] == "done"
    assert "TRUSTGRID_ACTION_MODE" in ask(client, admin, case, live=True, status=409)["message"]
    act(client, admin, waiting["id"], "approve", 409)
    assert not world.changes


def test_rsp_10_a_made_up_incident_never_reaches_a_real_system(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    case = incident(app, ada_events())
    with session_scope(app.state.session_factory) as session:
        session.scalars(select(IncidentRecord)).one().synthetic = True
    world.calls.clear()
    told = ask(client, admin, case, live=True, dry_run=True, status=409)["message"]
    assert "made up" in told
    assert not world.calls


# A dry run reads only ---------------------------------------------------------------------------
def test_rsp_10_a_dry_run_on_the_real_systems_only_reads(tmp_path: Path, world: World) -> None:
    every = """
  - {action: disable_account, target: '${incident.actor}'}
  - {action: enable_account, target: '${incident.actor}'}
  - {action: revoke_sessions, target: '${incident.actor}'}
  - {action: reset_password, target: '${incident.actor}'}
  - {action: reset_mfa, target: '${incident.actor}'}
  - {action: rotate_key, target: '${incident.keys}'}
  - {action: revoke_oauth_grants, target: '${incident.grants}'}
"""
    world.only_reads = True  # any other request fails the test
    app = live_app(tmp_path / "p", world, every)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, "entra", "okta", "aws")
        for events in (ada_events(attributes={"access_key_id": KEY}), aws_events()):
            found = ask(client, admin, incident(app, events), live=True, dry_run=True)
            assert (found["status"], found["live"], found["dry_run"]) == ("done", True, True)
            assert "planned" in statuses(found)
    assert not world.changes


# The protected accounts must be known -----------------------------------------------------------
def test_rsp_10_nothing_acts_until_the_protected_accounts_were_read(setup: Setup) -> None:
    app, client, admin, world = setup
    connect(client, admin, "entra")
    case = incident(app, ada_events())
    waiting = dry_then_ask(client, admin, case)
    targets(app, ("account", LOGIN))
    simulated = ask(client, admin, case)
    runtime = runtime_of(app)
    assert runtime.keeper is app.state.settings_keeper

    class Keeper:
        def load(self, _sessions: Any) -> bool:
            return False

    good, runtime.keeper = runtime.keeper, Keeper()  # type: ignore[assignment]
    assert ask(client, admin, case, status=409)["message"] == NOT_READY  # simulated ones too
    assert ask(client, admin, case, live=True, status=409)["message"] == NOT_READY
    for waits in (waiting, simulated):
        assert act(client, admin, waits["id"], "approve", 409)["message"] == NOT_READY
        assert run(client, admin, waits["id"])["status"] == "waiting_approval"
    ask(client, admin, case, dry_run=True)  # which changes nothing

    # One that may start already, as an automatic one, waits and is not lost.
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            simulated["id"], "waiting_approval", {"status": "running"}
        )
    assert runtime.run_pending() == 0
    assert run(client, admin, simulated["id"])["status"] == "running"
    runtime.keeper = good
    assert runtime.run_pending() == 1
    assert run(client, admin, simulated["id"])["status"] == "done"
    done = act(client, admin, simulated["id"], "rollback")
    assert done["status"] == "rolled_back"
    assert not world.changes
