"""RSP-10: a run on real systems from the dry run to the undo, and everything that can go wrong on
the way. The systems are stand-ins (live_helpers.py)."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from access_helpers import audited
from incident_helpers import API, NOW, event, machine_login, sign_in
from live_helpers import (
    ADA,
    ADA_OKTA,
    APP_ID,
    DENY,
    KEY,
    LOGIN,
    SECRETS,
    T,
    World,
    ada_events,
    aws_events,
    connect,
    live_app,
    no_answer,
    reply,
    starter,
    step,
    to_the_end,
)
from response_helpers import (
    act,
    activity,
    ask,
    incident,
    run,
    state,
    statuses,
    targets,
    wait_until_over,
)
from trustgrid.api.locks import bulk_write_lock
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import AlertRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response.live import steps
from trustgrid.response.live.errors import UnreachableError
from trustgrid.response.live.look import Question, look
from trustgrid.response.live.side import connected
from trustgrid.response.plan import Row
from trustgrid.response.targets import Wanted
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.event import Target
from trustgrid.schemas.user import Role


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def make(tmp_path: Path, world: World) -> Iterator[Any]:
    yield from starter(tmp_path, world)


# T04 --------------------------------------------------------------------------------------------
def test_rsp_10_t04_a_disabled_account_is_enabled_again_by_undo_and_audited(
    make: Any, world: World
) -> None:
    world.user()
    app, client, admin = make("entra")
    targets(app, ("account", LOGIN))
    case = incident(app, ada_events())

    dry = ask(client, admin, case, live=True, dry_run=True)
    [planned] = dry["actions"]
    assert (planned["status"], planned["target"]) == ("planned", f"entra:{LOGIN}")
    assert planned["before"] == {"name": "Ada King", "enabled": True}
    assert planned["after"] == {"name": "Ada King", "enabled": False}
    assert "Entra ID has it as Ada King" in planned["reason"]
    assert any("stand-ins" in reason for reason in dry["blocked_reasons"])
    assert not world.changes

    waiting = ask(client, admin, case, live=True)
    assert (waiting["status"], waiting["live"], waiting["affected"]) == (
        "waiting_approval", True, 1,
    )  # fmt: skip
    assert waiting["can_roll_back"] is False
    assert not world.changes
    done = act(client, admin, waiting["id"], "approve")
    assert (done["status"], statuses(done), done["can_roll_back"]) == ("done", ["done"], True)
    assert world.entra[ADA]["accountEnabled"] is False
    assert state(app, "account", LOGIN)["enabled"] is True  # the simulated one is another world

    undone = act(client, admin, waiting["id"], "rollback")
    assert (undone["status"], undone["actions"][0]["rollback"]) == ("rolled_back", "done")
    assert world.entra[ADA]["accountEnabled"] is True
    assert world.changes == [f"PATCH /users/{ADA}"] * 2
    assert undone["can_roll_back"] is False

    [did], [back] = audited(app, "playbook.action_done"), audited(app, "playbook.action_undone")
    for entry, before, after in ((did, True, False), (back, False, True)):
        assert (entry.target_type, entry.target_id) == ("live_account", ADA)
        assert entry.actor_email == "admin@example.com"
        assert (entry.before or {})["enabled"] is before
        assert (entry.after or {})["enabled"] is after
        assert (entry.after or {})["live"] is True
        assert (entry.after or {})["system"] == "entra"
        assert "Ada" not in f"{entry.before}{entry.after}"
        assert LOGIN not in f"{entry.before}{entry.after}"
    for action in ("run_requested", "run_approved", "run_finished", "run_rolled_back"):
        assert (audited(app, f"playbook.{action}")[-1].after or {})["live"] is True
    said = str(undone) + str(client.get(f"{API}/runs", headers=admin).json())
    assert "_live" not in said
    assert not [secret for secret in SECRETS if secret in said]


@pytest.mark.parametrize(
    ("kind", "action", "field", "target"),
    [
        ("okta", "disable_account", "actor", f"okta:{LOGIN}"),
        ("aws", "disable_account", "actor", "aws:svc-sync"),
        ("aws", "rotate_key", "keys", f"aws:{KEY}"),
    ],
)
def test_rsp_10_the_others_are_done_and_undone_too(
    make: Any, world: World, kind: str, action: str, field: str, target: str
) -> None:
    world.okta_user()
    world.iam_user()
    app, client, admin = make(kind, steps=step(action, field))
    events = ada_events() if kind == "okta" else aws_events()
    before = str((world.okta[ADA_OKTA]["status"], world.aws))
    done = to_the_end(client, admin, incident(app, events))
    assert (statuses(done), done["actions"][0]["target"]) == (["done"], target)
    assert str((world.okta[ADA_OKTA]["status"], world.aws)) != before
    undone = act(client, admin, done["id"], "rollback")
    assert undone["status"] == "rolled_back", undone["actions"]
    assert str((world.okta[ADA_OKTA]["status"], world.aws)) == before


def test_rsp_10_the_app_somebody_let_in_is_disabled_for_everybody(make: Any, world: World) -> None:
    app_ = world.app()
    app, client, admin = make("entra", steps=step("revoke_oauth_grants", "grants"))
    consent = event(
        T, LOGIN, "consent_to_application", target=Target(type="ServicePrincipal", id=APP_ID),
        attributes={"scopes": "Mail.ReadWrite offline_access"},
    )  # fmt: skip
    case = incident(app, [consent, *ada_events()])
    with session_scope(app.state.session_factory) as session:  # as DR-004, given an inventory
        session.scalars(select(AlertRecord)).one().event_ids = [consent.id]
    done = to_the_end(client, admin, case)
    assert [(a["target"], a["status"]) for a in done["actions"]] == [(f"entra:{APP_ID}", "done")]
    assert app_["accountEnabled"] is False
    act(client, admin, done["id"], "rollback")
    assert app_["accountEnabled"] is True


# What the plan says -----------------------------------------------------------------------------
def test_rsp_10_what_no_real_system_does_is_skipped_and_never_simulated(
    make: Any, world: World
) -> None:
    world.user()
    steps_ = "".join(
        [
            step("isolate_host", "hosts"), step("block_address", "addresses"),
            step("reset_mfa"), step("rotate_key"), step("revoke_oauth_grants"),
            step("disable_account"), "\n  - {action: notify, channel: team}",
        ]
    )  # fmt: skip
    app, client, admin = make("entra", "okta", "aws", steps=steps_)
    targets(app, ("address", "203.0.113.9"), ("account", LOGIN), ("host", "h-1"))
    case = incident(app, ada_events(device_id="h-1"))
    done = to_the_end(client, admin, case)
    assert statuses(done) == [*["skipped"] * 5, "done", "skipped"]
    reasons = [a["reason"] or "" for a in done["actions"]]
    for n, words in enumerate(
        (
            "cut a real host off", "a real firewall", "Okta knows no account", "Which keys",
            "Which apps",
        )
    ):  # fmt: skip
        assert words in reasons[n], reasons[n]
    assert "sends no message" in reasons[6]
    assert state(app, "address", "203.0.113.9") == {"blocked": False}
    assert state(app, "account", LOGIN)["enabled"] is True
    assert not any("to team" in text for text in activity(client, admin, case))


def test_rsp_10_one_login_in_two_systems_is_one_step_in_each(make: Any, world: World) -> None:
    world.user()
    world.okta_user()
    app, client, admin = make("entra", "okta", steps=step("revoke_sessions"))
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert [a["target"] for a in done["actions"]] == [f"entra:{LOGIN}", f"okta:{LOGIN}"]
    assert statuses(done) == ["done", "done"]
    assert {a["rollback"] for a in done["actions"]} == {"irreversible"}
    assert "cannot be opened again" in done["actions"][0]["rollback_reason"]
    assert done["can_roll_back"] is False
    act(client, admin, done["id"], "rollback", 409)


def test_rsp_10_none_and_several_are_refused(make: Any, world: World) -> None:
    app, client, admin = make("okta")
    case = incident(app, ada_events())
    dry = ask(client, admin, case, live=True, dry_run=True)
    assert "Okta knows no account" in dry["actions"][0]["reason"]
    # Two names of one login that are two accounts there: neither is taken.
    world.okta_user()
    world.okta_user("ada.k@corp.example", "00uKAY00000000000002")
    with app.state.session_factory() as session:
        connections = {"okta": connected(LiveRepository(session).all()[0])}
    row = Row("Disable", "disable_account", "account", None, True)
    question = Question(row, (Wanted((LOGIN, "00uKAY00000000000002"), "ada"),))
    [found] = look(runtime_of(app).live, connections, [question])
    assert "several that fit" in (found.skip or "")
    assert found.id is None
    assert not world.changes


def ada_events_named(actor_id: str, name: str) -> list[Any]:
    return list(machine_login(T + timedelta(minutes=1), actor_id, name=name, src_ip="198.51.100.4"))


@pytest.mark.parametrize(
    ("login", "actor_id", "name", "found"),
    [
        ("ann", "ann", "CORP\\ann", False),  # which company this ann is of, Okta does not say
        ("ann", "ann", "ann", True),
        ("ann@other.example", "ann@corp.example", "ann@corp.example", False),
        ("ann@corp.example", "ann@corp.example", "CORP\\ann", True),
        ("ann@other.example", "ann@other.example", "ann@corp.example", False),
        ("ann@other.example", ADA_OKTA, "ann@corp.example", True),  # Okta's own id is no guess
    ],
)
def test_rsp_10_the_company_part_of_a_login_counts(
    make: Any, world: World, login: str, actor_id: str, name: str, found: bool
) -> None:
    world.okta_user(login, email="", firstName="Ann", lastName="Lee")
    app, client, admin = make("okta")
    dry = ask(
        client, admin, incident(app, ada_events_named(actor_id, name)), live=True, dry_run=True
    )
    assert statuses(dry) == ["planned" if found else "skipped"], dry["actions"]


# When it goes wrong -----------------------------------------------------------------------------
def test_rsp_10_no_answer_and_it_was_done(make: Any, world: World) -> None:
    user = world.user()

    def done_but_silent() -> Any:
        user["accountEnabled"] = False
        raise no_answer()

    app, client, admin = make("entra")
    world.instead("PATCH", done_but_silent)
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert (done["status"], statuses(done)) == ("done", ["done"])
    assert len(world.changes) == 1  # asked once
    act(client, admin, done["id"], "rollback")
    assert user["accountEnabled"] is True


@pytest.mark.parametrize("later", [True, False])
def test_rsp_10_no_answer_and_nobody_knows(make: Any, world: World, later: bool) -> None:
    user = world.user()
    app, client, admin = make("entra")
    world.instead("PATCH", no_answer())
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert (done["status"], statuses(done)) == ("failed", ["timed_out"])
    assert "can still happen: look in Entra ID" in done["actions"][0]["reason"]
    assert done["actions"][0]["after"]["enabled"] is False  # what was asked for
    assert done["can_roll_back"] is True  # there may be something to undo
    [entry] = audited(app, "playbook.action_not_known")
    assert entry.target_id == ADA
    assert not audited(app, "playbook.action_done")
    if later:
        user["accountEnabled"] = False
        undone = act(client, admin, done["id"], "rollback")
        # Our own change that came late, or somebody else's decision? Nobody here can tell.
        assert undone["status"] == "failed"
        assert "somebody else later" in undone["actions"][0]["rollback_reason"]
        assert user["accountEnabled"] is False
        assert len(world.changes) == 1
    else:
        undone = act(client, admin, done["id"], "rollback")
        assert undone["status"] == "failed"
        assert "nothing to put back" in undone["actions"][0]["rollback_reason"]
        assert len(world.changes) == 1


def test_rsp_10_no_answer_and_it_cannot_be_read_either(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")

    def gone() -> Any:
        world.instead("GET", UnreachableError("could not be reached"), 9)
        raise no_answer()

    world.instead("PATCH", gone)
    # The line does not really wait in a test.
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert statuses(done) == ["timed_out"]
    assert "nobody here knows whether it was changed" in done["actions"][0]["reason"]


def test_rsp_10_sessions_that_no_system_tells_of(make: Any, world: World) -> None:
    user = world.user()
    app, client, admin = make("entra", steps=step("revoke_sessions"))
    world.instead("POST", no_answer())
    case = incident(app, ada_events())
    done = to_the_end(client, admin, case)
    assert statuses(done) == ["timed_out"]

    def done_but_silent() -> Any:
        user["signInSessionsValidFromDateTime"] = "2026-12-05T00:00:00Z"
        raise no_answer()

    world.instead("POST", done_but_silent)
    assert statuses(to_the_end(client, admin, case)) == ["done"]


def test_rsp_10_a_failure_in_the_middle_keeps_what_was_done(make: Any, world: World) -> None:
    world.user()
    both = step("disable_account") + step("revoke_sessions") + step("reset_password")
    app, client, admin = make("entra", steps=both)
    world.instead("POST", reply(403, {}))
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert (done["status"], statuses(done)) == ("failed", ["done", "failed", "skipped"])
    assert "User.RevokeSessions.All" in done["actions"][1]["reason"]
    assert (done["actions"][1]["before"], done["actions"][1]["after"]) == (None, None)
    assert "failed" in done["actions"][2]["reason"]
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"
    assert world.entra[ADA]["accountEnabled"] is True


def test_rsp_10_slow_down_is_heard(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    world.instead("PATCH", reply(429, retry_after="1"))
    case = incident(app, ada_events())
    assert statuses(to_the_end(client, admin, case)) == ["done"]
    world.entra[ADA]["accountEnabled"] = True
    world.instead("PATCH", reply(429, retry_after="3600"))
    done = to_the_end(client, admin, case)
    assert statuses(done) == ["failed"]
    assert "slow down" in done["actions"][0]["reason"]
    assert done["can_roll_back"] is False


def test_rsp_10_a_mistake_of_ours_after_the_request_was_sent_is_not_called_unchanged(
    make: Any, world: World
) -> None:
    world.user()
    app, client, admin = make("entra")
    world.instead("PATCH", RuntimeError(str(SECRETS)))
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert statuses(done) == ["timed_out"]
    assert not [secret for secret in SECRETS if secret in str(done)]


def test_rsp_10_it_is_so_already(make: Any, world: World) -> None:
    world.user(accountEnabled=False)
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    dry = ask(client, admin, case, live=True, dry_run=True)
    assert statuses(dry) == ["no_change"]
    done = to_the_end(client, admin, case)
    assert (statuses(done), done["can_roll_back"]) == (["no_change"], False)
    assert not world.changes


def test_rsp_10_the_account_is_gone_or_another_by_now(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    ask(client, admin, case, live=True, dry_run=True)
    waiting = ask(client, admin, case, live=True)
    seen: list[int] = []

    def deleted() -> None:
        seen.append(1)
        if len(seen) == 2:
            world.entra.clear()

    world.instead("GET /users/", deleted, 5)
    done = act(client, admin, waiting["id"], "approve")
    assert "no longer in Entra ID" in done["actions"][0]["reason"]
    assert not world.changes


# Undo -------------------------------------------------------------------------------------------
def test_rsp_10_undo_leaves_alone_what_somebody_else_changed_since(make: Any, world: World) -> None:
    world.user()
    world.okta_user()
    app, client, admin = make("entra", "okta")
    case = incident(app, ada_events())
    done = to_the_end(client, admin, case)
    assert statuses(done) == ["done", "done"]
    world.entra[ADA]["accountEnabled"] = True  # enabled by hand
    world.moved(ADA_OKTA, "ACTIVE")  # enabled by hand, and suspended again by hand
    world.moved(ADA_OKTA, "SUSPENDED")
    count = len(world.changes)
    undone = act(client, admin, done["id"], "rollback")
    assert undone["status"] == "done"
    assert [a["rollback_reason"] for a in undone["actions"]] == [steps.CHANGED] * 2
    assert len(world.changes) == count


def test_rsp_10_undo_leaves_what_a_later_run_counts_on(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    first, second = to_the_end(client, admin, case), to_the_end(client, admin, case)
    assert statuses(second) == ["no_change"]
    kept = act(client, admin, first["id"], "rollback")["actions"][0]
    assert f"{second['reference']} relies on it" in kept["rollback_reason"]
    assert world.entra[ADA]["accountEnabled"] is False


def test_rsp_10_undo_needs_the_connection_and_works_again_with_a_new_one(
    make: Any, world: World
) -> None:
    world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    made = client.get(f"{API}/live-connections", headers=admin).json()["items"][0]["id"]
    assert client.delete(f"{API}/live-connections/{made}", headers=admin).status_code == 204
    assert (audited(app, "live_connection.deleted")[0].after or {}) == {
        "runs_that_need_it_for_undo": 1
    }
    undone = act(client, admin, done["id"], "rollback")
    assert "no longer connected. Connect it again" in undone["actions"][0]["rollback_reason"]
    assert undone["can_roll_back"] is True
    connect(client, admin, "entra")
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"
    assert world.entra[ADA]["accountEnabled"] is True


def test_rsp_10_undo_never_goes_to_another_tenant(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    with session_scope(app.state.session_factory) as session:
        row = LiveRepository(session).all()[0]
        row.settings = {**row.settings, "tenant": "another.example"}
    world.calls.clear()
    undone = act(client, admin, done["id"], "rollback")
    assert "another tenant" in undone["actions"][0]["rollback_reason"]
    assert not world.calls


def test_rsp_10_undo_is_refused_while_a_setting_is_off(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    world.calls.clear()
    app.state.settings.allow_external_calls = False
    told = act(client, admin, done["id"], "rollback", 409)["message"]
    assert "TRUSTGRID_ALLOW_EXTERNAL_CALLS" in told
    assert not world.calls
    app.state.settings.allow_external_calls = True
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"


def test_rsp_10_an_undo_without_an_answer(make: Any, world: World) -> None:
    user = world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    world.instead("PATCH", no_answer())
    undone = act(client, admin, done["id"], "rollback")
    assert undone["actions"][0]["rollback"] == "failed"
    assert (
        "nobody here knows whether it was changed back" in undone["actions"][0]["rollback_reason"]
    )
    user["accountEnabled"] = True  # it did arrive, only late
    count = len(world.changes)
    again = act(client, admin, done["id"], "rollback")
    assert (again["status"], again["actions"][0]["rollback"]) == ("rolled_back", "done")
    assert len(world.changes) == count


def test_rsp_10_an_undo_that_was_refused_is_not_taken_for_done_later(
    make: Any, world: World
) -> None:
    user = world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    world.instead("PATCH", reply(403, {}))
    undone = act(client, admin, done["id"], "rollback")
    assert "does not allow this credential" in undone["actions"][0]["rollback_reason"]
    user["accountEnabled"] = True  # by hand
    again = act(client, admin, done["id"], "rollback")
    assert again["actions"][0]["rollback_reason"] == steps.CHANGED


# A server that stops ----------------------------------------------------------------------------
def test_rsp_10_a_step_that_was_cut_off_says_that_nobody_knows(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    ask(client, admin, case, live=True, dry_run=True)
    waiting = ask(client, admin, case, live=True)

    class Killed(BaseException):
        """What a process that is killed does not live to see."""

    def killed() -> Any:
        world.entra[ADA]["accountEnabled"] = False
        raise Killed

    world.instead("PATCH", killed)
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).change_run(
            waiting["id"], "waiting_approval", {"status": "running", "decided_by": "a@b.example"}
        )
    with pytest.raises(Killed):
        runtime_of(app).engine.execute(waiting["id"])
    assert run(client, admin, waiting["id"])["status"] == "running"
    assert runtime_of(app).engine.recover() == 1
    found = run(client, admin, waiting["id"])
    assert (found["status"], statuses(found)) == ("failed", ["timed_out"])
    assert "nobody here knows" in found["actions"][0]["reason"]
    kept = act(client, admin, waiting["id"], "rollback")
    assert kept["status"] == "failed"
    assert "nobody here knows whether this run did it" in kept["actions"][0]["rollback_reason"]
    assert world.entra[ADA]["accountEnabled"] is False


def test_rsp_10_a_step_that_was_cut_off_before_it_asked_changed_nothing(
    make: Any, world: World
) -> None:
    world.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    ask(client, admin, case, live=True, dry_run=True)
    waiting = ask(client, admin, case, live=True)
    with session_scope(app.state.session_factory) as session:
        repository = ResponseRepository(session)
        repository.change_run(
            waiting["id"], "waiting_approval", {"status": "running", "decided_by": "a@b.example"}
        )
        repository.change_action(waiting["actions"][0]["id"], {"status": "running"})
    assert runtime_of(app).engine.recover() == 1
    found = run(client, admin, waiting["id"])
    assert "The target was not changed" in found["actions"][0]["reason"]
    assert found["can_roll_back"] is False


# Two at the same time, and a purge --------------------------------------------------------------
def test_rsp_10_the_wait_for_a_system_holds_no_lock(make: Any, world: World) -> None:
    world.user()
    app, client, admin = make("entra")
    held: list[bool] = []

    def look() -> None:
        free = bulk_write_lock.acquire(blocking=False)
        held.append(not free)
        if free:
            bulk_write_lock.release()

    world.instead("", look, 99)
    done = to_the_end(client, admin, incident(app, ada_events()))
    act(client, admin, done["id"], "rollback")
    assert len(held) >= 6
    assert not any(held)


def test_rsp_10_a_purged_source_takes_the_names_and_the_undo_with_it(
    make: Any, world: World
) -> None:
    world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).purge(synthetic=False, source="okta")
    found = run(client, admin, done["id"])
    assert (found["actions"][0]["target"], found["actions"][0]["before"]) == (None, None)
    assert found["can_roll_back"] is False
    act(client, admin, done["id"], "rollback", 409)


@pytest.mark.parametrize("how", ["forget", "purge"])
def test_rsp_10_a_run_whose_data_is_deleted_under_way_still_leaves_its_mark(
    make: Any, world: World, how: str
) -> None:
    world.user()
    app, client, admin = make("entra", steps=step("disable_account") + step("revoke_sessions"))

    def forget() -> None:
        with session_scope(app.state.session_factory) as session:
            if how == "forget":
                ResponseRepository(session).forget("okta", "The data was deleted", NOW)
            else:
                ResponseRepository(session).purge(synthetic=False, source="okta")

    world.instead("PATCH", forget)
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert done["status"] == "failed"
    assert len(world.changes) == 1  # nothing after it
    [entry] = audited(app, "playbook.action_done")
    assert (entry.target_id, (entry.after or {})["enabled"]) == (ADA, False)


def test_rsp_10_with_real_threads_one_approval_is_one_change(tmp_path: Path, world: World) -> None:
    """On a database file, with the workers: several approve, and several undo, at once."""
    world.user()
    app = live_app(tmp_path / "p", world, db_url=f"sqlite:///{tmp_path}/live.db")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, "entra")
        case = incident(app, ada_events())
        ask(client, admin, case, live=True, dry_run=True)
        one = f"{API}/runs/{ask(client, admin, case, live=True)['id']}"

        def all_at_once(what: str, body: Any) -> list[int]:
            with ThreadPoolExecutor(5) as pool:
                send = lambda _n: client.post(f"{one}/{what}", json=body, headers=admin)  # noqa: E731
                return sorted(a.status_code for a in pool.map(send, range(5)))

        assert all_at_once("approve", None) == [200, 409, 409, 409, 409]
        done = wait_until_over(client, admin, one.rsplit("/", 1)[-1])
        assert (done["status"], len(world.changes)) == ("done", 1)
        assert 200 in all_at_once("rollback", {"reason": "x"})
        assert run(client, admin, done["id"])["status"] == "rolled_back"
        assert len(world.changes) == 2
        assert world.entra[ADA]["accountEnabled"] is True
    runtime_of(app).stop()
    app.state.engine.dispose()


def test_rsp_10_a_viewer_is_not_told_whom_a_run_about_people_is_about(
    make: Any, world: World
) -> None:
    world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))
    with session_scope(app.state.session_factory) as session:  # as one that rests on people
        alert = session.scalars(select(AlertRecord)).one()
        alert.evidence = {**alert.evidence, "_people": True}
    viewer = sign_in(client, app, Role.VIEWER)
    seen = run(client, viewer, done["id"])
    assert (seen["live"], statuses(seen)) == (True, ["done"])
    assert (seen["actions"][0]["before"], seen["actions"][0]["after"]) == (None, None)
    assert LOGIN not in str(seen)
    assert "Ada" not in str(seen)
    assert LOGIN in str(run(client, admin, done["id"]))


def test_rsp_10_aws_denies_everything_and_takes_it_off(make: Any, world: World) -> None:
    world.iam_user(policies=["arn:aws:iam::aws:policy/ReadOnlyAccess"])
    app, client, admin = make("aws")
    done = to_the_end(client, admin, incident(app, aws_events()))
    assert world.aws["svc-sync"]["policies"][-1] == DENY
    act(client, admin, done["id"], "rollback")
    assert world.aws["svc-sync"]["policies"] == ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
    assert world.changes == ["AttachUserPolicy", "DetachUserPolicy"]
