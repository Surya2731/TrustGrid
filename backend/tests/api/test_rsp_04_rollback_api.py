"""RSP-04: what was done to whom, before and after, and putting it back."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import make_app
from incident_helpers import API, machine_login, sign_in
from response_helpers import (
    Odd,
    T,
    act,
    ask,
    incident,
    playbook,
    run,
    set_state,
    state,
    statuses,
    targets,
    use,
    write,
)
from trustgrid.db.models import (
    IncidentRecord,
    PlaybookRunRecord,
    RunActionRecord,
    SimulatedTargetRecord,
)
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response.accounts import act_on_account
from trustgrid.response.adapters import ActionError
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

DISABLE = "\n  - {action: disable_account, target: '${incident.actor}'}"
MANY = """
  - {action: disable_account, target: '${incident.actor}'}
  - {action: revoke_sessions, target: '${incident.actor}'}
  - {action: rotate_key, target: '${incident.keys}'}
  - {action: block_address, target: '${incident.addresses}'}
  - {action: notify, channel: team}
"""
World = tuple[FastAPI, TestClient, dict[str, str]]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    write(tmp_path / "playbooks", playbook(DISABLE))
    return tmp_path / "playbooks"


@pytest.fixture
def world(folder: Path) -> Any:
    app = make_app(action_mode="approval", playbooks_dir=folder)
    with TestClient(app, raise_server_exceptions=False) as client:
        targets(app, ("account", "svc-sync"), ("key", "k-1"), ("address", "203.0.113.9"))
        yield app, client, sign_in(client, app, Role.ADMIN)


def audit(client: TestClient, headers: dict[str, str], action: str) -> list[dict[str, Any]]:
    answer = client.get(f"{API}/audit", params={"action": action}, headers=headers)
    items: list[dict[str, Any]] = answer.json()["items"]
    return items


def carried_out(world: World, playbook_id: str = "T-1", case: str | None = None) -> dict[str, Any]:
    app, client, admin = world
    asked = ask(client, admin, case or incident(app), playbook_id)
    return act(client, admin, asked["id"], "approve")


def test_rsp_04_t01_before_and_after_captured(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, playbook(MANY))
    done = carried_out(world)
    assert statuses(done) == ["done"] * 5
    entries = {e["after"]["action"]: e for e in audit(client, admin, "playbook.action_done")}
    assert set(entries) == {"disable_account", "revoke_sessions", "rotate_key", "block_address"}
    disabled = entries["disable_account"]
    assert (disabled["before"]["enabled"], disabled["after"]["enabled"]) == (True, False)
    assert (
        entries["rotate_key"]["before"]["version"],
        entries["rotate_key"]["after"]["version"],
    ) == (1, 2)
    for entry in entries.values():  # who, and why
        assert entry["actor"]["email"] == "admin@example.com"
        assert entry["after"]["run"] == "RUN-0001"
        assert entry["after"]["because_of"] == done["incident_id"]
        assert entry["target_type"].startswith("simulated_")
        assert "svc-sync" not in str(entry)  # an entry can never be deleted, so it names nobody
        assert "_by" not in str(entry)
    [finished] = audit(client, admin, "playbook.run_finished")
    assert finished["after"]["steps"] == {"done": 5}
    assert audit(client, admin, "playbook.run_approved")[0]["target_id"] == done["id"]
    for action in done["actions"]:
        assert action["after"] is not None
        assert "_by" not in str(action)


def test_rsp_04_t02_rollback_re_enables(world: World) -> None:
    app, client, admin = world
    done = carried_out(world)
    assert (done["can_roll_back"], state(app, "account", "svc-sync")["enabled"]) == (True, False)
    undone = act(client, admin, done["id"], "rollback")
    assert (undone["status"], undone["can_roll_back"]) == ("rolled_back", False)
    assert undone["actions"][0]["rollback"] == "done"
    assert undone["actions"][0]["status"] == "done"  # that it was done stays true
    assert state(app, "account", "svc-sync") == undone["actions"][0]["before"]
    [entry] = audit(client, admin, "playbook.action_undone")
    assert (entry["before"]["enabled"], entry["after"]["enabled"]) == (False, True)
    [whole] = audit(client, admin, "playbook.run_rolled_back")
    assert (whole["after"]["undone"], whole["after"]["not_undone"]) == (1, 0)
    told = client.get(f"{API}/incidents/{done['incident_id']}", headers=admin).json()["activity"]
    assert told[-1]["text"] == "RUN-0001 Test undone: 1 step. a reason"
    act(client, admin, done["id"], "rollback", status=409)


def test_rsp_04_t03_irreversible_action_flagged(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, playbook(MANY))
    done = carried_out(world)
    undone = act(client, admin, done["id"], "rollback")
    assert [a["rollback"] for a in undone["actions"]] == [
        "done", "irreversible", "irreversible", "done", "irreversible",
    ]  # fmt: skip
    key = undone["actions"][2]
    assert key["reversible"] is False
    assert "cannot be put back" in key["rollback_reason"]
    assert state(app, "key", "k-1")["version"] == 2
    account = state(app, "account", "svc-sync")
    assert (account["enabled"], account["sessions"]) == (True, 0)
    assert state(app, "address", "203.0.113.9")["blocked"] is False


def test_rsp_04_t03_a_run_with_nothing_to_undo(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, playbook("\n  - {action: rotate_key, target: '${incident.keys}'}"))
    done = carried_out(world)
    assert (done["can_roll_back"], done["actions"][0]["rollback"]) == (False, "irreversible")
    refused = act(client, admin, done["id"], "rollback", status=409)
    assert "nothing in this run that can be undone" in refused["message"]
    dry = ask(client, admin, done["incident_id"], dry_run=True)
    act(client, admin, dry["id"], "rollback", status=409)
    act(client, admin, "nope", "rollback", status=404)


def test_rsp_04_undo_goes_backwards(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: block_address, target: '${incident.addresses}'}
  - {action: unblock_address, target: '${incident.addresses}'}
  - {name: Block again, action: block_address, target: '${incident.addresses}'}
"""
    write(folder, playbook(steps))
    done = carried_out(world)
    assert state(app, "address", "203.0.113.9")["blocked"] is True
    undone = act(client, admin, done["id"], "rollback")
    assert [a["rollback"] for a in undone["actions"]] == ["done"] * 3
    assert state(app, "address", "203.0.113.9")["blocked"] is False


def test_rsp_04_what_something_else_changed_is_left_alone(world: World, folder: Path) -> None:
    app, client, admin = world
    write(
        folder, playbook(DISABLE + "\n  - {action: block_address, target: '${incident.addresses}'}")
    )
    done = carried_out(world)
    set_state(app, "account", "svc-sync", {"enabled": True, "sessions": 1})  # a person did
    undone = act(client, admin, done["id"], "rollback")
    assert (undone["status"], undone["can_roll_back"]) == ("done", True)  # only in part
    first, second = undone["actions"]
    assert (first["rollback"], second["rollback"]) == ("failed", "done")
    assert "Something else has changed it" in first["rollback_reason"]
    assert state(app, "account", "svc-sync")["sessions"] == 1


def test_rsp_04_a_change_of_another_part_does_not_matter(world: World) -> None:
    app, client, admin = world
    done = carried_out(world)
    set_state(app, "account", "svc-sync", {"sessions": 7})
    act(client, admin, done["id"], "rollback")
    account = state(app, "account", "svc-sync")
    assert (account["enabled"], account["sessions"]) == (True, 7)  # and it is kept


def test_rsp_04_the_same_value_by_another_run_is_not_undone(world: World, folder: Path) -> None:
    """Disabled by one run, enabled by a second, disabled by a third: undoing the first would
    undo the third."""
    app, client, admin = world
    write(folder, playbook("\n  - {action: enable_account, target: '${incident.actor}'}", id="T-2"),
          "second.yaml")  # fmt: skip
    first = carried_out(world)
    case = first["incident_id"]
    second = carried_out(world, "T-2", case)
    third = carried_out(world, "T-1", case)
    left = act(client, admin, first["id"], "rollback")
    assert (left["status"], left["actions"][0]["rollback"]) == ("done", "failed")
    assert left["can_roll_back"] is True  # it may be possible once the later ones are undone
    assert state(app, "account", "svc-sync")["enabled"] is False
    for later in (third, second):
        assert act(client, admin, later["id"], "rollback")["status"] == "rolled_back"
    assert act(client, admin, first["id"], "rollback")["status"] == "rolled_back"
    assert state(app, "account", "svc-sync")["enabled"] is True


def test_rsp_04_a_step_that_changed_nothing_is_not_undone(world: World) -> None:
    app, client, admin = world
    set_state(app, "account", "svc-sync", {"enabled": False})
    done = carried_out(world)
    assert (done["status"], statuses(done)) == ("done", ["no_change"])
    assert done["actions"][0]["reason"] == "The account was disabled already"
    assert done["actions"][0]["before"] == done["actions"][0]["after"]
    act(client, admin, done["id"], "rollback", status=409)
    assert state(app, "account", "svc-sync")["enabled"] is False


def test_rsp_04_an_undo_that_fails(world: World) -> None:
    app, client, admin = world
    done = carried_out(world)

    class Fails(Odd):
        def undo(self, target: Any, before: Any, after: Any) -> Any:
            raise self._work

    for problem, why in (
        (ActionError("Not now"), "Not now"),
        (RuntimeError("inner"), "server log"),
    ):
        use(app, Fails("disable_account", problem))
        left = act(client, admin, done["id"], "rollback")
        assert (left["status"], left["actions"][0]["rollback"]) == ("done", "failed")
        assert why in left["actions"][0]["rollback_reason"]
        assert "inner" not in str(left)
    use(app)
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"


def test_rsp_04_a_target_that_is_gone(world: World) -> None:
    app, client, admin = world
    done = carried_out(world)
    with session_scope(app.state.session_factory) as session:
        session.delete(session.scalars(select(SimulatedTargetRecord).where(
            SimulatedTargetRecord.kind == "account")).one())  # fmt: skip
    left = act(client, admin, done["id"], "rollback")
    assert "no longer in the simulated systems" in left["actions"][0]["rollback_reason"]


def test_rsp_04_undo_needs_a_reason_and_a_mode(world: World) -> None:
    app, client, admin = world
    done = carried_out(world)
    url = f"{API}/runs/{done['id']}/rollback"
    assert client.post(url, json={"reason": "  "}, headers=admin).status_code == 422
    runtime_of(app).settings.action_mode = "dry_run"
    assert client.post(url, json={"reason": "x"}, headers=admin).status_code == 409
    assert run(client, admin, done["id"])["actions"][0]["rollback"] == "none"


# What other incidents count on ------------------------------------------------------------------
def test_rsp_04_what_another_incident_relies_on_stays(world: World) -> None:
    app, client, admin = world
    first = carried_out(world)
    case = incident(app, machine_login(T - timedelta(days=2), src_ip="203.0.113.77"))
    assert case != first["incident_id"]
    second = carried_out(world, case=case)
    assert statuses(second) == ["no_change"]
    left = act(client, admin, first["id"], "rollback")
    assert (left["status"], left["actions"][0]["rollback"]) == ("done", "failed")
    assert left["actions"][0]["rollback_reason"] == (
        "RUN-0002 relies on it as well, so it was left as it is. "
        "It is put back when that run is undone too"
    )
    assert state(app, "account", "svc-sync")["enabled"] is False
    listed = client.get(f"{API}/simulated-targets", headers=admin).text
    assert "_rely" not in listed + str(second) + str(left)
    [account] = [
        t
        for t in client.get(f"{API}/simulated-targets", headers=admin).json()["items"]
        if t["kind"] == "account"
    ]
    assert account["changed_by_run"] == "RUN-0001"  # relying on it changed nothing


def test_rsp_04_a_run_that_is_undone_relies_on_nothing(world: World, folder: Path) -> None:
    app, client, admin = world
    first = carried_out(world)
    steps = DISABLE + "\n  - {action: block_address, target: '${incident.addresses}'}"
    write(folder, playbook(steps, id="T-2"), "second.yaml")
    second = carried_out(world, "T-2", first["incident_id"])
    assert statuses(second) == ["no_change", "done"]
    assert act(client, admin, second["id"], "rollback")["status"] == "rolled_back"
    assert act(client, admin, first["id"], "rollback")["status"] == "rolled_back"
    assert state(app, "account", "svc-sync")["enabled"] is True


def test_rsp_04_a_run_does_not_stand_in_its_own_way(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, playbook(
        "\n  - {name: One, action: disable_account, target: '${incident.actor}'}"
        "\n  - {name: Two, action: disable_account, target: '${incident.actors}'}"
    ))  # fmt: skip
    done = carried_out(world)
    assert statuses(done) == ["done", "no_change"]
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"
    assert state(app, "account", "svc-sync")["enabled"] is True


# Undo in parts ----------------------------------------------------------------------------------
def test_rsp_04_what_could_not_be_undone_can_be_tried_again(world: World, folder: Path) -> None:
    app, client, admin = world
    write(
        folder, playbook(DISABLE + "\n  - {action: block_address, target: '${incident.addresses}'}")
    )
    done = carried_out(world)

    class Busy(Odd):
        def undo(self, target: Any, before: Any, after: Any) -> Any:
            raise ActionError("The directory is busy")

    use(app, Busy("disable_account", None))
    half = act(client, admin, done["id"], "rollback")
    assert [a["rollback"] for a in half["actions"]] == ["failed", "done"]
    assert (half["status"], half["can_roll_back"]) == ("done", True)  # in part is not undone
    use(app)
    whole = act(client, admin, done["id"], "rollback")
    assert [a["rollback"] for a in whole["actions"]] == ["done", "done"]
    assert (whole["status"], whole["can_roll_back"]) == ("rolled_back", False)
    assert state(app, "account", "svc-sync")["enabled"] is True
    act(client, admin, done["id"], "rollback", status=409)


@pytest.mark.parametrize("how", ["the next look", "a restart"])
def test_rsp_04_an_undo_cut_off_at_its_end_is_written_down(
    world: World, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    app, client, admin = world
    done = carried_out(world)
    engine = runtime_of(app).engine

    units, ended = engine._units, []

    def away() -> Any:  # once the step itself is stored, the database is gone
        if ended:
            raise RuntimeError("the database is locked")
        return units()

    real = engine._undo_step

    def step(*args: Any) -> bool:
        result = real(*args)
        ended.append(1)
        return result

    with monkeypatch.context() as patched:
        patched.setattr(engine, "_units", away)
        patched.setattr(engine, "_undo_step", step)
        url = f"{API}/runs/{done['id']}/rollback"
        assert client.post(url, json={"reason": "why"}, headers=admin).status_code == 500
    assert run(client, admin, done["id"])["status"] == "done"
    assert state(app, "account", "svc-sync")["enabled"] is True
    if how == "a restart":
        use(app).engine.recover()
    else:
        runtime_of(app).run_pending()
    end = run(client, admin, done["id"])
    assert (end["status"], end["can_roll_back"]) == ("rolled_back", False)
    assert len(audit(client, admin, "playbook.run_rolled_back")) == 1
    use(app).engine.recover()
    runtime_of(app).run_pending()
    assert len(audit(client, admin, "playbook.run_rolled_back")) == 1  # once


def test_rsp_04_a_target_that_changes_while_the_undo_works(world: World) -> None:
    """What is put back was worked out from a state that is gone: nothing may be stored."""
    app, client, admin = world
    done = carried_out(world)

    class Slow(Odd):
        def undo(self, target: Any, before: Any, after: Any) -> Any:
            set_state(app, "account", "svc-sync", {"sessions": 9})
            return self._real.undo(target, before, after)

    use(app, Slow("disable_account", None))
    left = act(client, admin, done["id"], "rollback")
    assert left["actions"][0]["rollback"] == "failed"
    assert "Something else has changed it" in left["actions"][0]["rollback_reason"]
    found = state(app, "account", "svc-sync")
    assert (found["sessions"], found["enabled"]) == (9, False)


# Resets for verified requests -------------------------------------------------------------------
def test_rsp_02_a_verified_reset(world: World) -> None:
    app, client, admin = world
    with session_scope(app.state.session_factory) as session:

        def reset(login: str, action: Any = "reset_mfa") -> Any:
            return act_on_account(session, DEFAULT, action, login, reference="v-1")

        first, again, unknown = reset("SVC-Sync"), reset("svc-sync"), reset("svc")
        assert (first.status, again.status, unknown.status) == ("done", "no_change", "unknown")
        assert (first.before["mfa_enrolled"], first.after["mfa_enrolled"]) == (True, False)
        assert "_by" not in str(first)
        with pytest.raises(ValueError, match="not for verified"):
            reset("svc-sync", "disable_account")
        assert reset("svc-sync", "reset_password").status == "done"
    assert state(app, "account", "svc-sync")["must_change_password"] is True
    entry = audit(client, admin, "account.verified_reset")[0]
    assert (entry["after"]["because_of"], entry["organization_id"]) == ("v-1", DEFAULT)


# Purge ------------------------------------------------------------------------------------------
def _rows(app: FastAPI, model: Any) -> list[Any]:
    with session_scope(app.state.session_factory) as session:
        return list(session.scalars(select(model)))


def test_rsp_04_purging_the_demo_takes_runs_and_targets(world: World) -> None:
    app, client, admin = world
    real = carried_out(world)
    made_up = carried_out(world, case=incident(app, machine_login(T, "zoe", synthetic=True)))
    assert real["id"] != made_up["id"]
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).purge(synthetic=True, source=None)
    assert [r.id for r in _rows(app, PlaybookRunRecord)] == [real["id"]]
    assert {a.run_id for a in _rows(app, RunActionRecord)} == {real["id"]}
    assert _rows(app, SimulatedTargetRecord) == []


def test_rsp_04_a_purged_run_keeps_no_name_and_cannot_be_undone(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: rotate_key, target: '${incident.actor}'}
  - {action: revoke_oauth_grants, target: '${incident.actor}'}
  - {action: disable_account, target: '${incident.actor}'}
"""
    write(folder, playbook(steps))
    zed = "zed@corp.example"
    targets(
        app, ("account", zed), ("key", "k-9", {"account": zed}), ("grant", "g-9", {"account": zed})
    )
    done = carried_out(world, case=incident(app, machine_login(T, zed, source_id="entra")))
    assert statuses(done) == ["done"] * 3
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).purge(synthetic=False, source="entra")
    kept = run(client, admin, done["id"])
    assert "zed" not in str(kept)
    assert statuses(kept) == ["done"] * 3  # what was done stays on record
    assert kept["can_roll_back"] is False
    page = client.get(f"{API}/runs", headers=admin).json()["items"]
    assert [r["can_roll_back"] for r in page if r["id"] == done["id"]] == [False]
    refused = act(client, admin, done["id"], "rollback", status=409)
    assert "erased with the data of a source" in refused["message"]
    assert state(app, "account", zed)["enabled"] is False
    with session_scope(app.state.session_factory) as session:
        for action in ResponseRepository(session).actions(done["id"]):
            assert (action.before, action.after, action.target) == (None, None, None)


def test_rsp_04_purging_a_real_source_takes_the_names(world: World) -> None:
    app, client, admin = world
    done = carried_out(world)
    other = ask(client, admin, incident(app, machine_login(T, "zed", source_id="entra")))
    act(client, admin, other["id"], "reject")
    with session_scope(app.state.session_factory) as session:
        ResponseRepository(session).purge(synthetic=False, source="entra")
    erased = run(client, admin, other["id"])
    assert (erased["status"], erased["actions"][0]["target"]) == ("rejected", None)
    assert "zed" not in str(erased)
    assert erased["decision_reason"].startswith("Erased")
    kept = run(client, admin, done["id"])
    assert kept["actions"][0]["target"] == "svc-sync"
    assert len(_rows(app, IncidentRecord)) == 2


def test_rsp_04_purging_a_source_ends_the_runs_that_are_still_open(world: World) -> None:
    """Otherwise one waits for ever for an approval of a step about nobody, or is approved."""
    app, client, admin = world
    waits = ask(client, admin, incident(app, machine_login(T, "zed", source_id="entra")))
    runs = ask(client, admin, waits["incident_id"])
    other = ask(client, admin, incident(app))  # of another source
    with session_scope(app.state.session_factory) as session:
        repository = ResponseRepository(session)
        repository.change_run(runs["id"], "waiting_approval", {"status": "running"})
        repository.change_action(runs["actions"][0]["id"], {"status": "running"})
    purged = client.delete(
        f"{API}/datasets",
        params={"kind": "real", "source": "entra", "confirm": "entra"},
        headers=admin,
    )
    assert purged.status_code == 200, purged.text
    ended = run(client, admin, waits["id"])
    assert (ended["status"], statuses(ended)) == ("rejected", ["skipped"])
    assert ended["decision_reason"] == "The data this was about was deleted"
    assert ended["finished_at"]
    act(client, admin, waits["id"], "approve", status=409)
    cut = run(client, admin, runs["id"])
    assert (cut["status"], statuses(cut)) == ("failed", ["failed"])
    assert "was deleted" in cut["actions"][0]["reason"]
    assert "zed" not in str([ended, cut])
    assert run(client, admin, other["id"])["status"] == "waiting_approval"
