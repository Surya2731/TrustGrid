"""RSP-01: a playbook from the question to the last step, through the API."""

import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import make_app
from incident_helpers import API, NOW, escalation, event, failed_logins, machine_login, sign_in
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
    write,
)
from trustgrid.db.models import AlertRecord
from trustgrid.db.session import session_scope
from trustgrid.response.adapters import ActionError
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.event import Outcome, SourceType
from trustgrid.schemas.user import Role

World = tuple[FastAPI, TestClient, dict[str, str]]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    write(tmp_path / "playbooks", playbook())
    return tmp_path / "playbooks"


@pytest.fixture
def world(folder: Path) -> Any:
    app = make_app(action_mode="approval", playbooks_dir=folder)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield app, client, sign_in(client, app, Role.ADMIN)


def test_rsp_01_t01_steps_run_in_order(world: World) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    asked = ask(client, admin, case)
    assert (asked["status"], asked["reference"], asked["affected"]) == (
        "waiting_approval", "RUN-0001", 1,
    )  # fmt: skip
    assert statuses(asked) == ["waiting"] * 3

    done = act(client, admin, asked["id"], "approve")
    assert done["status"] == "done"
    assert [(a["position"], a["action"], a["target"], a["status"]) for a in done["actions"]] == [
        (1, "revoke_sessions", "svc-sync", "done"),
        (2, "disable_account", "svc-sync", "done"),
        (3, "notify", "analyst-queue", "done"),
    ]
    moments = [m for a in done["actions"] for m in (a["started_at"], a["finished_at"])]
    assert moments == sorted(moments)  # one after the other
    first, second = done["actions"][:2]
    assert (first["before"]["sessions"], first["after"]["sessions"]) == (3, 0)
    assert (second["before"]["enabled"], second["after"]["enabled"]) == (True, False)
    assert second["before"]["sessions"] == 0  # it saw what the first one left
    assert state(app, "account", "svc-sync")["enabled"] is False
    told = [
        a["text"] for a in client.get(f"{API}/incidents/{case}", headers=admin).json()["activity"]
    ]
    assert told[-3:] == [
        "RUN-0001 Test asked for and waiting for approval: 1 target",
        "RUN-0001 to analyst-queue: 2 of 2 steps changed something. Test ran",
        "RUN-0001 Test finished. 2 of 2 steps changed something. Steps: 3 done",
    ]


def test_rsp_01_t02_dry_run_changes_nothing(folder: Path) -> None:
    app = make_app(playbooks_dir=folder)  # dry_run is the default
    with TestClient(app, raise_server_exceptions=False) as client:
        analyst = sign_in(client, app)
        targets(app, ("account", "svc-sync", {"sessions": 0}))
        before = state(app, "account", "svc-sync")
        case = incident(app)
        plan = ask(client, analyst, case, dry_run=True)
        assert (plan["status"], plan["dry_run"], plan["can_roll_back"]) == ("done", True, False)
        assert statuses(plan) == ["no_change", "planned", "planned"]
        would = plan["actions"][1]
        assert (would["before"]["enabled"], would["after"]["enabled"]) == (True, False)
        assert state(app, "account", "svc-sync") == before
        refused = ask(client, analyst, case, status=409)
        assert "TRUSTGRID_ACTION_MODE" in refused["message"]
        assert client.get(f"{API}/runs", headers=analyst).json()["total"] == 1


@pytest.mark.parametrize("policy", ["stop", "continue"])
def test_rsp_01_t03_step_failure_policy(world: World, folder: Path, policy: str) -> None:
    app, client, admin = world
    write(folder, playbook(more=f"on_error: {policy}"))

    def fails(_target: Any, _go: Any) -> Any:
        raise ActionError("The directory said no")

    use(app, Odd("disable_account", fails))
    targets(app, ("account", "svc-sync"))
    asked = ask(client, admin, incident(app))
    done = act(client, admin, asked["id"], "approve")
    assert done["status"] == "failed"
    assert done["actions"][1]["reason"] == "The directory said no"
    if policy == "stop":
        assert statuses(done) == ["done", "failed", "skipped"]
        assert done["actions"][2]["reason"] == "Not done, because 'Disable the account' failed"
    else:
        assert statuses(done) == ["done", "failed", "done"]
    assert state(app, "account", "svc-sync")["enabled"] is True


def test_rsp_01_t03_a_step_can_have_its_own_policy(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: disable_account, target: '${incident.actor}', on_error: continue}
  - {action: revoke_sessions, target: '${incident.actor}'}
"""
    write(folder, playbook(steps, more="on_error: stop"))

    def breaks(_target: Any, _go: Any) -> Any:
        raise RuntimeError("secret text of an exception")

    use(app, Odd("disable_account", breaks))
    targets(app, ("account", "svc-sync"))
    done = act(client, admin, ask(client, admin, incident(app))["id"], "approve")
    assert statuses(done) == ["failed", "done"]
    assert "secret text" not in str(done)


def test_rsp_01_t04_conditional_step(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - action: disable_account
    target: ${incident.actor}
    when: ${incident.severity} == 'critical'
  - action: revoke_sessions
    target: ${incident.actor}
    when: ${incident.surfaces} in ['identity']
"""
    write(folder, playbook(steps))
    targets(app, ("account", "svc-sync"))
    done = act(client, admin, ask(client, admin, incident(app))["id"], "approve")
    assert (done["status"], statuses(done)) == ("done", ["skipped", "done"])
    assert done["actions"][0]["reason"].endswith("does not hold: it is high")
    assert state(app, "account", "svc-sync") == {
        "enabled": True, "sessions": 0, "must_change_password": False, "mfa_enrolled": True,
    }  # fmt: skip


def test_rsp_01_t05_step_timeout(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: disable_account, target: '${incident.actor}', timeout: 1s, on_error: continue}
  - {action: revoke_sessions, target: '${incident.actor}'}
"""
    write(folder, playbook(steps))
    answer, over = threading.Event(), threading.Event()

    def hangs(_target: Any, go: Any) -> Any:
        answer.wait(20)
        try:
            return go()
        finally:
            over.set()

    use(app, Odd("disable_account", hangs))
    targets(app, ("account", "svc-sync"))
    asked = ask(client, admin, incident(app))
    done = act(client, admin, asked["id"], "approve")
    assert not over.is_set()  # nobody waited for the answer
    assert (done["status"], statuses(done)) == ("failed", ["timed_out", "done"])
    assert done["actions"][0]["reason"] == "No answer within 1 seconds"
    answer.set()
    assert over.wait(5)  # it answers in the end, and that is thrown away
    time.sleep(0.2)
    assert state(app, "account", "svc-sync")["enabled"] is True


def test_rsp_01_a_target_that_changes_while_the_step_works(world: World, folder: Path) -> None:
    """What is stored is worked out from the state it is stored over."""
    from response_helpers import set_state

    app, client, admin = world
    write(folder, playbook("\n  - {action: disable_account, target: '${incident.actor}'}"))
    odd = Odd("disable_account", None)

    def meanwhile(_target: Any, go: Any) -> Any:
        if odd.calls == 1:
            set_state(app, "account", "svc-sync", {"sessions": 9})
        return go()

    odd._work = meanwhile
    use(app, odd)
    targets(app, ("account", "svc-sync"))
    done = act(client, admin, ask(client, admin, incident(app))["id"], "approve")
    assert (done["status"], odd.calls) == ("done", 2)
    found = state(app, "account", "svc-sync")
    assert (found["sessions"], found["enabled"]) == (9, False)

    always = Odd("disable_account", None)

    def again(_target: Any, go: Any) -> Any:
        set_state(app, "account", "svc-sync", {"sessions": 10 + always.calls, "enabled": True})
        return go()

    always._work = again
    use(app, always)
    done = act(client, admin, ask(client, admin, incident(app))["id"], "approve")
    assert (done["status"], always.calls) == ("failed", 3)
    assert done["actions"][0]["reason"] == "Something else kept changing the target"


def test_rsp_01_unknown_targets_do_nothing_and_say_why(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: disable_account, target: '${incident.actor}'}
  - {action: isolate_host, target: '${incident.hosts}'}
  - {action: rotate_key, target: '${incident.actor}'}
  - {action: block_address, target: '${incident.addresses}'}
"""
    write(folder, playbook(steps))
    targets(app, ("account", "other"), ("address", "203.0.113.9"))
    done = act(client, admin, ask(client, admin, incident(app))["id"], "approve")
    assert statuses(done) == ["skipped", "skipped", "skipped", "done"]
    assert [a["reason"] for a in done["actions"]] == [
        "No account svc-sync in the simulated systems",
        "The incident names no host",
        "No account svc-sync in the simulated systems",
        None,
    ]
    assert done["affected"] == 1


def test_rsp_01_who_the_actor_is(world: World, folder: Path) -> None:
    """The login in any case; the same person in another log; never somebody with a like name."""
    app, client, admin = world
    write(folder, playbook("\n  - {action: disable_account, target: '${incident.actor}'}"))

    def aimed_at(events: list[Any]) -> tuple[str | None, str | None]:
        action = ask(client, admin, incident(app, events), dry_run=True)["actions"][0]
        return action["target"], action["reason"]

    targets(app, ("account", "Ann@Corp.example"), ("account", "bob@partner.example"),
            ("account", "CORP\\eve"), ("account", "eve@corp.example"))  # fmt: skip
    assert aimed_at(machine_login(T, "ann@corp.example"))[0] == "Ann@Corp.example"
    assert aimed_at(machine_login(T, "CORP\\ann", src_ip="203.0.113.1"))[0] == "Ann@Corp.example"
    for n, name in enumerate(("CORP\\bob", "bob", "bob@corp.example"), start=1):
        # Not the partner's. Days apart, or it is all one incident.
        assert aimed_at(machine_login(T - timedelta(days=6 - n), name)) == (
            name, f"No account {name} in the simulated systems",
        )  # fmt: skip
    # Exactly this login wins over one that is written in another way.
    assert aimed_at(machine_login(T, "corp\\EVE"))[0] == "CORP\\eve"


def test_rsp_01_the_actor_is_not_the_one_who_helped(world: World, folder: Path) -> None:
    """DR-006 is about the account whose password was reset, not the agent who reset it."""
    app, client, admin = world
    write(folder, playbook("\n  - {action: disable_account, target: '${incident.actor}'}"))
    targets(app, ("account", "ann@corp.example"), ("account", "agent@corp.example"))
    from trustgrid.schemas.event import Target

    events = [
        event(NOW - timedelta(days=n), "ann@corp.example", "login", device_id="ws-ann")
        for n in range(4, 9)
    ]
    events += [
        event(T, "agent@corp.example", "mfa_reset", source_type=SourceType.HELPDESK,
              source_id="desk", target=Target(type="user", id="ann@corp.example")),
        event(T + timedelta(minutes=20), "ann@corp.example", "login", device_id="new-one"),
    ]  # fmt: skip
    found = ask(client, admin, incident(app, events), dry_run=True)
    assert [a["target"] for a in found["actions"]] == ["ann@corp.example"]


def test_rsp_01_a_spray_names_nobody(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, playbook(
        "\n  - {action: disable_account, target: '${incident.actors}'}"
        "\n  - {action: block_address, target: '${incident.addresses}'}"
    ).replace("[high, critical]", "[medium, high, critical]"))  # fmt: skip
    targets(app, *(("account", f"u{n}") for n in range(12)), ("address", "203.0.113.50"))
    from response_helpers import store

    store(app, [
        event(T + timedelta(seconds=n), f"u{n % 12}", "login", outcome=Outcome.FAILURE,
              src_ip="203.0.113.50")
        for n in range(48)
    ])  # fmt: skip
    from incident_helpers import alerts, detect

    detect(app)
    spray = [a["id"] for a in alerts(client, admin) if a["rule_id"] == "DR-007B"]
    made = client.post(f"{API}/incidents", json={"alert_ids": spray}, headers=admin)
    assert made.status_code == 201, made.text
    found = ask(client, admin, made.json()["id"], dry_run=True)
    assert [(a["target"], a["status"]) for a in found["actions"]] == [
        (None, "skipped"), ("203.0.113.50", "planned"),
    ]  # fmt: skip


def test_rsp_01_grants_keys_and_hosts(world: World, folder: Path) -> None:
    app, client, admin = world
    steps = """
  - {action: revoke_oauth_grants, target: '${incident.actor}'}
  - {action: rotate_key, target: '${incident.keys}'}
  - {action: isolate_host, target: '${incident.hosts}'}
"""
    write(folder, playbook(steps))
    targets(
        app, ("account", "svc-sync"), ("grant", "g-1"), ("grant", "g-2", {"account": "ann"}),
        ("key", "AKIAEXAMPLE1"), ("key", "AKIAEXAMPLE2"), ("host", "WS-1"),
        ("host", "esx-1", {"role": "hypervisor"}),
    )  # fmt: skip
    cloud = escalation(
        T, device_id="ws-1", attributes={"access_key_id": "AKIAEXAMPLE1"}
    ) + escalation(T, device_id="esx-1", attributes={"access_key_id": "AKIAEXAMPLE1"})
    done = act(client, admin, ask(client, admin, incident(app, cloud))["id"], "approve")
    assert [(a["target"], a["status"]) for a in done["actions"]] == [
        ("g-1", "done"),
        ("AKIAEXAMPLE1", "done"),  # the one that was used, not the account's other one
        ("esx-1", "skipped"),
        ("WS-1", "done"),
    ]
    assert "hypervisor" in done["actions"][2]["reason"]
    assert state(app, "key", "AKIAEXAMPLE2")["version"] == 1


def test_rsp_01_an_integration_and_what_it_was_let_into(world: World) -> None:
    app, client, admin = world
    targets(app, ("grant", "calendar-7", {"app": "Calendar Helper", "account": "ann"}),
            ("grant", "zoom-1", {"app": "Zoom", "account": "ann"}),
            ("address", "203.0.113.77"))  # fmt: skip
    from trustgrid.schemas.event import Target

    consent = event(
        T, "ann", "app_oauth2_as_consent_grant", src_ip="203.0.113.77",
        target=Target(type="AppInstance", id="Calendar Helper"),
        attributes={"scopes": "mail.read files.readwrite.all"},
    )  # fmt: skip
    signed_in = event(
        T, "ann", "login", src_ip="203.0.113.77", target=Target(type="AppInstance", id="Zoom")
    )
    case = incident(app, [consent, signed_in, *machine_login(T, "ann", src_ip="203.0.113.77")])
    with session_scope(app.state.session_factory) as session:  # as DR-004 would, given an inventory
        alert = session.scalars(select(AlertRecord)).one()
        alert.event_ids = [consent.id, signed_in.id]
    found = ask(client, admin, case, "PB-002", dry_run=True)
    grants = [a["target"] for a in found["actions"] if a["action"] == "revoke_oauth_grants"]
    assert grants == ["calendar-7"]


def test_rsp_01_the_playbook_list(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, "id: BAD-1\nsteps: [", "bad.yaml")
    body = client.get(f"{API}/playbooks", headers=admin).json()
    assert (body["action_mode"], body["simulated"]) == ("approval", True)
    found = {p["id"]: p for p in body["items"]}
    assert set(found) == {"T-1", "BAD-1", *(f"PB-00{n}" for n in range(1, 7))}
    assert found["T-1"]["source"] == "yours"
    assert found["BAD-1"]["problem"].startswith("line ")
    first = found["PB-001"]
    assert first["source"] == "built_in"
    assert first["steps"][2] == {
        "name": "Disable the account", "action": "disable_account", "target": "${incident.actor}",
        "condition": "${incident.severity} == 'critical'", "timeout_seconds": 30,
        "on_error": "continue", "reversible": True,
    }  # fmt: skip
    case = incident(app)
    refused = ask(client, admin, case, "BAD-1", dry_run=True, status=409)
    assert refused["details"]["file"] == "bad.yaml"
    ask(client, admin, case, "NOPE", dry_run=True, status=404)
    ask(client, admin, "nope", dry_run=True, status=404)


def test_rsp_01_every_playbook_that_ships_runs(world: World) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"), ("grant", "g-1"), ("key", "k-1"),
            ("host", "ws-1"), ("address", "203.0.113.9"))  # fmt: skip
    case = incident(app, machine_login(T, src_ip="203.0.113.9", device_id="ws-1"))
    for n in range(1, 7):
        done = act(client, admin, ask(client, admin, case, f"PB-00{n}")["id"], "approve")
        assert done["status"] == "done", done
        assert "done" in statuses(done)
    assert state(app, "host", "ws-1")["isolated"] is True


def test_rsp_01_the_list_of_runs(world: World) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    ask(client, admin, case, dry_run=True)
    waiting = ask(client, admin, case)
    other = incident(app, failed_logins(T, "zed") + machine_login(T, "zed"))
    act(client, admin, ask(client, admin, other)["id"], "reject")

    body = client.get(f"{API}/runs", headers=admin).json()
    assert [r["reference"] for r in body["items"]] == ["RUN-0003", "RUN-0002", "RUN-0001"]
    assert body["by_status"] == {"done": 1, "rejected": 1, "waiting_approval": 1}
    mine = client.get(
        f"{API}/runs", params={"incident_id": case, "status": "waiting_approval"}, headers=admin
    ).json()
    assert [r["id"] for r in mine["items"]] == [waiting["id"]]
    assert (mine["total"], mine["by_status"]) == (1, {"done": 1, "waiting_approval": 1})
    far = client.get(f"{API}/runs", params={"page": 10**17}, headers=admin).json()
    assert (far["items"], far["total"]) == ([], 3)
    assert client.get(f"{API}/runs/nope", headers=admin).status_code == 404
    assert run(client, admin, waiting["id"])["incident_reference"] == "INC-0001"


def test_rsp_01_the_simulated_targets(world: World) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"), ("account", "50%_off"), ("host", "ws-1"))
    act(client, admin, ask(client, admin, incident(app))["id"], "approve")
    body = client.get(f"{API}/simulated-targets", headers=admin).json()
    assert body["total"] == 3
    changed = body["items"][0]  # what changed last comes first
    assert (changed["ref"], changed["changed_by_run"]) == ("svc-sync", "RUN-0001")
    assert set(changed["state"]) == {"enabled", "sessions", "must_change_password", "mfa_enrolled"}
    assert changed["organization_id"]

    def refs(**query: str) -> list[str]:
        answer = client.get(f"{API}/simulated-targets", params=query, headers=admin).json()
        return [t["ref"] for t in answer["items"]]

    assert refs(kind="host") == ["ws-1"]
    assert refs(search="SVC") == ["svc-sync"]
    assert refs(search="%_") == ["50%_off"]
    assert refs(search="nothing") == []


# What a message says ----------------------------------------------------------------------------
@pytest.mark.parametrize("playbook_id", [f"PB-00{n}" for n in range(1, 7)])
def test_rsp_01_a_message_never_claims_what_was_not_done(playbook_id: str) -> None:
    """Every account is protected, no host or key is known: so nothing is done."""
    app = make_app(action_mode="approval", protected_accounts="svc-sync")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        done = act(client, admin, ask(client, admin, case, playbook_id)["id"], "approve")
        assert not {"done", "no_change"} & {
            a["status"] for a in done["actions"] if a["target_kind"] != "none"
        }
        body = client.get(f"{API}/incidents/{case}", headers=admin).json()
        told = [a["text"] for a in body["activity"] if "RUN-0001" in a["text"]][1:]
        assert "Nothing was contained: 0 of " in told[-1]
        for text in told:
            assert "Nothing was contained: 0 of " in text or "No step was done yet" in text
            for claim in ("Account contained", "was cut off", "Hosts isolated", "Sessions ended",
                          "was rotated in"):  # fmt: skip
                assert claim not in text


def test_rsp_01_a_message_says_what_was_so_already(world: World) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync", {"enabled": False, "sessions": 0}))
    case = incident(app)
    act(client, admin, ask(client, admin, case)["id"], "approve")
    body = client.get(f"{API}/incidents/{case}", headers=admin).json()
    text = body["activity"][-1]["text"]
    assert "0 of 2 steps changed something, 2 found it so already" in text
    assert "Nothing was contained" not in text


def test_rsp_01_a_grant_is_found_however_its_owner_is_written(world: World, folder: Path) -> None:
    app, client, admin = world
    write(folder, playbook("\n  - {action: revoke_oauth_grants, target: '${incident.actor}'}"))
    targets(app, ("account", "ann@corp.example"), ("grant", "g-1", {"account": "CORP\\ann"}),
            ("grant", "g-2", {"account": "ann@partner.example"}),
            ("grant", "g-3", {"account": "ann"}))  # fmt: skip
    case = incident(app, machine_login(T, "ann@corp.example"))
    done = act(client, admin, ask(client, admin, case)["id"], "approve")
    assert [(a["target"], a["status"]) for a in done["actions"]] == [("g-1", "done")]


# A playbook that is edited, one bad file --------------------------------------------------------
def test_rsp_01_a_playbook_edited_between_the_approval_and_the_start(
    world: World, folder: Path
) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"))
    waiting = ask(client, admin, incident(app))
    runtime = runtime_of(app)
    begin = runtime.begin

    def edited(run_id: str) -> None:
        write(folder, playbook(name="Something else"))
        begin(run_id)

    runtime.begin = edited  # type: ignore[method-assign]
    done = act(client, admin, waiting["id"], "approve")
    assert (done["status"], statuses(done)) == ("failed", ["skipped"] * 3)
    assert done["actions"][0]["reason"] == "The playbook was changed before it ran"
    assert state(app, "account", "svc-sync")["enabled"] is True


@pytest.mark.parametrize("value", ["!!int ''", "!!bool maybe", "!!timestamp soon", "2026-13-01"])
def test_rsp_01_one_bad_file_stops_nothing(world: World, folder: Path, value: str) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"))
    waiting = ask(client, admin, incident(app))
    write(folder, f"id: X-1\nname: {value}\n", "other.yaml")
    listed = client.get(f"{API}/playbooks", headers=admin)
    assert listed.status_code == 200
    assert [p["problem"] is None for p in listed.json()["items"] if p["id"] == "X-1"] == [False]
    assert act(client, admin, waiting["id"], "approve")["status"] == "done"


def test_rsp_01_a_run_is_closed_when_the_playbooks_cannot_be_read(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, client, admin = world
    targets(app, ("account", "svc-sync"))
    waiting = ask(client, admin, incident(app))
    engine = runtime_of(app).engine

    class Broken:
        def get(self, _id: str) -> Any:
            raise RuntimeError("the disk is gone")

    monkeypatch.setattr(engine, "_store", Broken())
    done = act(client, admin, waiting["id"], "approve")
    assert (done["status"], statuses(done)) == ("failed", ["skipped"] * 3)
