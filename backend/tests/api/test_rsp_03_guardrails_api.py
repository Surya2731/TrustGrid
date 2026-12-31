"""RSP-03: who decides, what starts on its own, and what no playbook may touch."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import add_user
from incident_helpers import (
    API,
    NOW,
    detect,
    escalation,
    logging_off,
    machine_login,
    sign_in,
    store,
)
from response_helpers import (
    T,
    act,
    activity,
    ask,
    incident,
    opened,
    playbook,
    run,
    set_state,
    state,
    statuses,
    targets,
    world_with,
    write,
)
from trustgrid.db.models import AlertRecord, IncidentRecord, OrganizationRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response.automatic import on_incident
from trustgrid.response.store import PlaybookStore
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.user import Role

DISABLE = "\n  - {action: disable_account, target: '${incident.actors}'}"
World = tuple[FastAPI, TestClient, dict[str, str]]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return tmp_path / "playbooks"


@pytest.fixture(autouse=True)
def detection_starts_nothing(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """These tests call `on_incident` themselves, to see what each call does."""
    if "whole" not in request.node.name:
        monkeypatch.setattr("trustgrid.incidents.detection.tell_response", lambda *_, **__: None)


def test_rsp_03_the_whole_way_from_an_event_to_a_disabled_account(folder: Path) -> None:
    """Detection opens the incident and starts the playbook in the same transaction."""
    app = world_with(folder, playbook(DISABLE, mode="auto"))
    PlaybookStore.of(app.state.settings)  # what detection uses: with the built-in ones
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        runs = client.get(f"{API}/runs", params={"incident_id": case}, headers=admin).json()
        assert [(r["playbook_id"], r["status"]) for r in runs["items"]] == [("T-1", "running")]
        assert state(app, "account", "svc-sync")["enabled"] is True
        assert runtime_of(app).run_pending() == 1
        assert state(app, "account", "svc-sync")["enabled"] is False
        store(app, escalation(T + timedelta(minutes=5)))
        detect(app)  # it gets worse
        assert runtime_of(app).run_pending() == 0


# The modes ------------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ["approval", "auto"])
def test_rsp_03_t01_manual_mode_waits(folder: Path, mode: str) -> None:
    app = world_with(folder, playbook(DISABLE), action_mode=mode)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        assert opened(app, case) == []  # a manual one does not start on its own
        waiting = ask(client, admin, case)
        assert (waiting["status"], statuses(waiting)) == ("waiting_approval", ["waiting"])
        assert waiting["requested_by"] == "admin@example.com"
        assert runtime_of(app).run_pending() == 0
        assert state(app, "account", "svc-sync")["enabled"] is True
        done = act(client, admin, waiting["id"], "approve")
        assert (done["status"], done["decided_by"]) == ("done", "admin@example.com")
        assert state(app, "account", "svc-sync")["enabled"] is False


def test_rsp_03_an_automatic_one_starts_by_itself(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"))
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        [run_id] = opened(app, case)
        done = run(client, admin, run_id)
        assert (done["status"], done["started_by_rule"]) == ("done", True)
        assert (done["requested_by"], done["decided_by"], done["blocked_reasons"]) == (
            None,
            None,
            [],
        )
        assert state(app, "account", "svc-sync")["enabled"] is False
        assert "RUN-0001 Test started on its own: 1 target" in activity(client, admin, case)
        # A person who asks for the same playbook still has it approved.
        assert ask(client, admin, case)["status"] == "waiting_approval"


def test_rsp_03_a_built_in_one_waits_for_a_file_that_nobody_can_place(
    folder: Path, tmp_path: Path
) -> None:
    """That file may be the one that replaced it, for example to make it ask first."""
    app = world_with(folder, " " + playbook(DISABLE, id="PB-9"))  # one space too many: no id
    write(tmp_path / "built_in", playbook(DISABLE, id="PB-9", mode="auto"))
    runtime = runtime_of(app)
    runtime.store = runtime.engine._store = PlaybookStore(folder, tmp_path / "built_in")
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    assert opened(app, case) == []
    assert state(app, "account", "svc-sync")["enabled"] is True
    (folder / "t.yaml").unlink()
    assert len(opened(app, case)) == 1
    assert state(app, "account", "svc-sync")["enabled"] is False


def test_rsp_03_in_approval_mode_an_automatic_one_waits(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"), action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        [run_id] = opened(app, incident(app))
        waiting = run(client, admin, run_id)
        assert (waiting["status"], waiting["started_by_rule"]) == ("waiting_approval", True)
        assert state(app, "account", "svc-sync")["enabled"] is True
        assert act(client, admin, run_id, "approve")["status"] == "done"


def test_rsp_03_in_dry_run_mode_nothing_starts(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"), action_mode="dry_run")
    targets(app, ("account", "svc-sync"))
    assert opened(app, incident(app)) == []


# What it may not touch ------------------------------------------------------------------------
PROTECTED = ("exec@corp.example", {"protected_accounts": "exec@corp.example"})


@pytest.mark.parametrize(
    ("ref", "settings"),
    [
        PROTECTED,
        ("EXEC@Corp.Example", PROTECTED[1]),
        ("CORP\\exec", PROTECTED[1]),
        ("corp\\EXEC", {"protected_accounts": "CORP\\Exec"}),
        ("exec@corp.example", {"protected_accounts": "exec"}),
        ("exec", PROTECTED[1]),
        ("exec@corp.example", {"protected_accounts": " \uff25\uff38\uff25\uff23@corp.example "}),
        ("arn:aws:iam::123456789012:user/exec", {"protected_accounts": "exec"}),
        ("breakglass-1", {"break_glass_accounts": "BreakGlass-1"}),
        ("root@corp.example", {}),  # an administrator of TRUSTGRID
    ],
)
def test_rsp_03_t02_protected_account(folder: Path, ref: str, settings: dict[str, str]) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"), **settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN, email="root@corp.example")
        targets(app, ("account", ref))
        case = incident(app, machine_login(T, ref))
        [run_id] = opened(app, case)
        blocked = run(client, admin, run_id)
        assert (blocked["status"], statuses(blocked)) == ("blocked", ["skipped"])
        assert blocked["blocked_reasons"] == [f"{ref} is protected and is left alone"]
        assert state(app, "account", ref)["enabled"] is True
        # It is escalated: the incident says that a person is needed, and what they can do.
        told = activity(client, admin, case)[-1]
        assert "did not start on its own and needs a person: 1 protected target" in told
        assert "Ask for T-1 by hand" in told
        refused = act(client, admin, run_id, "approve", status=409)
        assert "by hand" in refused["message"]
        # By hand it can be approved, and the protected account is still left alone.
        waiting = ask(client, admin, case)
        assert waiting["blocked_reasons"] == blocked["blocked_reasons"]
        done = act(client, admin, waiting["id"], "approve")
        assert (done["status"], statuses(done)) == ("done", ["skipped"])
        assert "Left alone: this is" in done["actions"][0]["reason"]
        assert state(app, "account", ref)["enabled"] is True


def test_rsp_03_an_account_with_a_like_name_is_not_protected(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE), protected_accounts="exec@corp.example,exe")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "exec@partner.example"), ("account", "execs@corp.example"))
        for n, name in enumerate(("exec@partner.example", "execs@corp.example")):
            case = incident(app, machine_login(T - timedelta(days=n), name))
            found = ask(client, admin, case)
            assert (found["blocked_reasons"], statuses(found)) == ([], ["waiting"])


def test_rsp_03_protected_by_the_name_or_email_of_the_identity(folder: Path) -> None:
    from trustgrid.db.models import IdentityRecord

    app = world_with(folder, playbook(DISABLE), protected_accounts="ada king")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "u-1138"))
        case = incident(app, machine_login(T, "u-1138"))
        with session_scope(app.state.session_factory) as session:
            organization = session.scalars(select(OrganizationRecord)).first()
            session.add(
                IdentityRecord(
                    id="i-1", organization_id=organization.id if organization else "", source="ad",
                    external_id="U-1138", name="Ada King", enabled=True, raw_attributes={},
                    synthetic=False, created_at=NOW, updated_at=NOW,
                )
            )  # fmt: skip
        assert ask(client, admin, case)["actions"][0]["status"] == "skipped"


def test_rsp_03_the_keys_and_grants_of_a_protected_account(folder: Path) -> None:
    steps = """
  - {action: rotate_key, target: '${incident.keys}'}
  - {action: revoke_oauth_grants, target: '${incident.actor}'}
  - {action: block_address, target: '${incident.addresses}'}
"""
    app = world_with(folder, playbook(steps), protected_accounts="svc-sync")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"), ("key", "k-1"), ("grant", "g-1"),
                ("address", "203.0.113.9"))  # fmt: skip
        found = act(client, admin, ask(client, admin, incident(app))["id"], "approve")
        assert statuses(found) == ["skipped", "skipped", "done"]
        assert (  # who approved the third one was told whose address it is
            "203.0.113.9 belongs to svc-sync, which is a protected account"
            in found["blocked_reasons"]
        )
        assert (
            "it belongs to svc-sync, which is a protected account"
            in (found["actions"][0]["reason"])
        )


def test_rsp_03_protected_since_the_approval(folder: Path) -> None:
    """The last look is taken just before each step."""
    app = world_with(folder, playbook(DISABLE, mode="auto"))
    targets(app, ("account", "new@corp.example"))
    case = incident(app, machine_login(T, "new@corp.example"))
    with session_scope(app.state.session_factory) as session:
        [run_id] = on_incident(
            session, case, settings=app.state.settings, playbooks=runtime_of(app).store
        )
    add_user(app, "new@corp.example", role=Role.ADMIN)
    runtime_of(app).run_pending()
    with session_scope(app.state.session_factory) as session:
        [action] = ResponseRepository(session).actions(run_id)
        assert (action.status, "administrator" in (action.reason or "")) == ("skipped", True)
    assert state(app, "account", "new@corp.example")["enabled"] is True


# Limits ---------------------------------------------------------------------------------------
def _with_hosts(app: FastAPI, case: str, n: int) -> None:
    """Make the incident be about that many hosts."""
    with session_scope(app.state.session_factory) as session:
        for alert in session.scalars(select(AlertRecord).where(AlertRecord.incident_id == case)):
            alert.correlation_keys = [f"device:ws-{i}" for i in range(n)]
    targets(app, *(("host", f"ws-{i}") for i in range(n)))


ISOLATE = "\n  - {action: isolate_host, target: '${incident.hosts}'}"


@pytest.mark.parametrize(("n", "status"), [(500, "blocked"), (51, "blocked"), (50, "done")])
def test_rsp_03_t03_blast_radius_limit(folder: Path, n: int, status: str) -> None:
    app = world_with(folder, playbook(ISOLATE, mode="auto"), max_actions_per_hour=1000)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        case = incident(app)
        _with_hosts(app, case, n)
        [run_id] = opened(app, case)
        found = run(client, admin, run_id)
        assert (found["status"], found["affected"]) == (status, n)
        assert state(app, "host", "ws-0")["isolated"] is (status == "done")
        if status == "blocked":
            assert found["blocked_reasons"] == [
                f"It acts on {n} targets, more than the 50 an automatic run may touch"
            ]
            waiting = ask(client, admin, case)  # a person may, and sees why it was held back
            assert waiting["blocked_reasons"] == found["blocked_reasons"]
            assert waiting["status"] == "waiting_approval"


def test_rsp_03_a_run_has_a_largest_size(folder: Path) -> None:
    app = world_with(folder, playbook(ISOLATE, mode="auto"), max_affected=5000)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        case = incident(app)
        _with_hosts(app, case, 1001)
        [run_id] = opened(app, case)
        found = run(client, admin, run_id)
        assert (found["status"], found["affected"]) == ("blocked", 1001)
        assert len(found["actions"]) == 1000
        assert "1001 steps" in ask(client, admin, case, status=409)["message"]


def test_rsp_03_t04_rate_limit(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"), max_actions_per_hour=2)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        names = ("a", "b", "c")
        targets(app, *(("account", n) for n in names))
        cases = [
            incident(app, machine_login(T - timedelta(days=i), n)) for i, n in enumerate(names)
        ]
        from datetime import UTC, datetime

        now = datetime.now(UTC)
        runs = [opened(app, case, now)[0] for case in cases]
        found = [run(client, admin, r) for r in runs]
        assert [f["status"] for f in found] == ["done", "done", "blocked"]
        assert found[2]["blocked_reasons"] == [
            "2 automatic actions in the last hour and 1 more would pass the limit of 2 an hour"
        ]
        assert state(app, "account", "c")["enabled"] is True
        # What a person approves does not count, and an hour later there is room again.
        act(client, admin, ask(client, admin, cases[2])["id"], "approve")
        with session_scope(app.state.session_factory) as session:
            repository = ResponseRepository(session)
            mine = repository.run(runs[0])
            assert mine is not None
            organization = mine.organization_id
            assert repository.automatic_actions(organization, now - timedelta(hours=1)) == 2
            assert repository.automatic_actions(organization, now + timedelta(minutes=5)) == 0


def test_rsp_03_actions_about_to_be_taken_count(folder: Path) -> None:
    """Two incidents that open in the same detection run."""
    app = world_with(folder, playbook(DISABLE, mode="auto"), max_actions_per_hour=1)
    targets(app, ("account", "a"), ("account", "b"))
    cases = [incident(app, machine_login(T - timedelta(days=i), n)) for i, n in enumerate("ab")]
    with session_scope(app.state.session_factory) as session:
        found = [
            on_incident(session, c, settings=app.state.settings, playbooks=runtime_of(app).store)
            for c in cases
        ]
        repository = ResponseRepository(session)
        runs = [repository.run(r[0]) for r in found]
        assert [r.status for r in runs if r] == ["running", "blocked"]


def test_rsp_03_more_alerts_than_were_looked_at(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustgrid.response import targets as module

    monkeypatch.setattr(module, "MAX_ALERTS", 1)
    app = world_with(folder, playbook(DISABLE, mode="auto"))
    targets(app, ("account", "svc-sync"))
    case = incident(app, machine_login(T) + logging_off(T))
    [run_id] = opened(app, case)
    with session_scope(app.state.session_factory) as session:
        found = ResponseRepository(session).run(run_id)
        assert found is not None
        assert (found.status, len(found.blocked_reasons)) == ("blocked", 1)


# Once for an incident, and looked at again ------------------------------------------------------
def test_rsp_03_a_playbook_starts_once_for_an_incident(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"))
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    assert len(opened(app, case)) == 1
    assert opened(app, case) == []
    set_state(app, "account", "svc-sync", {"enabled": True})
    store(app, logging_off(T + timedelta(minutes=5)))
    detect(app)
    assert opened(app, case) == []  # worse now, but it did run


def test_rsp_03_an_incident_that_gets_worse_starts_what_fits_now(folder: Path) -> None:
    text = playbook(DISABLE, mode="auto").replace(
        "{incident_severity: [high, critical]}",
        "{incident_severity: critical, label: fast_exfiltration, rule: DR-029}",
    )
    app = world_with(folder, text)
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    assert opened(app, case) == []
    with session_scope(app.state.session_factory) as session:  # a moment later it gets its label
        found = session.get(IncidentRecord, case)
        assert found is not None
        found.severity, found.labels = "critical", ["fast_exfiltration"]
    assert len(opened(app, case)) == 1
    assert opened(app, case) == []


def test_rsp_03_one_that_found_nothing_is_looked_at_again(folder: Path) -> None:
    app = world_with(folder, playbook(ISOLATE + DISABLE, mode="auto"))
    case = incident(app)
    assert opened(app, case) == []  # no target is known: an empty run would use up its one chance
    targets(app, ("account", "svc-sync"))
    assert len(opened(app, case)) == 1


@pytest.mark.parametrize("what", ["blocked", "rejected", "asked by a person"])
def test_rsp_03_what_a_person_must_decide_does_not_start_again(folder: Path, what: str) -> None:
    app = world_with(
        folder, playbook(DISABLE, mode="auto"),
        action_mode="auto" if what == "blocked" else "approval",
        protected_accounts="svc-sync" if what == "blocked" else "",
    )  # fmt: skip
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        if what == "asked by a person":
            ask(client, admin, case, dry_run=True)  # this one does not count
            assert ask(client, admin, case)["status"] == "waiting_approval"
        else:
            [run_id] = opened(app, case)
            if what == "rejected":
                act(client, admin, run_id, "reject")
        store(app, escalation(T + timedelta(minutes=5)))
        detect(app)
        assert opened(app, case) == []
        # A person can still ask for it by hand, and have it approved.
        assert act(client, admin, ask(client, admin, case)["id"], "approve")["status"] == "done"


def test_rsp_03_closed_and_contained_incidents_start_nothing(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE, mode="auto"))
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        waiting = ask(client, admin, case)
        body = {"status": "closed", "resolution": "x"}
        client.patch(f"{API}/incidents/{case}", json=body, headers=admin)
        assert opened(app, case) == []
        assert opened(app, "nope") == []
        assert "closed" in ask(client, admin, case, status=409)["message"]
        assert ask(client, admin, case, dry_run=True)["status"] == "done"
        assert "closed" in act(client, admin, waiting["id"], "approve", status=409)["message"]


def test_rsp_03_a_playbook_that_breaks_costs_no_alert(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustgrid.response import automatic

    app = world_with(folder, playbook(DISABLE, mode="auto"))
    write(folder, playbook(DISABLE, id="T-2", mode="auto"), "second.yaml")
    targets(app, ("account", "svc-sync"))
    case = incident(app)
    real = automatic.make_plan

    def broken(session: Any, settings: Any, adapters: Any, book: Any, found: Any) -> Any:
        if book.id == "T-1":
            session.execute(select(AlertRecord).where(AlertRecord.id == "x"))
            raise RuntimeError("no")
        return real(session, settings, adapters, book, found)

    monkeypatch.setattr(automatic, "make_plan", broken)
    with session_scope(app.state.session_factory) as session:
        changed = session.get(IncidentRecord, case)
        assert changed is not None
        changed.title = "kept"
        found = on_incident(
            session, case, settings=app.state.settings, playbooks=runtime_of(app).store
        )
        assert len(found) == 1  # the other playbook started
        monkeypatch.setattr(automatic, "case_of", lambda *_: 1 / 0)
        assert on_incident(session, case, settings=app.state.settings,
                           playbooks=runtime_of(app).store) == []  # fmt: skip
    with session_scope(app.state.session_factory) as session:
        kept = session.get(IncidentRecord, case)
        assert kept is not None
        assert kept.title == "kept"


# Deciding -------------------------------------------------------------------------------------
def test_rsp_03_t05_reject_path(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE), action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app)
        waiting = ask(client, admin, case)
        url = f"{API}/runs/{waiting['id']}/reject"
        for reason in ("", "   ", "x" * 501):
            assert client.post(url, json={"reason": reason}, headers=admin).status_code == 422
        answer = client.post(url, json={"reason": "It is a planned test"}, headers=admin)
        rejected = answer.json()
        assert (rejected["status"], statuses(rejected)) == ("rejected", ["skipped"])
        assert rejected["decision_reason"] == "It is a planned test"
        assert (rejected["decided_by"], rejected["can_roll_back"]) == ("admin@example.com", False)
        assert state(app, "account", "svc-sync")["enabled"] is True
        assert activity(client, admin, case)[-1] == "RUN-0001 Test rejected: It is a planned test"
        entry = client.get(
            f"{API}/audit", params={"action": "playbook.run_rejected"}, headers=admin
        ).json()["items"][0]
        assert (entry["target_id"], entry["actor"]["email"]) == (waiting["id"], "admin@example.com")
        for what in ("approve", "reject", "rollback"):
            act(client, admin, waiting["id"], what, status=409)


def test_rsp_03_a_plan_that_changed_must_be_asked_for_again(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE), action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"), ("account", "dev"))
        case = incident(app, machine_login(T, src_ip="203.0.113.9"))
        by_target, by_file = ask(client, admin, case), ask(client, admin, case)
        # A second account turns up in the incident: nobody has agreed to that one.
        store(app, logging_off(T + timedelta(minutes=5), "dev", src_ip="203.0.113.9"))
        detect(app)
        refused = act(client, admin, by_target["id"], "approve", status=409)
        assert "changed since it was asked for" in refused["message"]
        assert state(app, "account", "svc-sync")["enabled"] is True
        fresh = ask(client, admin, case)
        assert {a["target"] for a in fresh["actions"]} == {"svc-sync", "dev"}
        write(folder, playbook(DISABLE, name="Edited"))
        for waiting in (by_file, fresh):
            refused = act(client, admin, waiting["id"], "approve", status=409)
            assert "playbook was changed" in refused["message"]
            act(client, admin, waiting["id"], "reject")


def test_rsp_03_the_mode_counts_when_it_is_approved(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE), action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        waiting = ask(client, admin, incident(app))
        runtime_of(app).settings.action_mode = "dry_run"
        assert "dry_run" in act(client, admin, waiting["id"], "approve", status=409)["message"]
        assert act(client, admin, waiting["id"], "reject")["status"] == "rejected"
