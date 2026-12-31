"""RSP-03: a protected account in every way it can be written, and what else belongs to it. For the
runs of playbooks and for the resets of verified requests."""

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event as sql_event
from sqlalchemy import update

from helpers import make_app
from incident_helpers import API, NOW, machine_login, sign_in
from response_helpers import (
    T,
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
    world_with,
)
from trustgrid.db.models import AlertRecord, IdentityRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.db.session import session_scope
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

DISABLE = "\n  - {action: disable_account, target: '${incident.actors}'}"
ACCOUNT = "ada.king@corp.example"
World = tuple[FastAPI, TestClient, dict[str, str]]


@pytest.fixture(autouse=True)
def detection_starts_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("trustgrid.incidents.detection.tell_response", lambda *_, **__: None)


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return tmp_path / "playbooks"


def identity(app: FastAPI, login: str, name: str, mail: str | None = None, id: str = "i-1") -> None:
    with session_scope(app.state.session_factory) as session:
        session.add(
            IdentityRecord(
                id=id, organization_id=DEFAULT, source="entra", external_id=login, name=name,
                enabled=True, raw_attributes={"mail": mail} if mail else {}, synthetic=False,
                created_at=NOW, updated_at=NOW,
            )
        )  # fmt: skip


def directory(app: FastAPI) -> None:
    """Ada has two identities: one with a number and a mail address, and one in a domain."""
    identity(app, "U-1138", "Ada King", ACCOUNT)
    identity(app, "CORP\\aking", "Ada King", id="i-2")
    identity(app, "bob@corp.example", "Bob Reed", "bob.reed@corp.example", id="i-3")


LISTED = ["ada king", "ADA KING", "u-1138", "corp\\AKING", "aking", "Ada.King@corp.example"]


# How it is found ------------------------------------------------------------------------------
@pytest.mark.parametrize("listed", LISTED)
def test_rsp_03_protected_under_any_of_its_names(folder: Path, listed: str) -> None:
    """The list has one name, the log another and the simulated system a third."""
    app = world_with(folder, playbook(DISABLE, mode="auto"), protected_accounts=listed)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", ACCOUNT), ("account", "bob@corp.example"))
        directory(app)
        case = incident(app, machine_login(T, "u-1138", name=ACCOUNT))
        [run_id] = opened(app, case)
        found = run(client, admin, run_id)
        assert (found["status"], statuses(found)) == ("blocked", ["skipped"])
        by_hand = act(client, admin, ask(client, admin, case)["id"], "approve")
        assert statuses(by_hand) == ["skipped"]
        assert "a protected account" in by_hand["actions"][0]["reason"]
        assert state(app, "account", ACCOUNT)["enabled"] is True
        other = incident(app, machine_login(T, "bob@corp.example", src_ip="203.0.113.44"))
        assert run(client, admin, opened(app, other)[0])["status"] == "done"


@pytest.mark.parametrize("listed", LISTED)
@pytest.mark.parametrize("subject", [ACCOUNT, "u-1138", "CORP\\aking"])
def test_rsp_03_a_verified_reset_looks_the_same_way(listed: str, subject: str) -> None:
    from access_helpers import perform, verified

    app = make_app(action_mode="approval", protected_accounts=listed)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", subject))
        directory(app)
        made = verified(client, admin, subject=subject)
        answer = perform(client, admin, made)
        assert answer.status_code == 409, answer.text
        assert "protected" in answer.text
        assert state(app, "account", subject)["must_change_password"] is False


def test_rsp_03_a_name_that_fits_two_people_protects_both(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE), protected_accounts="Ann Lee")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        logins = ("ann.lee@corp.example", "ann.lee2@corp.example")
        # The simulated system writes them in another way than the directory.
        targets(app, ("account", "CORP\\ann.lee"), ("account", "CORP\\ann.lee2"))
        for n, login in enumerate(logins):
            identity(app, login, "Ann Lee", id=f"i-{n}")
            case = incident(app, machine_login(T, login, src_ip=f"203.0.113.{n + 1}"))
            assert statuses(ask(client, admin, case)) == ["skipped"]


def test_rsp_03_the_identity_of_the_alert_counts(folder: Path) -> None:
    """The simulated system knows the account by a name that is in no directory. The alert says
    whose it is."""
    app = world_with(folder, playbook(DISABLE), protected_accounts="ada king")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        identity(app, "ada-tablet", "Ada King")
        targets(app, ("account", "ada-tablet@devices.example"))
        case = incident(app, machine_login(T, "ada-tablet"))
        with session_scope(app.state.session_factory) as session:
            from sqlalchemy import select

            from trustgrid.db.models import AlertRecord

            for alert in session.scalars(select(AlertRecord)):
                alert.identity_id = "i-1"
        found = ask(client, admin, case)
        assert "skipped" in statuses(found)
        assert any("ada" in r.lower() for r in found["blocked_reasons"])


@pytest.mark.parametrize("new", ["listed", "administrator", "in the directory"])
def test_rsp_03_the_last_look_knows_the_other_names(folder: Path, new: str) -> None:
    """Something changes between the start and the step."""
    from helpers import add_user
    from trustgrid.response.automatic import on_incident

    app = world_with(folder, playbook(DISABLE, mode="auto"), protected_accounts="somebody")
    targets(app, ("account", ACCOUNT))
    if new != "in the directory":
        directory(app)
    case = incident(app, machine_login(T, "u-1138", name=ACCOUNT))
    settings, store = app.state.settings, runtime_of(app).store
    with session_scope(app.state.session_factory) as session:
        assert len(on_incident(session, case, settings=settings, playbooks=store)) == 1
    if new == "listed":
        settings.protected_accounts = ["Ada King"]
    elif new == "administrator":
        add_user(app, "aking@corp.example", role=Role.ADMIN)
    else:
        settings.protected_accounts = ["Ada King"]
        directory(app)
    assert runtime_of(app).run_pending() == 1
    assert state(app, "account", ACCOUNT)["enabled"] is True


def test_rsp_03_looking_people_up_does_not_read_the_whole_directory(folder: Path) -> None:
    app = world_with(folder, playbook(DISABLE), protected_accounts="ada king")
    with session_scope(app.state.session_factory) as session:
        session.add_all(
            IdentityRecord(
                id=f"x-{n}", organization_id=DEFAULT, source="entra", external_id=f"p{n:05}@x.test",
                name=f"Person {n}", enabled=True, raw_attributes={"mail": f"p{n:05}@x.test"},
                synthetic=False, created_at=NOW, updated_at=NOW,
            )
            for n in range(300)
        )  # fmt: skip
    directory(app)
    targets(app, ("account", ACCOUNT))
    from trustgrid.response.guardrails import Protection, named

    read: list[str] = []
    sql_event.listen(IdentityRecord, "load", lambda target, _: read.append(target.external_id))
    with session_scope(app.state.session_factory) as session:
        found = Protection(session, app.state.settings, DEFAULT).why({"a": named(ACCOUNT)})
    assert found == {"a": "a protected account"}
    assert 1 <= len(set(read)) <= 3


# What belongs to it -----------------------------------------------------------------------------
THINGS = """
  - {action: isolate_host, target: '${incident.hosts}'}
  - {action: block_address, target: '${incident.addresses}'}
  - {action: rotate_key, target: '${incident.keys}'}
"""


def _emergency(app: FastAPI, owner: str = "breakglass@corp.example") -> str:
    targets(app, ("account", "breakglass@corp.example"), ("host", "ws-1"),
            ("address", "203.0.113.9"), ("key", "AKIA1", {"account": owner}))  # fmt: skip
    used = {"access_key_id": "AKIA1"}
    return incident(app, machine_login(
        T, "breakglass@corp.example", src_ip="203.0.113.9", device_id="ws-1", attributes=used,
    ))  # fmt: skip


@pytest.mark.parametrize("owner", ["breakglass@corp.example", ""])
def test_rsp_03_its_host_and_address(folder: Path, owner: str) -> None:
    app = world_with(
        folder, playbook(THINGS, mode="auto"), break_glass_accounts="breakglass@corp.example"
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        case = _emergency(app, owner)
        blocked = run(client, admin, opened(app, case)[0])
        assert blocked["status"] == "blocked"
        assert state(app, "host", "ws-1")["isolated"] is False
        assert state(app, "address", "203.0.113.9")["blocked"] is False
        told = activity(client, admin, case)[-1]
        assert "something of a protected account" in told
        assert "breakglass" not in told  # the story outlives a purge
        # A person may, and is told whose they are before approving. The key is left alone.
        waiting = ask(client, admin, case)
        for ref in ("ws-1", "203.0.113.9"):
            assert (
                f"{ref} belongs to breakglass@corp.example, which is a protected account"
                in waiting["blocked_reasons"]
            )
        assert statuses(waiting) == ["waiting", "waiting", "skipped"]
        done = act(client, admin, waiting["id"], "approve")
        assert statuses(done) == ["done", "done", "skipped"]
        assert state(app, "key", "AKIA1")["version"] == 1


ONE = "\n  - {action: disable_account, target: '${incident.actor}'}"
EXEC = "exec@corp.example"


def both_at_work(later: int) -> list[Any]:
    """Two equally urgent alerts of one incident; the one about EXEC so many minutes later."""
    return machine_login(T, src_ip="203.0.113.9") + machine_login(
        T + timedelta(minutes=later), EXEC, src_ip="203.0.113.9"
    )


def test_rsp_03_anybody_protected_behind_the_incident(folder: Path) -> None:
    """The step is about somebody else, in the same incident."""
    app = world_with(folder, playbook(ONE, mode="auto"), protected_accounts=EXEC)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        found = run(client, admin, opened(app, incident(app, both_at_work(later=5)))[0])
        assert found["status"] == "blocked"
        assert found["blocked_reasons"] == [
            "exec@corp.example is behind this incident and is a protected account"
        ]
        assert state(app, "account", "svc-sync")["enabled"] is True


@pytest.mark.parametrize("mode", ["auto", "approval"])
def test_rsp_03_a_playbook_that_finds_nobody_to_act_on_says_so_once(
    folder: Path, mode: str
) -> None:
    """The oldest alert is about an account that no simulated system has. No run is written: it
    would use up the one chance the playbook has. But nobody may be left to wonder."""
    app = world_with(folder, playbook(ONE, mode="auto"), action_mode=mode)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"))
        case = incident(app, both_at_work(later=-5))
        assert opened(app, case) == []
        assert opened(app, case) == []
        [note] = [t for t in activity(client, admin, case) if t.startswith("T-1 ")]
        assert note == (
            "T-1 Test fits this incident but did not start: what it would act on was not found in "
            "the simulated systems. A dry run of it shows each step. It is tried again when the "
            "incident grows"
        )
        assert client.get(f"{API}/runs", headers=admin).json()["total"] == 0
        targets(app, ("account", EXEC))
        assert len(opened(app, case)) == 1


@pytest.mark.parametrize("first", ["svc-sync", EXEC])
def test_rsp_03_two_equal_alerts_always_come_in_the_same_order(folder: Path, first: str) -> None:
    """Their ids are random, so they may decide only when nothing else does."""
    app = world_with(folder, playbook(ONE, mode="auto"))
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"), ("account", EXEC))
        case = incident(app, both_at_work(later=0))
        with session_scope(app.state.session_factory) as session:
            alerts = ResponseRepository(session).alerts(case, 10)
            assert len({(a.priority, a.fired_at) for a in alerts}) == 1
            for alert in alerts:
                new = "0" if alert.entity == first else "f"
                session.execute(
                    update(AlertRecord).where(AlertRecord.id == alert.id).values(id=new * 36)
                )
        found = ask(client, admin, case, dry_run=True)
        assert [a["target"] for a in found["actions"]] == [EXEC]


@pytest.mark.parametrize("kind", ["key", "grant"])
def test_rsp_03_a_thing_that_nobody_owns(folder: Path, kind: str) -> None:
    action = {"key": "rotate_key", "grant": "revoke_oauth_grants"}[kind]
    steps = f"\n  - {{action: {action}, target: '${{incident.{kind}s}}'}}"
    app = world_with(folder, playbook(steps, mode="auto"))
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, (kind, "svc-sync", {"account": " "}))
        case = incident(app, machine_login(T, attributes={"access_key_id": "svc-sync"}))
        blocked = run(client, admin, opened(app, case)[0])
        assert blocked["status"] == "blocked"
        assert blocked["blocked_reasons"][0].startswith("Nobody is known to own the ")
        done = act(client, admin, ask(client, admin, case)["id"], "approve")
        assert statuses(done) == ["done"]


@pytest.mark.parametrize("names", [("svc-backup", "Backup"), ("app-7", "svc-backup")])
def test_rsp_03_a_grant_that_is_a_protected_account_itself(
    folder: Path, names: tuple[str, str]
) -> None:
    steps = "\n  - {action: revoke_oauth_grants, target: '${incident.grants}'}"
    app = world_with(folder, playbook(steps, mode="auto"), break_glass_accounts="svc-backup")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("grant", names[0], {"app": names[1], "account": "ann@corp.example"}))
        case = incident(app, machine_login(T, "svc-backup"))
        assert run(client, admin, opened(app, case)[0])["status"] == "blocked"
        done = act(client, admin, ask(client, admin, case)["id"], "approve")
        assert statuses(done) == ["skipped"]
        assert state(app, "grant", names[0])["active"] is True


# The plan an approver saw -----------------------------------------------------------------------
def test_rsp_03_one_account_swapped_for_another(folder: Path) -> None:
    """The same steps on as many targets, and on somebody else."""
    from sqlalchemy import select

    from trustgrid.db.models import AlertRecord, EventRecord

    app = world_with(folder, playbook(DISABLE), action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"), ("account", "svc-other"))
        waiting = ask(client, admin, incident(app))
        with session_scope(app.state.session_factory) as session:
            for alert in session.scalars(select(AlertRecord)):
                alert.entity = "svc-other"
            for row in session.scalars(select(EventRecord)):
                row.actor_id = row.actor_name = "svc-other"
        fresh = ask(client, admin, waiting["incident_id"], dry_run=True)
        assert [a["target"] for a in fresh["actions"]] == ["svc-other"]
        refused = act(client, admin, waiting["id"], "approve", status=409)
        assert "changed since it was asked for" in refused["message"]
        for ref in ("svc-sync", "svc-other"):
            assert state(app, "account", ref)["enabled"] is True


def test_rsp_03_a_new_reason_must_be_seen_before_the_approval(folder: Path) -> None:
    steps = "\n  - {action: isolate_host, target: '${incident.hosts}'}"
    app = world_with(folder, playbook(steps), action_mode="approval")
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("host", "ws-1"))
        case = incident(app, machine_login(T, device_id="ws-1"))
        waiting = ask(client, admin, case)
        assert waiting["blocked_reasons"] == []
        runtime_of(app).settings.protected_accounts = ["svc-sync"]
        refused = act(client, admin, waiting["id"], "approve", status=409)
        assert "new reason" in refused["message"]
        assert state(app, "host", "ws-1")["isolated"] is False
        again = ask(client, admin, case)
        assert "protected" in json.dumps(again["blocked_reasons"])
        assert act(client, admin, again["id"], "approve")["status"] == "done"
