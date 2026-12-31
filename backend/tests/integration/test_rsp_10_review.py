"""RSP-10: what the independent review of runs on real systems found. The systems are stand-ins."""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from sqlalchemy import select

from access_helpers import audited
from incident_helpers import API, NOW, machine_login
from live_helpers import (
    ADA,
    ADA_OKTA,
    KEY,
    LOGIN,
    TENANT,
    T,
    World,
    ada_events,
    aws_events,
    no_answer,
    reply,
    starter,
    step,
    to_the_end,
)
from response_helpers import act, activity, ask, incident, statuses
from trustgrid.db.models import EventRecord, IdentityRecord
from trustgrid.db.session import session_scope
from trustgrid.response.live.errors import UnreachableError
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT

ALIAS = "breakglass@corp.example"
SOMEBODY = "00uSOMEBODY000000009"


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def make(tmp_path: Path, world: World) -> Iterator[Any]:
    yield from starter(tmp_path, world)


def identity(
    app: FastAPI, login: str, source: str, *, synthetic: bool = False, **attributes: str
) -> None:
    with session_scope(app.state.session_factory) as session:
        session.add(
            IdentityRecord(
                id=str(uuid4()), organization_id=DEFAULT, source=source, external_id=login,
                name=login, enabled=True, raw_attributes=attributes, synthetic=synthetic,
                created_at=NOW, updated_at=NOW,
            )
        )  # fmt: skip


# H1: one person, two systems ----------------------------------------------------------------------
@pytest.mark.parametrize("where", ["entra", "okta", "entra id"])
@pytest.mark.parametrize("action", ["disable_account", "reset_mfa"])
def test_rsp_10_h1_protected_in_one_system_is_protected_in_the_other(
    make: Any, world: World, where: str, action: str
) -> None:
    """The alias stands in one system only. `reset_mfa` acts in Okta alone: Entra ID, which knows
    better, has to be asked all the same."""
    listed = ADA if where == "entra id" else ALIAS
    world.user(proxyAddresses=[f"smtp:{ALIAS}"] if where == "entra" else [])
    world.okta_user(secondEmail=ALIAS if where == "okta" else None)
    app, client, admin = make(
        "entra", "okta", steps=step(action), break_glass_accounts=listed
    )  # fmt: skip
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert set(statuses(done)) == {"skipped"}
    assert all("protected account" in a["reason"] for a in done["actions"])
    assert not world.changes


def test_rsp_10_h1_protected_after_the_approval_under_the_name_in_the_other_system(
    make: Any, world: World
) -> None:
    world.user(proxyAddresses=[f"smtp:{ALIAS}"])
    world.okta_user()
    app, client, admin = make("entra", "okta")
    case = incident(app, ada_events())
    ask(client, admin, case, live=True, dry_run=True)
    waiting = ask(client, admin, case, live=True)

    def protect() -> None:  # just before the step in Okta reads the account
        app.state.settings.break_glass_accounts = [ALIAS]

    world.instead(f"GET /{ADA_OKTA}", protect)
    done = act(client, admin, waiting["id"], "approve")
    assert statuses(done) == ["done", "skipped"]
    assert world.okta[ADA_OKTA]["status"] == "ACTIVE"


def test_rsp_10_h1_undo_heeds_the_name_in_the_other_system_too(make: Any, world: World) -> None:
    world.user(proxyAddresses=[f"smtp:{ALIAS}"])
    world.okta_user()
    app, client, admin = make("entra", "okta")
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert statuses(done) == ["done", "done"]
    app.state.settings.break_glass_accounts = [ALIAS]
    kept = act(client, admin, done["id"], "rollback")
    assert [a["rollback"] for a in kept["actions"]] == ["failed", "failed"]


# H2, H3: whose login it is ------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("source", "synthetic", "found"),
    [("github", False, False), ("okta", False, True), ("okta-prod", False, True),
     ("okta", True, False), ("entra", False, False)],
)  # fmt: skip
def test_rsp_10_h2_a_login_is_looked_up_only_in_the_system_it_is_from(
    make: Any, world: World, source: str, synthetic: bool, found: bool
) -> None:
    """In GitHub jsmith is John. Who is jsmith in Okta is not known from that."""
    user = world.okta_user("jsmith", SOMEBODY, email="jane.smith@corp.example", firstName="Jane")
    app, client, admin = make("okta")
    identity(app, "jsmith", source, synthetic=synthetic, email="john.smith@corp.example")
    case = incident(app, list(machine_login(T, "john.smith@corp.example", src_ip="203.0.113.9")))
    dry = ask(client, admin, case, live=True, dry_run=True)
    assert statuses(dry) == ["planned" if found else "skipped"], dry["actions"]
    assert user["status"] == "ACTIVE"


@pytest.mark.parametrize(("source", "found"), [("okta", True), ("github", False)])
def test_rsp_10_h2_a_bare_name_in_a_log_is_one_of_the_system_that_wrote_the_log(
    make: Any, world: World, source: str, found: bool
) -> None:
    world.okta_user("jsmith", SOMEBODY)
    app, client, admin = make("okta")
    case = incident(app, list(machine_login(T, "jsmith", src_ip="203.0.113.9", source_id=source)))
    dry = ask(client, admin, case, live=True, dry_run=True)
    assert statuses(dry) == ["planned" if found else "skipped"], dry["actions"]


def test_rsp_10_h2_a_systems_own_id_is_no_guess_wherever_it_stands(make: Any, world: World) -> None:
    world.okta_user()
    app, client, admin = make("okta")
    events = list(machine_login(T, ADA_OKTA, name="Ada", src_ip="203.0.113.9", source_id="vpn"))
    dry = ask(client, admin, incident(app, events), live=True, dry_run=True)
    assert [a["target"] for a in dry["actions"]] == [f"okta:{LOGIN}"]


def test_rsp_10_h3_a_made_up_identity_steers_nothing_real(make: Any, world: World) -> None:
    other = world.okta_user("viktor@corp.example", SOMEBODY, firstName="Viktor")
    app, client, admin = make("okta")
    identity(app, "viktor@corp.example", "okta", synthetic=True, email=LOGIN)
    dry = ask(client, admin, incident(app, ada_events()), live=True, dry_run=True)
    assert statuses(dry) == ["skipped"]
    assert "viktor" not in str(dry["actions"])
    assert other["status"] == "ACTIVE"


# M2: undo and what somebody else decided ----------------------------------------------------------
@pytest.mark.parametrize("kind", ["entra", "okta", "aws"])
def test_rsp_10_m2_after_no_answer_nothing_is_undone_that_may_be_somebody_elses(
    make: Any, world: World, kind: str
) -> None:
    user, okta, iam = world.user(), world.okta_user(), world.iam_user()
    app, client, admin = make(kind)
    world.instead(
        {"entra": "PATCH", "okta": "suspend", "aws": "AttachUserPolicy"}[kind], no_answer()
    )
    done = to_the_end(client, admin, incident(app, aws_events() if kind == "aws" else ada_events()))
    assert statuses(done) == ["timed_out"]
    user["accountEnabled"] = False  # days later, an administrator does it on purpose
    world.moved(ADA_OKTA, "SUSPENDED")
    iam["policies"] = ["arn:aws:iam::aws:policy/AWSDenyAll"]
    count = len(world.changes)
    kept = act(client, admin, done["id"], "rollback")
    assert "somebody else" in kept["actions"][0]["rollback_reason"]
    assert len(world.changes) == count
    assert (user["accountEnabled"], okta["status"]) == (False, "SUSPENDED")
    assert kept["status"] == "failed"


@pytest.mark.parametrize(("kind", "said"), [("entra", True), ("aws", True), ("okta", False)])
def test_rsp_10_m2_it_says_beforehand_that_a_later_decision_is_not_seen(
    make: Any, world: World, kind: str, said: bool
) -> None:
    """Okta keeps a mark of when the status changed; the others have none."""
    world.user()
    world.okta_user()
    world.iam_user()
    app, client, admin = make(kind)
    done = to_the_end(client, admin, incident(app, aws_events() if kind == "aws" else ada_events()))
    [before] = done["actions"]
    assert before["rollback"] == "none"
    assert ("cannot be seen here" in (before["rollback_reason"] or "")) is said
    undone = act(client, admin, done["id"], "rollback")["actions"][0]
    assert (undone["rollback"], undone["rollback_reason"]) == ("done", None)


# M3: another run counts on it ---------------------------------------------------------------------
def test_rsp_10_m3_a_later_run_counts_by_the_account_and_not_by_its_login(
    make: Any, world: World
) -> None:
    user = world.user()
    app, client, admin = make("entra")
    first = to_the_end(client, admin, incident(app, ada_events()))
    user["userPrincipalName"] = "ada.new@corp.example"
    later = list(machine_login(T + timedelta(minutes=9), "ada.new@corp.example",
                               src_ip="198.51.100.4"))  # fmt: skip
    second = to_the_end(client, admin, incident(app, later))
    assert statuses(second) == ["no_change"]
    kept = act(client, admin, first["id"], "rollback")["actions"][0]
    assert f"{second['reference']} relies on it" in (kept["rollback_reason"] or "")
    assert user["accountEnabled"] is False


def test_rsp_10_m3_a_later_run_that_may_have_done_it_counts(make: Any, world: World) -> None:
    user = world.user()
    app, client, admin = make("entra")
    case = incident(app, ada_events())
    first = to_the_end(client, admin, case)
    user["accountEnabled"] = True

    def silent() -> Any:
        user["accountEnabled"] = False
        world.instead("GET", UnreachableError("could not be reached"), 9)
        raise no_answer()

    world.instead("PATCH", silent)
    second = to_the_end(client, admin, case)
    world.odd.clear()
    assert statuses(second) == ["timed_out"]
    kept = act(client, admin, first["id"], "rollback")["actions"][0]
    assert f"{second['reference']} relies on it" in (kept["rollback_reason"] or "")
    assert user["accountEnabled"] is False


# M4: after "slow down" ----------------------------------------------------------------------------
@pytest.mark.parametrize("first", [reply(429), UnreachableError("could not be reached")])
@pytest.mark.parametrize("what", ["protected", "gone", "done by hand"])
def test_rsp_10_m4_after_a_wait_the_account_is_read_again(
    make: Any, world: World, what: str, first: Any
) -> None:
    user = world.user()
    app, client, admin = make("entra", break_glass_accounts=ALIAS)

    def busy() -> Any:
        if what == "protected":
            user["proxyAddresses"] = [f"smtp:{ALIAS}"]
        elif what == "gone":
            world.entra.clear()
        else:
            user["accountEnabled"] = False
        if isinstance(first, Exception):
            raise first
        return first

    world.instead("PATCH", busy)
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert statuses(done) == ["no_change" if what == "done by hand" else "skipped"]
    assert len(world.changes) == 1  # the one that was not done
    assert done["can_roll_back"] is False


def test_rsp_10_m4_an_undo_that_has_to_wait_reads_again_too(make: Any, world: World) -> None:
    user = world.user()
    app, client, admin = make("entra")
    done = to_the_end(client, admin, incident(app, ada_events()))

    def busy() -> Any:
        user["accountEnabled"] = True  # by hand, at this moment
        return reply(429)

    world.instead("PATCH", busy)
    count = len(world.changes)
    kept = act(client, admin, done["id"], "rollback")["actions"][0]
    assert (kept["rollback"], len(world.changes)) == ("failed", count + 1)
    assert "Something else has changed it" in kept["rollback_reason"]
    user["accountEnabled"] = False
    world.instead("PATCH", reply(429))
    assert act(client, admin, done["id"], "rollback")["status"] == "rolled_back"


# M5: names ----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "profile", [{"nickName": ALIAS}, {"corpAlias": ALIAS}, {"aliases": ["x", ALIAS]}]
)
def test_rsp_10_m5_every_text_of_an_okta_profile_is_compared(
    make: Any, world: World, profile: dict[str, Any]
) -> None:
    world.okta_user(**profile)
    app, client, admin = make("okta", break_glass_accounts=ALIAS)
    dry = ask(client, admin, incident(app, ada_events()), live=True, dry_run=True)
    assert statuses(dry) == ["skipped"]
    assert "protected account" in dry["actions"][0]["reason"]


# M6: a purge --------------------------------------------------------------------------------------
def test_rsp_10_m6_a_purge_says_what_can_no_longer_be_undone(make: Any, world: World) -> None:
    world.user()
    world.okta_user()
    app, client, admin = make("entra", "okta", steps=step("disable_account") + step("reset_mfa"))
    case = incident(app, ada_events())
    to_the_end(client, admin, case)
    undone = to_the_end(client, admin, case)  # found it so: it changed nothing itself
    assert "no_change" in statuses(undone)
    left = client.get(f"{API}/live-connections", headers=admin).json()["items"]
    okta = next(c["id"] for c in left if c["kind"] == "okta")
    client.delete(f"{API}/live-connections/{okta}", headers=admin)
    with session_scope(app.state.session_factory) as session:
        source = session.scalars(select(EventRecord.source_id)).first()
    answer = client.delete(
        f"{API}/datasets",
        params={"kind": "real", "source": source, "confirm": source},
        headers=admin,
    )
    assert answer.status_code == 200, answer.text
    expected = [
        {"system": "entra", "tenant": TENANT, "connection": "Test entra", "changes": 1},
        {"system": "okta", "tenant": "corp-test.okta.com", "connection": None, "changes": 1},
    ]
    assert answer.json()["live_changes_left"] == expected
    [entry] = audited(app, "dataset.purged")
    assert (entry.after or {})["live_changes_left"] == expected
    assert LOGIN not in answer.text


def test_rsp_10_m6_nothing_real_nothing_said(make: Any) -> None:
    app, client, admin = make("entra")
    incident(app, ada_events())
    answer = client.delete(
        f"{API}/datasets",
        params={"kind": "real", "source": "okta", "confirm": "okta"},
        headers=admin,
    )
    assert answer.json()["live_changes_left"] == []


# L4: undone in part -------------------------------------------------------------------------------
def test_rsp_10_l4_undone_in_part_is_not_undone(make: Any, world: World) -> None:
    user, okta = world.user(), world.okta_user()
    app, client, admin = make("entra", "okta")
    case = incident(app, ada_events())
    done = to_the_end(client, admin, case)
    world.instead("unsuspend", reply(403, {}))
    half = act(client, admin, done["id"], "rollback")
    assert [a["rollback"] for a in half["actions"]] == ["done", "failed"]
    assert (half["status"], half["can_roll_back"]) == ("done", True)
    assert (user["accountEnabled"], okta["status"]) == (True, "SUSPENDED")
    assert any("undone in part: 1 step; 1 step could not be" in text
               for text in activity(client, admin, case))  # fmt: skip
    whole = act(client, admin, done["id"], "rollback")
    assert (whole["status"], whole["can_roll_back"]) == ("rolled_back", False)


# An unclear no ------------------------------------------------------------------------------------
@pytest.mark.parametrize("status", [408, 425, 499, 418])
@pytest.mark.parametrize("arrived", [True, False])
def test_rsp_10_an_unclear_no_to_a_change_is_not_taken_for_a_no(
    make: Any, world: World, status: int, arrived: bool
) -> None:
    user = world.user()
    app, client, admin = make("entra")

    def unclear() -> Any:
        if arrived:
            user["accountEnabled"] = False
        return reply(status, {})

    world.instead("PATCH", unclear)
    done = to_the_end(client, admin, incident(app, ada_events()))
    assert statuses(done) == ["done" if arrived else "timed_out"]
    assert len(world.changes) == 1
    assert len(audited(app, "playbook.action_not_known")) == (0 if arrived else 1)


def test_rsp_10_an_unclear_answer_of_aws_is_not_taken_for_a_no(make: Any, world: World) -> None:
    world.iam_user()
    app, client, admin = make("aws", steps=step("rotate_key", "keys"))
    world.instead("UpdateAccessKey", reply(202))
    done = to_the_end(client, admin, incident(app, aws_events()))
    assert statuses(done) == ["timed_out"]
    assert world.aws["svc-sync"]["keys"][KEY] == "Active"
