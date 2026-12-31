"""RSP-10: Entra ID, Okta and AWS find exactly the one that is meant, and do what they say."""

from collections.abc import Callable
from typing import Any

import pytest

from live_helpers import (
    ADA,
    ADA_OKTA,
    APP,
    APP_ID,
    ARN,
    CLIENT,
    CREDENTIALS,
    DENY,
    KEY,
    LOGIN,
    OWN_ARN,
    OWNER_OKTA,
    SECRETS,
    SETTINGS,
    World,
    aws_error,
    reply,
)
from trustgrid.response.live import aws
from trustgrid.response.live.errors import BusyError, LiveError
from trustgrid.response.live.http import Line
from trustgrid.response.live.side import SYSTEMS
from trustgrid.response.live.systems import System
from trustgrid.response.simulated import ADAPTERS


@pytest.fixture
def world() -> World:
    return World()


def to(world: World, kind: str, *, read_only: bool = False) -> System:
    system = SYSTEMS[kind]
    line = Line(
        world.send, system.title, system.hosts(SETTINGS[kind]), 30,
        allowed=lambda: None, read_only=read_only, wait=lambda _s: None,
    )  # fmt: skip
    return system(SETTINGS[kind], CREDENTIALS[kind], line)


def find(system: System, action: str, *names: str) -> list[Any]:
    return system.find(system.actions[action], names)


def test_rsp_10_each_real_action_is_one_that_playbooks_have_on_the_same_kind_of_thing() -> None:
    simulated = {a.action: a.target_kind for a in ADAPTERS}
    for system in SYSTEMS.values():
        for name, action in system.actions.items():
            assert (action.action, action.kind) == (name, simulated[name])


# Matching ---------------------------------------------------------------------------------------
def test_rsp_10_entra_matches_the_id_or_the_whole_login_only(world: World) -> None:
    world.user()
    entra = to(world, "entra", read_only=True)
    for name in (ADA, LOGIN, LOGIN.upper()):
        assert [r.id for r in find(entra, "disable_account", name)] == [ADA]
    for name in ("ada", "CORP\\ada", "Ada King", "", "../users", f"{LOGIN}/x", "a' or 'a@b"):
        assert find(entra, "disable_account", name) == []
    # both name the same one: that is one
    assert len(find(entra, "disable_account", ADA, LOGIN)) == 1


def test_rsp_10_entra_two_names_that_are_two_accounts_are_two(world: World) -> None:
    world.user()
    world.user("bob@corp.example", "aaaaaaaa-0000-4000-8000-000000000009")
    assert len(find(to(world, "entra"), "disable_account", ADA, "bob@corp.example")) == 2


def test_rsp_10_an_answer_about_somebody_else_is_not_taken(world: World) -> None:
    other = {**world.user(), "userPrincipalName": "eve@corp.example"}
    world.instead("GET /users", reply(200, other))
    assert find(to(world, "entra"), "disable_account", LOGIN) == []


def test_rsp_10_okta_takes_a_short_name_but_we_do_not(world: World) -> None:
    world.okta_user()
    okta = to(world, "okta", read_only=True)
    assert find(okta, "disable_account", "ada") == []  # Okta itself answers with Ada
    assert any("ada" in c.what for c in world.calls)
    for name in (ADA_OKTA, LOGIN):
        assert [r.id for r in find(okta, "disable_account", name)] == [ADA_OKTA]
    world.calls.clear()
    assert find(okta, "disable_account", "me", "ME", "a/b") == []
    assert not world.calls


def test_rsp_10_aws_takes_only_an_arn_of_this_account(world: World) -> None:
    world.iam_user()
    iam = to(world, "aws", read_only=True)
    assert [r.login for r in find(iam, "disable_account", ARN)] == ["svc-sync"]
    for name in (
        "svc-sync",
        ARN.replace("123456789012", "999999999999"),
        "arn:aws:sts::123456789012:assumed-role/Admin/svc-sync",
        "arn:aws:iam::123456789012:root",
        "arn:aws:iam::123456789012:role/svc-sync",
        "arn:aws:iam::123456789012:user/another/path/svc-sync",
        ARN + "&Action=DeleteUser",
    ):
        assert find(iam, "disable_account", name) == [], name


def test_rsp_10_aws_key_of_another_account_than_the_one_entered_is_refused(world: World) -> None:
    world.account = "999999999999"
    with pytest.raises(LiveError, match="another AWS account"):
        to(world, "aws").check()


def test_rsp_10_aws_a_user_made_again_under_the_same_name_is_another_one(world: World) -> None:
    world.iam_user()
    iam = to(world, "aws")
    real = find(iam, "disable_account", ARN)[0]
    world.iam_user(id="AIDANEW0001")
    assert iam.read(iam.actions["disable_account"], real.id, real.login) is None


def test_rsp_10_each_system_gives_every_name_it_has(world: World) -> None:
    world.user(
        otherMails=["bg@home.example"],
        proxyAddresses=["SMTP:a@corp.example", "smtp:b@corp.example"],
        employeeId="E-7", onPremisesSamAccountName="aking",
    )  # fmt: skip
    world.okta_user(secondEmail="second@home.example")
    world.iam_user()
    names = find(to(world, "entra"), "disable_account", LOGIN)[0].names
    assert {LOGIN, "bg@home.example", "b@corp.example", "E-7", "aking", "Ada King"} <= set(names)
    names = find(to(world, "okta"), "disable_account", LOGIN)[0].names
    assert {LOGIN, "second@home.example", "Ada King"} <= set(names)
    assert {ARN, "svc-sync"} <= set(find(to(world, "aws"), "rotate_key", KEY)[0].names)


# What must not be done --------------------------------------------------------------------------
def test_rsp_10_what_trustgrid_itself_uses_is_refused(world: World) -> None:
    world.app(app_id=CLIENT)
    world.okta_user("tg@corp.example", OWNER_OKTA)
    world.iam_user("trustgrid", keys={"AKIAEXAMPLE000000003": "Active"})
    assert "TRUSTGRID itself" in find(to(world, "entra"), "revoke_oauth_grants", CLIENT)[0].refuse
    assert "API token" in find(to(world, "okta"), "disable_account", OWNER_OKTA)[0].refuse
    iam = to(world, "aws")
    assert "TRUSTGRID itself" in find(iam, "disable_account", OWN_ARN)[0].refuse
    assert "TRUSTGRID itself" in find(iam, "rotate_key", "AKIAEXAMPLE000000003")[0].refuse


def test_rsp_10_synced_accounts_and_apps_of_microsoft_are_refused(world: World) -> None:
    world.user(onPremisesSyncEnabled=True)
    world.app(appOwnerOrganizationId="f8cdef31-a31e-4b4a-93e4-5f571e91255a")
    entra = to(world, "entra")
    assert "on-premises" in find(entra, "disable_account", LOGIN)[0].refuse
    assert find(entra, "revoke_sessions", LOGIN)[0].refuse is None
    assert "Microsoft 365" in find(entra, "revoke_oauth_grants", APP_ID)[0].refuse


@pytest.mark.parametrize(
    ("action", "status", "refused"),
    [
        ("disable_account", "ACTIVE", False), ("disable_account", "LOCKED_OUT", True),
        ("disable_account", "DEPROVISIONED", False),  # it is so already
        ("enable_account", "SUSPENDED", False), ("enable_account", "DEPROVISIONED", True),
        ("reset_password", "STAGED", True), ("reset_mfa", "ACTIVE", False),
    ],
)  # fmt: skip
def test_rsp_10_okta_allows_only_some_steps(
    world: World, action: str, status: str, refused: bool
) -> None:
    world.okta_user(status=status)
    assert (find(to(world, "okta"), action, LOGIN)[0].refuse is not None) is refused


# Doing and undoing ------------------------------------------------------------------------------

CHANGES: list[tuple[str, str, str, Callable[[World], Any], str, str | None]] = [
    ("entra", "disable_account", LOGIN, lambda w: w.user(), f"PATCH /users/{ADA}", "same"),
    ("entra", "enable_account", LOGIN, lambda w: w.user(accountEnabled=False),
     f"PATCH /users/{ADA}", "same"),
    ("entra", "revoke_sessions", LOGIN, lambda w: w.user(),
     f"POST /users/{ADA}/revokeSignInSessions", None),
    ("entra", "reset_password", LOGIN, lambda w: w.user(), f"PATCH /users/{ADA}", None),
    ("entra", "revoke_oauth_grants", APP_ID, lambda w: w.app(),
     f"PATCH /servicePrincipals/{APP}", "same"),
    ("okta", "disable_account", LOGIN, lambda w: w.okta_user(),
     f"POST /{ADA_OKTA}/lifecycle/suspend", f"POST /{ADA_OKTA}/lifecycle/unsuspend"),
    ("okta", "enable_account", LOGIN, lambda w: w.okta_user(status="SUSPENDED"),
     f"POST /{ADA_OKTA}/lifecycle/unsuspend", f"POST /{ADA_OKTA}/lifecycle/suspend"),
    ("okta", "revoke_sessions", LOGIN, lambda w: w.okta_user(), f"DELETE /{ADA_OKTA}/sessions",
     None),
    ("okta", "reset_password", LOGIN, lambda w: w.okta_user(),
     f"POST /{ADA_OKTA}/lifecycle/expire_password", None),
    ("okta", "reset_mfa", LOGIN, lambda w: w.okta_user(),
     f"POST /{ADA_OKTA}/lifecycle/reset_factors", None),
    ("aws", "disable_account", ARN, lambda w: w.iam_user(), "AttachUserPolicy",
     "DetachUserPolicy"),
    ("aws", "enable_account", ARN, lambda w: w.iam_user(policies=[DENY]), "DetachUserPolicy",
     "AttachUserPolicy"),
    ("aws", "reset_password", ARN, lambda w: w.iam_user(password=False), "UpdateLoginProfile",
     None),
    ("aws", "rotate_key", KEY, lambda w: w.iam_user(), "UpdateAccessKey", "same"),
]  # fmt: skip


def test_rsp_10_every_action_is_tried_below() -> None:
    every = {(kind, action) for kind, s in SYSTEMS.items() for action in s.actions}
    assert every == {(c[0], c[1]) for c in CHANGES}


@pytest.mark.parametrize("change", CHANGES, ids=lambda c: f"{c[0]}-{c[1]}")
def test_rsp_10_one_request_does_it_and_one_undoes_it(
    world: World, change: tuple[str, str, str, Callable[[World], Any], str, str | None]
) -> None:
    kind, name, target, make, does, undoes = change
    make(world)
    system = to(world, kind)
    action = system.actions[name]
    [real] = system.find(action, [target])
    assert real.refuse is None
    assert not action.is_so(real.state)
    system.do(action, real)
    assert world.changes == [does]
    now = system.read(action, real.id, real.login)
    assert now is not None
    if "not known" not in now.state.values():
        assert action.is_so(now.state)
    if undoes is None:
        assert not action.reversible
        with pytest.raises(LiveError):
            system.do(action, real, undo=True)
        assert len(world.changes) == 1
        return
    system.do(action, now, undo=True)
    assert world.changes[1:] == [does if undoes == "same" else undoes]
    back = system.read(action, real.id, real.login)
    assert back is not None
    assert back.state == real.state


# Trouble ----------------------------------------------------------------------------------------
def test_rsp_10_permission_refused_says_what_is_needed(world: World) -> None:
    world.user()
    world.iam_user()
    entra, iam = to(world, "entra"), to(world, "aws")
    [user] = find(entra, "disable_account", LOGIN)
    world.instead("PATCH", reply(403, {"error": {"message": "made-up detail"}}))
    with pytest.raises(LiveError, match=r"User\.EnableDisableAccount\.All") as found:
        entra.do(entra.actions["disable_account"], user)
    assert "made-up detail" not in str(found.value)
    [user] = find(iam, "disable_account", ARN)
    world.instead("AttachUserPolicy", aws_error(403, "AccessDenied"))
    with pytest.raises(LiveError, match="iam:AttachUserPolicy"):
        iam.do(iam.actions["disable_account"], user)


def test_rsp_10_aws_says_slow_down_with_a_400(world: World) -> None:
    world.iam_user()
    world.instead("GetUser", aws_error(400, "Throttling"), 2)
    assert len(find(to(world, "aws"), "disable_account", ARN)) == 1
    world.instead("GetUser", aws_error(400, "Throttling"), 3)
    with pytest.raises(BusyError):
        find(to(world, "aws"), "disable_account", ARN)


@pytest.mark.parametrize(
    "body",
    [
        b"", b"\xff\xfe", b"<a", b"{}",
        b'<!DOCTYPE a [<!ENTITY b "bbbb">]><a>&b;</a>',
        b'<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><a>&b;</a>',
    ],
)  # fmt: skip
def test_rsp_10_hostile_xml_is_not_read(world: World, body: bytes) -> None:
    assert aws._parse(body) is None
    world.instead("GetCallerIdentity", reply(200, body))
    with pytest.raises(LiveError, match="could not be read"):
        to(world, "aws").check()


@pytest.mark.parametrize("body", [b"", b"[]", b"[" * 100_000, b"null", b'{"id": 5}'])
@pytest.mark.parametrize("kind", ["entra", "okta"])
def test_rsp_10_an_answer_that_makes_no_sense_is_an_error(
    world: World, kind: str, body: bytes
) -> None:
    world.instead("GET", reply(200, body))
    with pytest.raises(LiveError):
        find(to(world, kind), "disable_account", LOGIN)


def test_rsp_10_a_system_never_shows_its_credential(world: World) -> None:
    for kind in SYSTEMS:
        text = repr(to(world, kind)) + repr(SYSTEMS[kind].spec)
        assert not any(secret in text for secret in SECRETS)
