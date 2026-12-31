"""RSP-10: connecting real systems. Off by default, one of each kind, and a credential that never
comes back out. Every system here is a stand-in."""

import logging
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from access_helpers import audited
from helpers import make_app
from incident_helpers import API, NOW, sign_in
from live_helpers import CREDENTIALS, ON, SECRETS, SETTINGS, World, body_of, connect, reply
from trustgrid.auth.secret_box import box_from_settings
from trustgrid.db.models import AuditRecord, LiveConnectionRecord, OrganizationRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.guided import ORGANIZATION_ID as GUIDED_DEMO
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

URL = f"{API}/live-connections"
Setup = tuple[FastAPI, TestClient, dict[str, str], World]


@pytest.fixture
def setup() -> Any:
    app = make_app(**ON)
    world = World(only_reads=True)
    runtime_of(app).live.send = world.send
    with TestClient(app, raise_server_exceptions=False) as client:
        yield app, client, sign_in(client, app, Role.ADMIN), world


def rows(app: FastAPI) -> list[LiveConnectionRecord]:
    with session_scope(app.state.session_factory) as session:
        return list(session.scalars(select(LiveConnectionRecord)))


# Off by default ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("settings", "missing"),
    [
        ({}, ("TRUSTGRID_ENABLE_LIVE_ACTIONS", "TRUSTGRID_ALLOW_EXTERNAL_CALLS")),
        ({"allow_external_calls": True}, ("TRUSTGRID_ENABLE_LIVE_ACTIONS",)),
        ({"enable_live_actions": True}, ("TRUSTGRID_ALLOW_EXTERNAL_CALLS",)),
    ],
)
def test_rsp_10_nothing_can_be_connected_until_both_are_switched_on(
    settings: dict[str, bool], missing: tuple[str, ...]
) -> None:
    app = make_app(**settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        found = client.get(URL, headers=admin).json()
        assert (found["items"], found["allowed"]) == ([], False)
        answer = client.post(URL, json=body_of("okta"), headers=admin)
        assert answer.status_code == 409
        for text in (found["how_to_enable"], answer.json()["message"]):
            assert [name for name in missing if name in text] == list(missing)
            assert "stand-ins" in text  # never tried on a real tenant, and it says so
        assert text.count("=true") == len(missing)
        assert not rows(app)


def test_rsp_10_real_data_mode_never_acts(tmp_path: Path) -> None:
    app = make_app(**ON)
    app.state.settings.real_data_mode = True  # a start with both is refused; this is belt and
    with TestClient(app, raise_server_exceptions=False) as client:  # braces
        admin = sign_in(client, app, Role.ADMIN)
        found = client.get(URL, headers=admin).json()
        assert found["allowed"] is False
        assert "real-data mode" in found["how_to_enable"]
        assert client.post(URL, json=body_of("okta"), headers=admin).status_code == 409


# Adding, checking, switching on -----------------------------------------------------------------
@pytest.mark.parametrize("kind", ["entra", "okta", "aws"])
def test_rsp_10_a_connection_is_added_checked_and_switched_on(setup: Setup, kind: str) -> None:
    app, client, admin, world = setup
    made = client.post(URL, json=body_of(kind), headers=admin)
    assert made.status_code == 201, made.text
    found = made.json()
    assert (found["enabled"], found["checked_at"], found["settings"]) == (
        False, None, SETTINGS[kind],
    )  # fmt: skip
    assert "stand-ins" in found["problem"]
    assert not world.calls  # adding asks nobody

    one = f"{URL}/{found['id']}"
    refused = client.patch(one, json={"enabled": True}, headers=admin)
    assert refused.status_code == 409
    assert "Check this connection first" in refused.json()["message"]

    checked = client.post(f"{one}/check", headers=admin).json()
    assert (checked["problem"], checked["enabled"]) == (None, False)
    assert checked["checked_at"] is not None
    assert len(world.calls) == 1
    assert client.patch(one, json={"enabled": True}, headers=admin).json()["enabled"] is True
    listed = client.get(URL, headers=admin).json()
    assert (listed["allowed"], listed["how_to_enable"]) == (True, None)
    assert [c["enabled"] for c in listed["items"]] == [True]


def test_rsp_10_a_check_that_fails_keeps_it_as_it_is_and_says_why(setup: Setup) -> None:
    app, client, admin, world = setup
    one = f"{URL}/{connect(client, admin, 'okta')['okta']}"
    good = client.get(URL, headers=admin).json()["items"][0]["checked_at"]
    world.instead("GET /me", reply(401, {"errorCode": "E0000011"}))
    checked = client.post(f"{one}/check", headers=admin)
    assert checked.status_code == 200
    assert "refused the credential" in checked.json()["problem"]
    assert checked.json()["enabled"] is True  # it stays on, and its runs fail
    assert checked.json()["checked_at"] == good  # the last one that worked

    # Off always works. On again needs a check that worked.
    assert client.patch(one, json={"enabled": False}, headers=admin).status_code == 200
    assert client.patch(one, json={"enabled": True}, headers=admin).status_code == 409
    client.post(f"{one}/check", headers=admin)
    assert client.patch(one, json={"enabled": True}, headers=admin).status_code == 200


def test_rsp_10_off_and_away_work_whatever_is_switched_off(setup: Setup) -> None:
    app, client, admin, world = setup
    one = f"{URL}/{connect(client, admin, 'okta')['okta']}"
    app.state.settings.enable_live_actions = False
    world.calls.clear()
    assert client.post(f"{one}/check", headers=admin).status_code == 409
    assert not world.calls
    assert client.patch(one, json={"enabled": False}, headers=admin).status_code == 200
    assert client.patch(one, json={"enabled": True}, headers=admin).status_code == 409
    assert client.delete(one, headers=admin).status_code == 204
    assert not rows(app)


def test_rsp_10_one_of_each_kind(setup: Setup) -> None:
    app, client, admin, _ = setup
    connect(client, admin, "okta", "aws")
    again = client.post(URL, json=body_of("okta"), headers=admin)
    assert again.status_code == 409
    assert "connected already" in again.json()["message"]
    assert len(rows(app)) == 2


# What is typed ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("kind", "part", "key", "value"),
    [
        ("okta", "settings", "domain", "corp-test.okta.com.evil.example"),
        ("okta", "settings", "domain", "evil.example"),
        ("okta", "settings", "domain", "https://corp-test.okta.com"),
        ("okta", "settings", "domain", "corp-test.okta.com/x"),
        ("okta", "settings", "domain", "a.b.okta.com"),
        ("okta", "settings", "domain", "me@corp-test.okta.com"),
        ("okta", "settings", "domain", "corp-test.okta.org"),
        ("okta", "credential", "token", "made-up credential\r\nX-Evil: 1"),
        ("entra", "settings", "tenant", "common"),
        ("entra", "settings", "tenant", "../x.example"),
        ("entra", "settings", "client_id", "not-a-guid"),
        ("entra", "credential", "client_secret", ""),
        ("aws", "settings", "account", "12345"),
        ("aws", "settings", "account", "１２３４５６７８９０１２"),  # noqa: RUF001 - wide digits
        ("aws", "credential", "access_key_id", "ASIAEXAMPLE000000004"),
        ("aws", "credential", "secret_access_key", None),  # left out
    ],
)
def test_rsp_10_a_wrong_value_names_the_key_and_never_the_value(
    setup: Setup, kind: str, part: str, key: str, value: str | None
) -> None:
    app, client, admin, _ = setup
    body = body_of(kind)
    body[part] = {k: v for k, v in body[part].items() if k != key}
    if value is not None:
        body[part][key] = value
    answer = client.post(URL, json=body, headers=admin)
    assert answer.status_code == 422, answer.text
    assert key in answer.json()["message"]
    if value:
        assert value not in answer.text
    assert not rows(app)


def test_rsp_10_an_unknown_key_is_refused_and_a_credential_in_its_place_not_repeated(
    setup: Setup,
) -> None:
    _, client, admin, _ = setup
    body = body_of("okta")
    body["credential"] = {**body["credential"], "secret": "x"}
    answer = client.post(URL, json=body, headers=admin)
    assert answer.status_code == 422
    assert "secret" not in answer.text  # not even a harmless one: it says which there are
    assert "It has: " in answer.json()["message"]
    pasted = CREDENTIALS["aws"]["secret_access_key"]
    body["credential"] = {pasted: "x"}
    answer = client.post(URL, json=body, headers=admin)
    assert (answer.status_code, pasted in answer.text) == (422, False)
    body = body_of("okta", name="   ")
    assert client.post(URL, json=body, headers=admin).status_code == 422


# The credential ---------------------------------------------------------------------------------
def test_rsp_10_a_credential_is_sealed_and_never_comes_out(
    setup: Setup, capfd: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    app, client, admin, world = setup
    said = ""
    with caplog.at_level(logging.DEBUG):
        for kind in ("entra", "okta", "aws"):
            made = client.post(URL, json=body_of(kind), headers=admin)
            one = f"{URL}/{made.json()['id']}"
            said += made.text + client.post(f"{one}/check", headers=admin).text
            world.instead("", reply(500))  # trouble must not tell it either
            world.instead("", RuntimeError(str(SECRETS)))
            said += client.post(f"{one}/check", headers=admin).text
            said += client.post(URL, json=body_of(kind), headers=admin).text
            said += client.patch(one, json={"enabled": True}, headers=admin).text
        said += client.get(URL, headers=admin).text
    out = capfd.readouterr()
    with session_scope(app.state.session_factory) as session:
        log = [
            f"{r.action} {r.before} {r.after} {r.target_id}"
            for r in session.scalars(select(AuditRecord))
        ]
    everything = said + caplog.text + out.out + out.err + "\n".join(log)
    box = box_from_settings(app.state.settings)
    for row in rows(app):
        assert all(value not in row.credential_sealed for value in CREDENTIALS[row.kind].values())
        assert row.credential_sealed not in everything
        opened = box.open(row.credential_sealed) or ""
        assert all(value in opened for value in CREDENTIALS[row.kind].values())
    assert not [secret for secret in SECRETS if secret in everything]


def test_rsp_10_a_credential_sealed_with_another_key_says_so(setup: Setup) -> None:
    app, client, admin, _ = setup
    made = connect(client, admin, "okta", on=False)["okta"]
    with session_scope(app.state.session_factory) as session:
        session.scalars(select(LiveConnectionRecord)).one().credential_sealed = "changed"
    checked = client.post(f"{URL}/{made}/check", headers=admin)
    assert "can no longer be read" in checked.json()["problem"]


# Who --------------------------------------------------------------------------------------------
def test_rsp_10_every_role_on_every_route(setup: Setup) -> None:
    app, client, admin, _ = setup
    read = {Role.ADMIN, Role.ANALYST, Role.VIEWER, Role.AUDITOR, Role.ENTERPRISE}
    routes: tuple[tuple[str, str, set[Role], int, Any], ...] = (
        ("GET", "", read, 200, None),
        ("POST", "", {Role.ADMIN}, 422, {**body_of("okta"), "settings": {}}),
        ("PATCH", "/none", {Role.ADMIN}, 404, {"enabled": True}),
        ("POST", "/none/check", {Role.ADMIN}, 404, None),
        ("DELETE", "/none", {Role.ADMIN}, 404, None),
    )
    for role in Role:
        mine = DEFAULT if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
        headers = sign_in(client, app, role, mine, f"r-{role.value}@example.com")
        for method, path, allowed, status, body in routes:
            answer = client.request(method, URL + path, json=body, headers=headers)
            assert answer.status_code == (status if role in allowed else 403), (role, method, path)
    for method, path, _allowed, _status, body in routes:
        assert client.request(method, URL + path, json=body).status_code == 401


def test_rsp_10_one_organization_never_sees_the_connection_of_another(setup: Setup) -> None:
    app, client, admin, world = setup
    with session_scope(app.state.session_factory) as session:
        other = OrganizationRepository(session).add(Organization(name="Other")).id
    # With two of them, whose it is has to be said.
    unsaid = client.post(URL, json=body_of("okta"), headers=admin)
    assert (unsaid.status_code, "X-Organization" in unsaid.text) == (422, True)
    ours, theirs = {**admin, "X-Organization": DEFAULT}, {**admin, "X-Organization": other}
    made = connect(client, ours, "okta")["okta"]
    reader = sign_in(client, app, Role.ENTERPRISE, other)
    for headers in (reader, theirs):
        assert client.get(URL, headers=headers).json()["items"] == []
    assert client.patch(f"{URL}/{made}", json={"enabled": False}, headers=theirs).status_code == 404
    world.calls.clear()
    assert client.post(f"{URL}/{made}/check", headers=theirs).status_code == 404
    assert client.delete(f"{URL}/{made}", headers=theirs).status_code == 404
    assert not world.calls
    connect(client, theirs, "okta")  # one of each kind, in each organization
    assert [c["organization_id"] for c in client.get(URL, headers=reader).json()["items"]] == [
        other
    ]
    assert len(client.get(URL, headers=admin).json()["items"]) == 2


@pytest.mark.parametrize("where", ["credential", "settings"])
@pytest.mark.parametrize("secret", ["supersecretvalue", "Super-Secret-1"])
@pytest.mark.parametrize("value", ["x", 123, None])
def test_rsp_10_l1_what_stands_in_the_place_of_a_name_is_not_repeated(
    setup: Setup, where: str, secret: str, value: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Somebody who mixes up the two sides has typed the credential there."""
    _app, client, admin, _world = setup
    body = body_of("entra")
    body[where] = {**body[where], secret: value}
    answer = client.post(URL, json=body, headers=admin)
    assert answer.status_code == 422
    assert secret not in answer.text
    assert where.removesuffix("s") in answer.text
    assert secret not in capsys.readouterr().out


def test_rsp_10_l2_l3_who_sees_what_of_a_connection(setup: Setup) -> None:
    app, client, admin, _world = setup
    connect(client, admin, "entra")
    for role, mine, sees, by in (
        (Role.ADMIN, None, True, "admin@example.com"),
        (Role.ANALYST, None, True, "admin@example.com"),
        (Role.AUDITOR, None, True, "admin@example.com"),
        (Role.VIEWER, None, False, "admin@example.com"),
        (Role.ENTERPRISE, DEFAULT, True, "Platform team"),
    ):
        headers = sign_in(client, app, role, mine, f"w-{role.value}@example.com")
        [seen] = client.get(URL, headers=headers).json()["items"]
        assert seen["settings"] == (SETTINGS["entra"] if sees else {}), role
        assert seen["created_by"] == by, role


def organizations(app: FastAPI, *ids: str) -> None:
    """These and no others."""
    with session_scope(app.state.session_factory) as session:
        session.execute(delete(OrganizationRecord))
        for one in ids:
            session.add(
                OrganizationRecord(id=one, name=one, active=True,
                                   created_at=NOW, updated_at=NOW)
            )  # fmt: skip


def test_rsp_10_the_guided_demo_is_not_a_second_organization(setup: Setup) -> None:
    app, client, admin, _world = setup
    only = "11111111-0000-4000-8000-000000000001"  # not the default one: nothing may guess that
    organizations(app, GUIDED_DEMO, only, "11111111-0000-4000-8000-000000000002")
    assert client.post(URL, json=body_of("aws"), headers=admin).status_code == 422
    organizations(app, GUIDED_DEMO, only)
    made = client.post(URL, json=body_of("okta"), headers=admin)
    assert made.status_code == 201, made.text
    assert made.json()["organization_id"] == only


def test_rsp_10_nothing_real_is_ever_connected_to_the_guided_demo(setup: Setup) -> None:
    app, client, admin, world = setup
    organizations(app, GUIDED_DEMO, DEFAULT)
    named = {**admin, "X-Organization": GUIDED_DEMO}
    refused = client.post(URL, json=body_of("okta"), headers=named)
    assert (refused.status_code, "guided demo" in refused.json()["message"]) == (409, True)
    organizations(app, GUIDED_DEMO)
    for headers in (admin, named):
        refused = client.post(URL, json=body_of("okta"), headers=headers)
        assert (refused.status_code, "guided demo" in refused.json()["message"]) == (409, True)
        assert not any(secret in refused.text for secret in SECRETS)
    assert not rows(app)
    assert not world.calls


def test_rsp_10_each_change_is_in_the_audit_log(setup: Setup) -> None:
    app, client, admin, world = setup
    made = connect(client, admin, "okta")["okta"]
    one = f"{URL}/{made}"
    client.patch(one, json={"enabled": True}, headers=admin)  # it is: nothing changes
    client.delete(one, headers=admin)
    for action, times in (("created", 1), ("checked", 1), ("updated", 1), ("deleted", 1)):
        found = audited(app, f"live_connection.{action}")
        assert len(found) == times, action
        assert (found[0].target_id, found[0].organization_id) == (made, DEFAULT)
        assert found[0].actor_email == "admin@example.com"
    assert (audited(app, "live_connection.deleted")[0].after or {}) == {
        "runs_that_need_it_for_undo": 0
    }
