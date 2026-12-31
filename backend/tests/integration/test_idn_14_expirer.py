"""IDN-14: access ends by itself, whatever happened to the account and its roles meanwhile."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, select

from access_helpers import (
    ELEVATIONS,
    ROLE,
    SOON,
    account,
    asked,
    audited,
    elevation,
    granted,
    grants,
)
from exposure_helpers import Headers, ok, two_organizations, upload
from helpers import make_app
from incident_helpers import sign_in
from trustgrid.db.elevation_repository import ElevationRepository
from trustgrid.db.models import ElevationRecord, IdentityRecord
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.elevation.expirer import expire_elevations
from trustgrid.elevation.service import ElevationService
from trustgrid.schemas.user import Role

World = tuple[FastAPI, TestClient, Headers, Headers]


@pytest.fixture
def world() -> Iterator[World]:
    app = make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        yield app, client, sign_in(client, app), sign_in(client, app, Role.ADMIN)


def expire(app: FastAPI, after: timedelta = SOON) -> int:
    with app.state.session_factory() as session:
        return expire_elevations(session, datetime.now(UTC) + after)


def test_idn_14_t03_auto_expiry_revokes_the_role_and_is_audited(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app, roles=[("Reader", "", None)])
    made = granted(client, staff, admin, ann)

    assert expire(app, timedelta(minutes=59)) == 0  # not yet
    assert len(grants(app, ann)) == 2
    assert expire(app) == 1
    assert [g.role for g in grants(app, ann)] == ["Reader"]
    ended = elevation(app, made["id"])
    assert (ended.status, ended.decided_by) == ("expired", "admin@example.com")
    assert ended.ended_at is not None
    (entry,) = audited(app, "elevation.expired")
    assert (entry.actor_id, entry.actor_email, entry.actor_role) == (None, None, "system")
    assert entry.target_id == made["id"]
    assert entry.before == {"status": "active"}
    assert entry.after is not None
    assert entry.after["role_removed"] is True


def test_idn_14_expiring_again_does_nothing(world: World) -> None:
    app, client, staff, admin = world
    granted(client, staff, admin, account(app))
    assert [expire(app), expire(app), expire(app)] == [1, 0, 0]
    assert len(audited(app, "elevation.expired")) == 1


def test_idn_14_the_moment_itself_is_past(world: World) -> None:
    app, client, staff, admin = world
    made = granted(client, staff, admin, account(app))
    ends = datetime.fromisoformat(made["expires_at"])
    with app.state.session_factory() as session:
        assert expire_elevations(session, ends - timedelta(microseconds=1)) == 0
        assert expire_elevations(session, ends) == 1


def test_idn_14_it_catches_up_after_the_server_was_off(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    for n in range(3):
        granted(client, staff, admin, ann, scope=f"s{n}", duration_minutes=15 + n)
    waiting = asked(client, staff, ann, scope="later")
    assert expire(app, timedelta(days=90)) == 3
    assert grants(app) == []
    assert elevation(app, waiting["id"]).status == "pending"  # nobody gave it, so nothing to end


def test_idn_14_a_role_import_during_the_access_does_not_make_it_last(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    granted(client, staff, admin, ann)
    for expiry in ("", "2030-01-01T00:00:00Z"):
        content = (
            f"source,external_id,role,scope,expires_at\nentra,ann@corp.example,{ROLE},*,{expiry}\n"
        )
        ok(upload(client, staff, "roles", content), 202)
        (grant,) = grants(app, ann)
        assert (grant.expires_at is None) is (expiry == "")  # the import did rewrite it
    assert expire(app) == 1
    assert grants(app) == []


def test_idn_14_an_identity_import_during_the_access_changes_nothing(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    granted(client, staff, admin, ann)
    content = "source,external_id,name,enabled\nentra,ann@corp.example,Ann Lee-Smith,false\n"
    ok(upload(client, staff, "identities", content), 202)
    assert len(grants(app, ann)) == 1
    assert expire(app) == 1
    assert grants(app) == []


@pytest.mark.parametrize("early", [True, False])
def test_idn_14_a_deleted_account_leaves_no_access_to_the_one_that_replaces_it(
    world: World, early: bool
) -> None:
    app, client, staff, admin = world
    ann = account(app)
    made = granted(client, staff, admin, ann)
    waiting = asked(client, staff, ann, scope="prod")
    with session_scope(app.state.session_factory) as session:
        session.execute(delete(IdentityRecord).where(IdentityRecord.id == ann))
    again = account(app)  # the same login, imported again
    assert grants(app) == []
    page = ok(client.get(ELEVATIONS, headers=staff))
    assert page["by_status"] == {"pending": 1, "revoked": 1}  # not shown as active
    refused = client.post(f"{ELEVATIONS}/{waiting['id']}/approve", headers=admin)
    assert refused.status_code == 409
    assert "no longer exists" in refused.json()["message"]
    assert expire(app, timedelta(0) if early else SOON) == 1
    assert expire(app) == 0
    assert elevation(app, made["id"]).status == ("revoked" if early else "expired")
    assert grants(app, again) == []
    entry = audited(app, "elevation.revoked" if early else "elevation.expired")[0]
    assert entry.actor_role == "system"
    assert entry.after is not None
    assert entry.after["role_removed"] is False


def test_idn_14_a_standing_role_imported_for_the_new_account_is_not_removed(world: World) -> None:
    app, client, staff, admin = world
    ann = account(app)
    granted(client, staff, admin, ann)
    with session_scope(app.state.session_factory) as session:
        session.execute(delete(IdentityRecord).where(IdentityRecord.id == ann))
    again = account(app, roles=[(ROLE, "*", None)])
    assert expire(app) == 1
    assert [g.role for g in grants(app, again)] == [ROLE]


def test_idn_14_every_organization_is_looked_after_but_a_scoped_session_sees_its_own() -> None:
    app = make_app()
    client = TestClient(app)
    _, a, b = two_organizations(client, app)
    other = sign_in(client, app, Role.ADMIN, email="other@example.com")
    for org in (a, b):
        ann = account(app, organization=org["X-Organization"])
        granted(client, org, other, ann)
    with app.state.session_factory() as session:
        scope_session(session, a["X-Organization"])
        assert expire_elevations(session, datetime.now(UTC) + SOON) == 1
    assert expire(app) == 1
    assert {e.organization_id for e in audited(app, "elevation.expired")} == {
        a["X-Organization"], b["X-Organization"],
    }  # fmt: skip


def test_idn_14_when_nothing_is_over_nothing_is_written(world: World) -> None:
    app, client, staff, admin = world
    granted(client, staff, admin, account(app))
    statements: list[str] = []

    def note(_c: object, _cursor: object, statement: str, *_rest: object) -> None:
        statements.append(statement)

    event.listen(app.state.engine, "before_cursor_execute", note)
    assert expire(app, timedelta(0)) == 0
    assert [s.split()[0] for s in statements] == ["SELECT"]


@pytest.mark.parametrize("synthetic", [True, False])
def test_idn_14_a_purge_takes_the_requests_about_its_accounts(
    world: World, synthetic: bool
) -> None:
    app, client, staff, admin = world
    ann = account(app, synthetic=synthetic)
    ben = account(app, "ben@corp.example", synthetic=not synthetic)
    granted(client, staff, admin, ann)
    kept = asked(client, staff, ben)
    with session_scope(app.state.session_factory) as session:
        ElevationRepository(session).purge(
            synthetic=synthetic, source=None if synthetic else "entra"
        )
        left = list(session.scalars(select(ElevationRecord.id)))
    assert left == [kept["id"]]


@pytest.mark.parametrize("how", ["expired", "revoked"])
@pytest.mark.parametrize(("role", "scope"), [(ROLE, ""), (ROLE.lower(), "*"), (ROLE.upper(), "")])
def test_idn_14_the_same_role_imported_during_the_access_goes_with_it(
    world: World, how: str, role: str, scope: str
) -> None:
    app, client, staff, admin = world
    ann = account(app, roles=[("Reader", "", None)])
    made = granted(client, staff, admin, ann)
    content = (
        "source,external_id,role,scope\n"
        f"entra,ann@corp.example,{role},{scope}\n"
        f"entra,ann@corp.example,{ROLE},prod\n"
        "entra,ann@corp.example,Owner,\n"
    )
    ok(upload(client, staff, "roles", content), 202)
    assert len(grants(app, ann)) == 5
    if how == "expired":
        assert expire(app) == 1
    else:
        url = f"{ELEVATIONS}/{made['id']}/revoke"
        ok(client.post(url, headers=admin, json={"reason": "Done"}))
    # another scope and another role are other access, so those stay
    assert sorted((g.role, g.scope) for g in grants(app, ann)) == [
        (ROLE, "prod"), ("Owner", ""), ("Reader", ""),
    ]  # fmt: skip
    (entry,) = audited(app, f"elevation.{how}")
    assert entry.after is not None
    assert (entry.after["role_removed"], entry.after["imported_copies_removed"]) == (True, 1)


def test_idn_14_an_error_in_one_organization_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    app = make_app()
    client = TestClient(app)
    _, *orgs = two_organizations(client, app)
    other = sign_in(client, app, Role.ADMIN, email="other@example.com")
    accounts = {}
    for org in orgs:
        accounts[org["X-Organization"]] = account(app, organization=org["X-Organization"])
        granted(client, org, other, accounts[org["X-Organization"]])
    first, last = sorted(accounts)
    real = ElevationService.end_what_is_over

    def broken(self: ElevationService, organization_id: str, now: datetime) -> int:
        ended = real(self, organization_id, now)
        if organization_id == first:
            raise RuntimeError("a secret detail")
        return ended

    with monkeypatch.context() as patched:
        patched.setattr(ElevationService, "end_what_is_over", broken)
        assert expire(app) == 1  # only what was really ended is counted
    assert len(grants(app, accounts[first])) == 1  # nothing half done
    assert grants(app, accounts[last]) == []
    log = capsys.readouterr().out
    assert "elevation_expiry_failed" in log
    assert first in log
    assert "a secret detail" not in log
    assert expire(app) == 1  # and it is tried again next time
    assert grants(app) == []
