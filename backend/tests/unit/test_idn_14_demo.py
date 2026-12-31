"""IDN-14 and RSP-08: the demo has requests and checks in every state, in every organization."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy import select

from helpers import make_app
from incident_helpers import DEFAULT
from trustgrid.auth.users import create_user
from trustgrid.datagen.demo import DEMO_PASSWORD, build_demo, load_demo
from trustgrid.datagen.demo_access import load_demo_access
from trustgrid.datagen.demo_incidents import ADMIN, ANALYST
from trustgrid.db.elevation_repository import STATUSES, ElevationRepository
from trustgrid.db.models import (
    AuditRecord,
    ElevationRecord,
    OrganizationRecord,
    RoleGrantRecord,
    VerificationRecord,
)
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.db.verification_repository import STATUSES as CHECK_STATUSES
from trustgrid.db.verification_repository import VerificationRepository
from trustgrid.elevation.expirer import expire_elevations
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role
from trustgrid.verification.action import ACTIONS

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
BOSS = "admin@northwind.demo"


@pytest.fixture(scope="module")
def demo() -> FastAPI:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        load_demo(session, build_demo(42, NOW, profile="small"))
        scope_session(session, None)
        other = OrganizationRepository(session).add(Organization(name="Northwind Traders"))
        scope_session(session, other.id)
        load_demo(session, build_demo(43, NOW, profile="small", scenario=None))
        scope_session(session, None)
        create_user(session, ADMIN, DEMO_PASSWORD, Role.ADMIN)
        create_user(session, ANALYST, DEMO_PASSWORD, Role.ANALYST)
        create_user(session, BOSS, DEMO_PASSWORD, Role.ENTERPRISE, other.id)
        load_demo_access(session, NOW)
    return app


def each(app: FastAPI) -> list[tuple[str, Any]]:
    found = []
    with app.state.session_factory() as session:
        for organization in session.scalars(select(OrganizationRecord.id)):
            found.append((organization, app.state.session_factory()))
            scope_session(found[-1][1], organization)
    assert len(found) == 2
    return found


def test_idn_14_the_demo_has_requests_in_every_state(demo: FastAPI) -> None:
    for organization, session in each(demo):
        with session:
            page = ElevationRepository(session).search(NOW, status=None, offset=0, limit=50)
            assert set(page.by_status) == set(STATUSES)
            boss = ADMIN if organization == DEFAULT else BOSS
            for record, status in page.items:
                assert record.synthetic
                assert status == record.status
                assert record.requested_at < NOW
                if record.decided_by is not None:
                    assert (record.requested_by, record.decided_by) == (ANALYST, boss)
            waiting = {r.requested_by for r, status in page.items if status == "pending"}
            assert waiting == {ANALYST, boss}


def test_idn_14_only_the_active_request_has_a_grant(demo: FastAPI) -> None:
    with demo.state.session_factory() as session:
        held = {g.id: g for g in session.scalars(select(RoleGrantRecord))}
        records = list(session.scalars(select(ElevationRecord)))
    active = [r for r in records if r.status == "active"]
    assert len(active) == 2
    for record in active:
        assert record.grant_id is not None
        assert held[record.grant_id].expires_at == record.expires_at
        assert record.expires_at is not None
        assert record.expires_at > NOW + timedelta(hours=20)
    ended = [r for r in records if r.status in ("expired", "revoked")]
    assert ended
    assert all(r.grant_id and r.grant_id not in held and r.ended_at for r in ended)


def test_rsp_08_the_demo_has_checks_in_every_state(demo: FastAPI) -> None:
    for _, session in each(demo):
        with session:
            page = VerificationRepository(session).search(
                NOW, ACTIONS, status=None, offset=0, limit=50
            )
            assert set(page.by_status) == set(CHECK_STATUSES)
            assert all(r.synthetic for r, _ in page.items)
            assert all(r.channel != r.requested_via for r, _ in page.items)
            usable = [r for r, s in page.items if s == "verified" and r.request_type in ACTIONS]
            assert usable  # something to try the action on
            assert Counter(r.request_type for r, _ in page.items).keys() >= {
                "password_reset", "mfa_reset", "remote_hire", "payment_change", "access_request",
            }  # fmt: skip


def test_idn_14_the_demo_story_is_not_written_to_the_audit_log(demo: FastAPI) -> None:
    with demo.state.session_factory() as session:
        actions = set(session.scalars(select(AuditRecord.action)))
    assert not {a for a in actions if a.startswith(("elevation.", "verification."))}


def test_idn_14_the_demo_runs_on_and_can_be_purged(demo: FastAPI) -> None:
    with demo.state.session_factory() as session:
        assert expire_elevations(session, NOW + timedelta(days=2)) == 2
        ElevationRepository(session).purge(synthetic=True, source=None)
        VerificationRepository(session).purge(synthetic=True, source=None)
        assert list(session.scalars(select(ElevationRecord))) == []
        assert list(session.scalars(select(VerificationRecord))) == []


def test_idn_14_without_logins_there_is_nobody_to_ask() -> None:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo_access(session, NOW)
        assert list(session.scalars(select(ElevationRecord))) == []
