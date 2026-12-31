"""TEL-12 and TEL-17: the demo shows collectors in every state, made by the real engine."""

from datetime import UTC, datetime

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import make_app
from trustgrid.collect.health import SourceStatus
from trustgrid.collect.service import source_health
from trustgrid.datagen.demo import DEMO_ENTERPRISES, DEMO_PASSWORD, load_everything
from trustgrid.datagen.demo_collectors import (
    BLOCKED_SOURCE,
    PAUSED_SOURCE,
    QUIET_SOURCE,
    REFUSED_SOURCE,
)
from trustgrid.db.models import CollectorRecord, CollectorRunRecord
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
API = "/api/v1"


def test_the_demo_has_collectors_in_every_state_and_logins_for_enterprises() -> None:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_everything(session, NOW, seed=42, profile="small", scenario="SC-01")
    with app.state.session_factory() as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        reports, coverage = source_health(session, NOW)
    health = {r.source_id: r.health.status for r in reports}
    assert health[QUIET_SOURCE] is SourceStatus.SILENT
    assert health[REFUSED_SOURCE] is SourceStatus.FAILING
    assert health[BLOCKED_SOURCE] is SourceStatus.BLOCKED
    assert health[PAUSED_SOURCE] is SourceStatus.PAUSED
    assert health["demo-okta"] is SourceStatus.OK
    assert all(c.covered for c in coverage)
    assert next(r for r in reports if r.source_id == "demo-okta-attacks").collector is None

    client = TestClient(app)
    for _name, email in DEMO_ENTERPRISES:
        token = client.post(
            f"{API}/auth/login",
            json={"email": email, "password": DEMO_PASSWORD, "portal": "enterprise"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        # One for each parser (the help desk log is the tenth) and four in trouble.
        assert client.get(f"{API}/collectors", headers=headers).json()["total"] == 14
        assert client.get(f"{API}/users", headers=headers).json()["total"] == 2

    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("synthetic", None)
    with app.state.session_factory() as session:
        for model in (CollectorRecord, CollectorRunRecord):
            assert session.scalar(select(func.count()).select_from(model)) == 0
