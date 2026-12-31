"""FND-26: Per-organization data retention and expiration deletion (with audit safety & PG RLS)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.db.job_repository import JobRepository
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import (
    AlertRecord,
    AuditRecord,
    BackgroundJobRecord,
    EventRecord,
    IncidentRecord,
    OrganizationRecord,
    QuarantineRecord,
    RetentionPolicyRecord,
)
from trustgrid.db.retention import RETENTION_JOB_KIND, enforce_all_enabled
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import Role
from trustgrid.worker.runner import Worker

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _seed_org_data(app: object, org_id: str, *, old_at: datetime, new_at: datetime) -> None:
    with app.state.session_factory() as session:  # type: ignore[attr-defined]
        scope_session(session, org_id)
        for tag, moment in (("old", old_at), ("new", new_at)):
            session.add(
                EventRecord(
                    id=f"ev-{org_id[:6]}-{tag}",
                    organization_id=org_id,
                    ts=moment,
                    source_type="okta",
                    source_id="okta-prod",
                    surface="identity",
                    actor_id=f"u-{tag}",
                    actor_type="human",
                    actor_name=f"User {tag}",
                    action="auth.login",
                    target_type=None,
                    target_id=None,
                    outcome="success",
                    src_ip="198.51.100.1",
                    device_id=None,
                    session_id=None,
                    geo=None,
                    attributes={},
                    raw=None,
                    synthetic=False,
                )
            )
            session.add(
                AlertRecord(
                    id=f"al-{org_id[:6]}-{tag}",
                    organization_id=org_id,
                    fingerprint=f"fp-{org_id[:6]}-{tag}",
                    rule_id="R-1",
                    rule_name="Test rule",
                    rule_version="1",
                    severity="high",
                    technique="T1078",
                    tactic="initial-access",
                    entity="alice",
                    entity_key="alice",
                    correlation_keys=["user:alice"],
                    identity_id=None,
                    surfaces=["identity"],
                    sources=["okta-prod"],
                    first_seen=moment,
                    last_seen=moment,
                    onset_at=None,
                    fired_at=moment,
                    detected_at=moment,
                    event_count=1,
                    occurrences=1,
                    event_ids=[],
                    message="alert",
                    evidence={},
                    priority=80,
                    priority_reasons=[],
                    status="open",
                    status_reason=None,
                    status_at=None,
                    incident_id=None,
                    synthetic=False,
                    updated_at=moment,
                )
            )
            session.add(
                QuarantineRecord(
                    id=f"q-{org_id[:6]}-{tag}",
                    organization_id=org_id,
                    quarantined_at=moment,
                    parser="okta",
                    source_id="okta-prod",
                    line=1,
                    reason="bad_json",
                    field=None,
                    record=None,
                    synthetic=False,
                )
            )
            session.add(
                BackgroundJobRecord(
                    id=f"job-{org_id[:6]}-{tag}",
                    organization_id=org_id,
                    kind="detect",
                    status="done",
                    idempotency_key=f"k-{org_id[:6]}-{tag}",
                    payload={},
                    result={},
                    error=None,
                    worker_id="w1",
                    lease_until=None,
                    attempts=1,
                    max_attempts=3,
                    created_at=moment,
                    started_at=moment,
                    finished_at=moment,
                    updated_at=moment,
                )
            )
        # Seed 2 old incidents: one closed (must be purged), one open (must survive!).
        for num, status in ((1, "closed"), (2, "open")):
            session.add(
                IncidentRecord(
                    id=f"inc-{org_id[:6]}-{num}",
                    organization_id=org_id,
                    number=num,
                    title=f"Incident {num}",
                    status=status,
                    severity="high",
                    base_severity="high",
                    priority=80,
                    entities=["alice"],
                    surfaces=["identity"],
                    labels=[],
                    first_seen=old_at,
                    last_seen=old_at,
                    compromised_at=None,
                    exfiltrated_at=None,
                    detected_at=old_at,
                    opened_at=old_at,
                    contained_at=None,
                    closed_at=old_at if status == "closed" else None,
                    resolution="done" if status == "closed" else None,
                    assignee_id=None,
                    created_by="admin@ret.test",
                    synthetic=False,
                    updated_at=old_at,
                )
            )
        session.commit()


def test_fnd_26_t01_retention_purges_expired_preserves_recent_open_and_audit(
    tmp_path: Path,
) -> None:
    """FND-26-T01: Expired rows deleted per org; recent rows, open incidents, and audit survive."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'ret.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@ret.test", role=Role.ADMIN)
        add_user(app, email="analyst@ret.test", role=Role.ANALYST)
        admin = _login(client, "admin@ret.test")
        analyst = _login(client, "analyst@ret.test")

        org_a = client.post(f"{API}/organizations", json={"name": "RetA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "RetB"}, headers=admin).json()[
            "id"
        ]

        now = datetime.now(UTC)
        _seed_org_data(app, org_a, old_at=now - timedelta(days=90), new_at=now - timedelta(days=2))
        _seed_org_data(app, org_b, old_at=now - timedelta(days=90), new_at=now - timedelta(days=2))

        with app.state.session_factory() as session:
            audit_before = session.scalar(select(func.count()).select_from(AuditRecord)) or 0

        # Analyst cannot change or run retention.
        assert (
            client.put(
                f"{API}/organizations/{org_a}/retention",
                json={"events_days": 30, "enabled": True},
                headers=analyst,
            ).status_code
            == 403
        )

        # Configure 30-day retention on Org A only.
        put = client.put(
            f"{API}/organizations/{org_a}/retention",
            json={
                "events_days": 30,
                "alerts_days": 30,
                "incidents_days": 30,
                "quarantine_days": 30,
                "jobs_days": 30,
                "enabled": True,
            },
            headers=admin,
        )
        assert put.status_code == 200, put.text

        # Run retention for Org A.
        run = client.post(f"{API}/organizations/{org_a}/retention/run", headers=admin)
        assert run.status_code == 200, run.text
        res = run.json()
        assert res["events_deleted"] == 1
        assert res["alerts_deleted"] == 1
        assert res["incidents_deleted"] == 1  # only the closed one!
        assert res["quarantine_deleted"] == 1
        assert res["jobs_deleted"] == 1
        assert res["total_deleted"] == 5

        # Verify DB state: Org A keeps new rows + open incident; Org B completely untouched!
        with app.state.session_factory() as session:
            scope_session(session, None)
            a_events = session.scalars(
                select(EventRecord.id).where(EventRecord.organization_id == org_a)
            ).all()
            b_events = session.scalars(
                select(EventRecord.id).where(EventRecord.organization_id == org_b)
            ).all()
            a_incidents = session.scalars(
                select(IncidentRecord.status).where(IncidentRecord.organization_id == org_a)
            ).all()
            b_incidents = session.scalars(
                select(IncidentRecord.id).where(IncidentRecord.organization_id == org_b)
            ).all()
            audit_after = session.scalar(select(func.count()).select_from(AuditRecord)) or 0

        assert a_events == [f"ev-{org_a[:6]}-new"]
        assert len(b_events) == 2
        assert a_incidents == ["open"]
        assert len(b_incidents) == 2
        # Audit log ONLY grew (never deleted!).
        assert audit_after >= audit_before + 2


def test_fnd_26_t02_worker_job_and_scheduled_enforce_all(tmp_path: Path) -> None:
    """FND-26-T02: Worker retention_enforce job & enforce_all_enabled respect enabled flag."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'wret.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@wret.test", role=Role.ADMIN)
        admin = _login(client, "admin@wret.test")
        org = client.post(f"{API}/organizations", json={"name": "WRet"}, headers=admin).json()["id"]
        now = datetime.now(UTC)
        _seed_org_data(app, org, old_at=now - timedelta(days=60), new_at=now - timedelta(days=1))

        # Policy disabled -> enforce_all_enabled skips it.
        client.put(
            f"{API}/organizations/{org}/retention",
            json={"events_days": 30, "enabled": False},
            headers=admin,
        )
        assert enforce_all_enabled(app.state.session_factory) == []

        # Enable policy -> worker executes retention_enforce job cleanly.
        client.put(
            f"{API}/organizations/{org}/retention",
            json={"events_days": 30, "enabled": True},
            headers=admin,
        )

    with app.state.session_factory() as session:
        scope_session(session, org)
        JobRepository(session).enqueue(RETENTION_JOB_KIND, {}, idempotency_key="ret-1")
        session.commit()

    done = Worker(app.state.session_factory, app.state.settings).run_once()
    assert done is not None
    assert done.status == "done"
    assert done.result is not None
    assert done.result["events"] == 1


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_fnd_26_t03_postgresql_rls_isolates_retention_policies() -> None:
    """FND-26-T03: PostgreSQL RLS prevents one tenant from reading another's retention policy."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        role_name = f"tg_ret_rls_{uuid4().hex[:8]}"
        now = datetime.now(UTC)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
                    {"org": ALL_ORGANIZATIONS},
                )
                conn.execute(
                    OrganizationRecord.__table__.insert(),
                    [
                        {
                            "id": "org-a",
                            "name": "Org A",
                            "active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                        {
                            "id": "org-b",
                            "name": "Org B",
                            "active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                    ],
                )
                conn.execute(
                    RetentionPolicyRecord.__table__.insert(),
                    [
                        {
                            "organization_id": "org-a",
                            "events_days": 30,
                            "alerts_days": None,
                            "incidents_days": None,
                            "quarantine_days": None,
                            "jobs_days": None,
                            "enabled": True,
                            "last_run_at": None,
                            "last_deleted": None,
                            "updated_by": "a@example",
                            "updated_at": now,
                        },
                        {
                            "organization_id": "org-b",
                            "events_days": 365,
                            "alerts_days": None,
                            "incidents_days": None,
                            "quarantine_days": None,
                            "jobs_days": None,
                            "enabled": False,
                            "last_run_at": None,
                            "last_deleted": None,
                            "updated_by": "b@example",
                            "updated_at": now,
                        },
                    ],
                )
                conn.execute(text(f"CREATE ROLE {role_name} NOBYPASSRLS"))
                conn.execute(text(f"GRANT SELECT ON retention_policies TO {role_name}"))
            try:
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role_name}"))
                    conn.execute(text(f"SELECT set_config('{RLS_SETTING}', 'org-a', true)"))
                    visible = conn.scalars(select(RetentionPolicyRecord.organization_id)).all()
                    assert visible == ["org-a"]
            finally:
                with engine.begin() as conn:
                    conn.execute(text(f"REVOKE ALL ON retention_policies FROM {role_name}"))
                    conn.execute(text(f"DROP ROLE IF EXISTS {role_name}"))
        finally:
            engine.dispose()
