"""FND-28: PostgreSQL support (migrations, append-only audit triggers, dual-DB parity, copy)."""

from contextlib import AbstractContextManager, nullcontext
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from pg_helpers import temporary_pg_database
from trustgrid.api.locks import bulk_write_lock, write_lock
from trustgrid.audit.entry import verify_log
from trustgrid.audit.recorder import AuditActor, record
from trustgrid.audit.repository import AuditReader
from trustgrid.datagen.demo import DEMO_PASSWORD, load_everything
from trustgrid.db.base import Base
from trustgrid.db.copy import CopyError, copy_database
from trustgrid.db.copy import main as copy_main
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.migrate import current_revision, downgrade, head_revision, upgrade
from trustgrid.db.models import EventRecord
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role


def test_fnd_28_t01_migrations_upgrade_downgrade_upgrade_match_models_on_postgresql() -> None:
    with temporary_pg_database("fnd28_mig") as (_name, pg_url):
        upgrade(pg_url)
        assert current_revision(pg_url) == head_revision()

        downgrade(pg_url, "base")
        assert current_revision(pg_url) is None

        upgrade(pg_url)
        assert current_revision(pg_url) == head_revision()

        engine = create_db_engine(pg_url)
        try:
            with engine.connect() as conn:
                diffs = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        finally:
            engine.dispose()
        assert diffs == []


def test_fnd_28_t02_audit_log_stays_append_only_on_postgresql() -> None:
    with temporary_pg_database("fnd28_audit") as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        try:
            factory = make_session_factory(engine)
            with session_scope(factory) as session:
                record(
                    session,
                    "settings.updated",
                    target_type="setting",
                    target_id="stale_days",
                    before={"stale_days": 60},
                    after={"stale_days": 30},
                    actor=AuditActor("u-1", "admin@example.test", "admin"),
                )

            with pytest.raises(DBAPIError, match="append-only"), engine.begin() as conn:
                conn.execute(text("UPDATE audit_log SET action = 'tampered'"))

            with pytest.raises(DBAPIError, match="append-only"), engine.begin() as conn:
                conn.execute(text("DELETE FROM audit_log"))

            with session_scope(factory) as session:
                report = verify_log(AuditReader(session).in_order())
                assert report.ok is True
                assert report.checked == 1
        finally:
            engine.dispose()


def _run_end_to_end_flow(db_url: str, *, migrate_first: bool) -> dict[str, object]:
    if migrate_first:
        upgrade(db_url)
    app = make_app(db_url=db_url)
    add_user(app, email="admin@dual.test", password=GOOD_PASSWORD, role=Role.ADMIN)
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    with session_scope(app.state.session_factory) as session:
        IdentityRepository(session).add(
            Identity(
                source="okta",
                external_id="ann@dual.test",
                name="Änn Müller",
                enabled=True,
                synthetic=True,
            )
        )
        EventRepository(session).add_many(
            [
                Event(
                    id="ev-1",
                    ts=now,
                    source_type=SourceType.IDP,
                    source_id="okta-1",
                    surface=Surface.IDENTITY,
                    actor=Actor(id="ann@dual.test", type=ActorType.HUMAN, name="Änn Müller"),
                    action="login_failed",
                    outcome=Outcome.FAILURE,
                    synthetic=True,
                ),
                Event(
                    id="ev-2",
                    ts=now,
                    source_type=SourceType.IDP,
                    source_id="okta-1",
                    surface=Surface.IDENTITY,
                    actor=Actor(id="ann@dual.test", type=ActorType.HUMAN, name="Änn Müller"),
                    action="login_succeeded",
                    outcome=Outcome.SUCCESS,
                    synthetic=True,
                ),
            ]
        )
    with session_scope(app.state.session_factory) as session:
        repo = IncidentRepository(session)
        newest = repo.newest_event(DEFAULT_ORGANIZATION_ID)
        arrivals = repo.arrival_numbers(["ev-1", "ev-2"])
        assert newest is not None
        assert newest[1] == "ev-2"
        assert arrivals["ev-2"] > arrivals["ev-1"]

    with TestClient(app) as client:
        login = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@dual.test", "password": GOOD_PASSWORD},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        idents = client.get("/api/v1/identities", headers=headers)
        assert idents.status_code == 200
        timeline = client.get("/api/v1/timeline?entity=ann@dual.test", headers=headers)
        assert timeline.status_code == 200
        alerts = client.get("/api/v1/alerts?entity=%C3%A4nn", headers=headers)
        assert alerts.status_code == 200
        incidents = client.get("/api/v1/incidents?q=%C3%A4nn", headers=headers)
        assert incidents.status_code == 200
        audit_verify = client.get("/api/v1/audit/verify", headers=headers)
        assert audit_verify.status_code == 200

        return {
            "identities_total": idents.json()["total"],
            "timeline_total": timeline.json()["total"],
            "alerts_status": alerts.status_code,
            "incidents_status": incidents.status_code,
            "audit_ok": audit_verify.json()["ok"],
        }


def test_fnd_28_t03_core_api_behaves_identically_on_sqlite_and_postgresql(tmp_path: Path) -> None:
    sqlite_url = f"sqlite:///{tmp_path / 'parity.db'}"
    with temporary_pg_database("fnd28_parity") as (_name, pg_url):
        sqlite_result = _run_end_to_end_flow(sqlite_url, migrate_first=True)
        pg_result = _run_end_to_end_flow(pg_url, migrate_first=True)
        assert pg_result == sqlite_result
        assert pg_result["identities_total"] == 1
        assert pg_result["timeline_total"] == 2
        assert pg_result["audit_ok"] is True


def test_fnd_28_t04_copy_moves_sqlite_demo_to_postgresql_with_identical_rows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sqlite_url = f"sqlite:///{tmp_path / 'demo.db'}"
    upgrade(sqlite_url)
    src_init = create_db_engine(sqlite_url)
    try:
        with session_scope(make_session_factory(src_init)) as session:
            load_everything(session, datetime.now(UTC), seed=42, profile="small", scenario=None)
    finally:
        src_init.dispose()

    with temporary_pg_database("fnd28_copy") as (_name, pg_url):
        assert copy_main(["--from", sqlite_url, "--to", pg_url]) == 0
        out = capsys.readouterr().out
        assert "copied" in out

        src = create_db_engine(sqlite_url)
        dst = create_db_engine(pg_url)
        try:
            for table in Base.metadata.sorted_tables:
                with src.connect() as sc, dst.connect() as dc:
                    src_count = sc.scalar(select(func.count()).select_from(table))
                    dst_count = dc.scalar(select(func.count()).select_from(table))
                assert dst_count == src_count, f"row count mismatch in {table.name}"

            # Sequences were advanced: inserting a fresh audit entry and fresh event must work.
            factory = make_session_factory(dst)
            with session_scope(factory) as session:
                record(
                    session,
                    "db.copied",
                    actor=AuditActor("u-copy", "admin@demo.test", "admin"),
                )
                EventRepository(session).add_many(
                    [
                        Event(
                            id="ev-after-copy",
                            ts=datetime(2026, 12, 30, 12, 0, tzinfo=UTC),
                            source_type=SourceType.IDP,
                            source_id="okta-1",
                            surface=Surface.IDENTITY,
                            actor=Actor(
                                id="admin@demo.test", type=ActorType.HUMAN, name="Demo Admin"
                            ),
                            action="login_succeeded",
                            outcome=Outcome.SUCCESS,
                            synthetic=True,
                        )
                    ]
                )
                seq_val = session.scalar(
                    select(EventRecord.seq).where(EventRecord.id == "ev-after-copy")
                )
                assert seq_val is not None
                assert seq_val > 0
        finally:
            src.dispose()
            dst.dispose()

        # Refuses overwriting a non-empty target.
        with pytest.raises(CopyError, match="not empty"):
            copy_database(sqlite_url, pg_url)

        # Demo sign-in works directly on the migrated PostgreSQL database.
        app = make_app(db_url=pg_url)
        with TestClient(app) as client:
            login = client.post(
                "/api/v1/auth/login",
                json={"email": "admin@demo.test", "password": DEMO_PASSWORD},
            )
            assert login.status_code == 200
            assert login.json()["access_token"]


def test_fnd_28_real_data_mode_and_write_lock_for_postgresql(tmp_path: Path) -> None:
    # Local PostgreSQL (localhost or Unix socket) is allowed in real-data mode; remote is refused.
    local_pg = make_settings(
        real_data_mode=True,
        data_dir=tmp_path,
        db_url="postgresql://postgres@localhost:5432/trustgrid",
    )
    assert local_pg.real_data_mode is True

    socket_pg = make_settings(
        real_data_mode=True,
        data_dir=tmp_path,
        db_url="postgresql://postgres@/trustgrid?host=/tmp&port=5432",
    )
    assert socket_pg.real_data_mode is True

    with pytest.raises(ValidationError, match="local database"):
        make_settings(
            real_data_mode=True,
            data_dir=tmp_path,
            db_url="postgresql://u:p@db.example.com:5432/trustgrid",
        )

    # Single-writer lock applies to SQLite only; PostgreSQL returns a no-op context manager.
    assert write_lock("sqlite:///./data/trustgrid.db") is bulk_write_lock
    pg_ctx: AbstractContextManager[object] = write_lock("postgresql://postgres@localhost/trustgrid")
    assert isinstance(pg_ctx, nullcontext)
