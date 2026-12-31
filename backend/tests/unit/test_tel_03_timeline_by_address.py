"""The timeline of an address is found by an index, not by reading every event (PLT-06)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import event

from trustgrid.db.base import Base
from trustgrid.db.repositories import EventRepository
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID


@pytest.mark.parametrize("organization", [DEFAULT_ORGANIZATION_ID, None])
def test_an_address_is_looked_up(organization: str | None) -> None:
    engine = create_db_engine("sqlite://")
    Base.metadata.create_all(engine)
    asked: list[tuple[str, object]] = []
    event.listen(engine, "before_cursor_execute", lambda *a: asked.append((a[2], a[3])))
    with make_session_factory(engine)() as session:
        scope_session(session, organization)
        EventRepository(session).timeline(
            "ip",
            ("203.0.113.66",),
            since=datetime(2026, 1, 1, tzinfo=UTC),
            until=None,
            sources=(),
            newest_first=True,
            offset=0,
            limit=50,
        )
    reads = [q for q in asked if "src_ip" in q[0]]
    assert reads
    assert all("organization_id" in q[0] for q in reads)
    with engine.connect() as connection:
        for statement, values in reads:
            plan = connection.exec_driver_sql(f"EXPLAIN QUERY PLAN {statement}", values)
            steps = [row[3] for row in plan]
            assert any("ix_events_org_ip" in s and "src_ip=?" in s for s in steps), steps
            assert not any(s.startswith("SCAN events") for s in steps), steps
