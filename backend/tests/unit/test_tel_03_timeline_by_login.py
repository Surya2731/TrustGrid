"""TEL-03: the timeline of a login gives the same events however they are found, and finds them
through the indexes. No statistics (ANALYZE) are needed for that, and none are made here."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import event as listen
from sqlalchemy.orm import Session

from helpers import make_app
from incident_helpers import event, store
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import EventRepository
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization

NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)
LOGINS = ("ann", "Ann", "bob@example.test", "svc")


@pytest.fixture(scope="module")
def world() -> Any:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        other = OrganizationRepository(session).add(Organization(name="Fabrikam")).id
    everything = []
    for number, organization in enumerate((DEFAULT, other)):
        events = [
            event(
                NOW - timedelta(minutes=n // 3),  # three at the same moment
                LOGINS[(n + number) % 4],
                "login",
                name=LOGINS[n % 3],
                source_type=("idp", "cloud_audit")[n % 2],
            )
            for n in range(60)
        ]
        store(app, events, organization)
        everything += [(organization, e) for e in events]
    return app, other, everything


def ask(session: Session, logins: tuple[str, ...], **more: Any) -> Any:
    options: dict[str, Any] = {
        "since": None, "until": None, "sources": (), "newest_first": False, "offset": 0,
        "limit": 500,
    }  # fmt: skip
    return EventRepository(session).timeline("user", logins, **{**options, **more})


@pytest.mark.parametrize("scope", ["one", "other", "all"])
@pytest.mark.parametrize("logins", [("ann",), ("ann", "svc"), ("bob@example.test",), ("nobody",)])
@pytest.mark.parametrize("newest_first", [False, True])
def test_tel_03_a_logins_events_are_all_there_once_and_in_order(
    world: Any, scope: str, logins: tuple[str, ...], newest_first: bool
) -> None:
    app, other, everything = world
    organization = {"one": DEFAULT, "other": other, "all": None}[scope]
    since, until = NOW - timedelta(minutes=15), NOW - timedelta(minutes=2)

    def expected(since: datetime | None, until: datetime | None) -> list[Any]:
        found = [
            e
            for its, e in everything
            if organization in (None, its)
            and {e.actor.id.lower(), e.actor.name.lower()} & set(logins)
            and (since is None or e.ts >= since)
            and (until is None or e.ts <= until)
        ]
        return sorted(found, key=lambda e: (e.ts, e.id), reverse=newest_first)

    with app.state.session_factory() as session:
        scope_session(session, organization)
        assert EventRepository(session).has_actor(logins[0]) is (logins != ("nobody",))
        for period in ((None, None), (since, None), (None, until), (since, until)):
            wanted = expected(*period)
            more = {"since": period[0], "until": period[1], "newest_first": newest_first}
            rows, total, by_source = ask(session, logins, **more)
            assert [r.id for r in rows] == [e.id for e in wanted]
            assert total == len(wanted) == sum(by_source.values())
            idp = [e.id for e in wanted if e.source_type.value == "idp"]
            rows, total, of_all = ask(session, logins, sources=("idp",), **more)
            assert ([r.id for r in rows], total) == (idp, len(idp))
            assert of_all == by_source  # it shows what the filter leaves out
            pages = [
                row.id
                for start in range(0, 126, 7)  # past the last one
                for row in ask(session, logins, offset=start, limit=7, **more)[0]
            ]
            assert pages == [e.id for e in wanted]


@pytest.mark.parametrize("scope", ["one", "all"])
def test_tel_03_a_login_is_looked_up_without_reading_every_event(world: Any, scope: str) -> None:
    app, _, _ = world
    statements: list[Any] = []

    def seen(_c: Any, _cur: Any, statement: str, parameters: Any, *_: Any) -> None:
        statements.append((statement, parameters))

    engine = app.state.engine
    listen.listen(engine, "before_cursor_execute", seen)
    try:
        with app.state.session_factory() as session:
            scope_session(session, DEFAULT if scope == "one" else None)
            EventRepository(session).has_actor("ann")
            ask(session, ("ann", "svc"), since=NOW - timedelta(days=1))
    finally:
        listen.remove(engine, "before_cursor_execute", seen)
    assert len(statements) == 3
    with engine.connect() as connection:
        names = "SELECT name FROM sqlite_master WHERE name LIKE 'sqlite_stat%'"
        assert connection.exec_driver_sql(names).all() == []
        for statement, parameters in statements:
            plan = connection.exec_driver_sql("EXPLAIN QUERY PLAN " + statement, parameters)
            reads = [r[3] for r in plan if " events " in f"{r[3]} "]
            assert reads
            for read in reads:
                assert "organization_id=? AND <expr>=?" in read or "(id=?)" in read, reads
