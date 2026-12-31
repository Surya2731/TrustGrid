"""Short transactions for a run (RSP-01).

SQLite has one writer. A run therefore writes in many small transactions, one or two for each step,
and holds no lock while an adapter works. Each takes the bulk lock first, so a step waits for an
import to finish instead of failing on a busy database.
"""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager

from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.audit.recorder import SYSTEM, AuditActor, actor_of, bind_actor
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.tenancy import current_organization, scope_session

Units = Callable[[], AbstractContextManager[Session]]


def own_transactions(sessions: Callable[[], Session]) -> Units:
    """Each unit is a session of its own, committed at its end."""

    @contextmanager
    def unit() -> Iterator[Session]:
        with bulk_write_lock, sessions() as session:
            yield session
            session.commit()

    return unit


def one_session(session: Session) -> Units:
    """Every unit is part of the caller's transaction: for the demo, which is loaded in one."""

    @contextmanager
    def unit() -> Iterator[Session]:
        yield session
        session.flush()

    return unit


@contextmanager
def scoped(session: Session, organization_id: str | None) -> Iterator[None]:
    before = current_organization(session)
    scope_session(session, organization_id)
    try:
        yield
    finally:
        scope_session(session, before)


@contextmanager
def held(units: Units, organization_id: str, actor: AuditActor = SYSTEM) -> Iterator[Session]:
    """A unit that sees one organization, is the only one changing it, and is recorded as the
    actor's."""
    with units() as session:
        before = actor_of(session)
        bind_actor(session, actor)
        try:
            with scoped(session, organization_id):
                IncidentRepository(session).hold(organization_id)
                yield session
                session.flush()
        finally:
            bind_actor(session, before)
