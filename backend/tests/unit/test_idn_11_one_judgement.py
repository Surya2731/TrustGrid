"""IDN-11: a page of identities is read in another way than the whole estate, and the scores must
not depend on it."""

from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session

from helpers import make_app
from trustgrid.core.config import Settings
from trustgrid.datagen.demo import build_demo
from trustgrid.datagen.loader import load_into_database
from trustgrid.db.repositories import (
    CredentialRepository,
    HrRepository,
    IdentityRepository,
    MfaRepository,
    RoleRepository,
)
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.identity.risk_service import RiskService
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID


@pytest.fixture(scope="module")
def estate() -> Any:
    app = make_app()
    demo = build_demo(42, datetime.now(UTC), profile="large")
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        load_into_database(session, demo.dataset)
        RoleRepository(session).add_many(demo.roles)
        MfaRepository(session).add_many(demo.mfa)
        CredentialRepository(session).add_many(demo.credentials)
        HrRepository(session).add_many(demo.roster, synthetic=True)
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        identities, total = IdentityRepository(session).search(limit=None)
        assert total == len(identities) > 600
        yield session, app.state.settings, identities


Estate = tuple[Session, Settings, list[Identity]]


def test_idn_11_one_by_one_a_page_and_everything_give_the_same_assessments(
    estate: Estate,
) -> None:
    session, settings, identities = estate
    risk, now = RiskService(session, settings), datetime.now(UTC)
    everything = risk.assess(identities, now, bulk=True)
    pages: dict[str, Any] = {}
    for start in range(0, len(identities), 50):
        pages |= risk.assess(identities[start : start + 50], now, bulk=False)

    assert everything.keys() == {i.id for i in identities}
    for identity in identities:  # every field: they are dataclasses
        assert pages[identity.id] == everything[identity.id]
    for identity in identities[::8]:  # alone, as in one report; all of them would take a minute
        alone = risk.assess([identity], now, bulk=False)
        assert alone == {identity.id: everything[identity.id]}
    # and it says something: each check found something, on somebody
    found = {c.category for a in everything.values() for c in a.score.contributions}
    assert found >= {"stale", "permissions", "roles", "credentials", "mfa", "shared", "orphaned"}


@pytest.mark.parametrize("bulk", [True, False])
def test_idn_11_the_number_of_statements_does_not_grow_with_the_page(
    estate: Estate, bulk: bool
) -> None:
    session, settings, identities = estate
    statements: list[str] = []

    def seen(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", seen)
    try:
        counts = []
        for size in (10, 200):
            statements.clear()
            RiskService(session, settings).assess(identities[:size], datetime.now(UTC), bulk=bulk)
            counts.append(len(statements))
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert max(counts) <= 15, counts
