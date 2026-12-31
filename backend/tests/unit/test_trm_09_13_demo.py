"""The demo has something to show for TRM-09, TRM-11, TRM-12 and IDN-13 in every organization."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from helpers import make_settings
from trustgrid.datagen import demo_exposure
from trustgrid.datagen.demo_exposure import load_demo_exposure
from trustgrid.datagen.demo_supply import load_demo_supply
from trustgrid.db.models import (
    EventRecord,
    InfraAssetRecord,
    PersonRecord,
    ReferenceEntryRecord,
    SupplyChangeRecord,
    SupplyProjectRecord,
)
from trustgrid.db.repositories import PurgeRepository
from trustgrid.exposure.service import infrastructure, people_risk, remote_tools
from trustgrid.supply.review_service import review

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
TABLES = (EventRecord, InfraAssetRecord, PersonRecord, ReferenceEntryRecord, SupplyChangeRecord,
          SupplyProjectRecord)  # fmt: skip


def load(session: Session, big: bool) -> None:
    load_demo_supply(session, NOW, big=big)
    load_demo_exposure(session, NOW, big=big, settings=make_settings())
    session.flush()


def counts(session: Session) -> list[int]:
    return [session.scalar(select(func.count()).select_from(t)) or 0 for t in TABLES]


@pytest.mark.parametrize("big", [True, False])
def test_every_page_has_something_to_show(
    session_factory: sessionmaker[Session], big: bool
) -> None:
    session = session_factory()
    load(session, big)

    items, _, by_code = review(session, code=None, project_id=None, now=NOW)
    assert set(by_code) == {"lookalike", "unknown_registry", "install_script", "unpinned", "new",
                            "version_changed"}  # fmt: skip
    assert (items[0].package, items[0].project) == ("loadash", "Returns app")
    assert not [i for i in items if i.package.startswith("@corp-demo")]  # its registry is approved

    tools = remote_tools(session, days=30, limit=1000, now=NOW)
    assert (tools.approved, tools.unapproved) == ((2, 3) if big else (1, 1))

    assets = infrastructure(session, kind=None, now=NOW)
    found = {f.code for a in assets.items for f in a.findings}
    assert found == {"no_owner", "no_logs", "logs_stopped", "internet_facing", "known_exploited"}
    assert len(assets.items) == (9 if big else 4)

    people = people_risk(session, level=None, page=1, page_size=50, now=NOW)
    assert people.by_level == ({"high": 4, "medium": 4, "low": 4} if big else
                               {"high": 2, "medium": 1, "low": 2})  # fmt: skip
    codes = {s.code for p in people.items for s in p.judgement.signals}
    assert len(codes) == (6 if big else 3)
    assert {p.record.review for p in people.items} == (
        {"none", "checking", "cleared"} if big else {"none", "checking"}
    )


def test_a_second_load_doubles_nothing_and_the_purge_takes_it_all(
    session_factory: sessionmaker[Session],
) -> None:
    session = session_factory()
    load(session, True)
    first = counts(session)
    assert all(first)
    load(session, True)
    again = counts(session)
    assert again == first
    PurgeRepository(session).delete_dataset("synthetic", None)
    assert counts(session) == [0] * len(TABLES)


def test_the_demo_phone_numbers_are_the_ones_kept_free_for_examples() -> None:
    phones = [p.get("phone") for p in (*demo_exposure._SMALL_PEOPLE, *demo_exposure._MORE_PEOPLE)]
    assert all("555" in p for p in phones if p)
