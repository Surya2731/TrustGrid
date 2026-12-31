"""PLT-04: the attack stories that are played into the demo organizations."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy import select

from helpers import make_app
from incident_helpers import detect
from trustgrid.audit.recorder import SYSTEM
from trustgrid.datagen.demo import load_everything
from trustgrid.datagen.demo_stories import LOOSE_ENDS, STORIES, Story, load_demo_stories
from trustgrid.datagen.scenarios import REGISTRY
from trustgrid.db.models import AlertRecord, IncidentRecord, OrganizationRecord
from trustgrid.db.session import session_scope
from trustgrid.db.tenancy import scope_session
from trustgrid.scenarios.guard import WITHOUT_SCENARIO
from trustgrid.scenarios.play import play
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def demo() -> FastAPI:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_everything(session, NOW, seed=42, profile="small", scenario="SC-01")
    return app


def by_organization(app: FastAPI, model: Any) -> dict[str, list[Any]]:
    with session_scope(app.state.session_factory) as session:
        names = {o.id: o.name for o in session.scalars(select(OrganizationRecord))}
        found: dict[str, list[Any]] = {name: [] for name in names.values()}
        for row in session.scalars(select(model)):
            found[names[row.organization_id]].append(row)
        session.expunge_all()
    return found


def test_plt_04_every_demo_organization_has_a_readable_number_of_mixed_incidents(
    demo: FastAPI,
) -> None:
    cases = by_organization(demo, IncidentRecord)
    assert set(cases) == set(STORIES)
    for name, rows in cases.items():
        assert 20 <= len(rows) <= 35, name
        assert {i.status for i in rows} == {"open", "investigating", "contained", "closed"}
        assert len(Counter(i.severity for i in rows)) >= 2
        assert all(i.synthetic for i in rows)
        latest = [i.updated_at for i in rows] + [i.closed_at for i in rows if i.closed_at]
        assert max(latest) <= NOW  # nobody has worked in the future


def test_plt_04_each_demo_organization_tells_other_stories(demo: FastAPI) -> None:
    told = [story.scenario for stories in STORIES.values() for story in stories]
    assert len(told) == len(set(told))
    assert set(told) <= {*REGISTRY, LOOSE_ENDS}
    rules = {n: {a.rule_id for a in rows} for n, rows in by_organization(demo, AlertRecord).items()}
    assert {"DR-004", "DR-012", "DR-024", "DR-026B", "DR-030"} <= rules["Default"]
    assert {"DR-014", "DR-015", "DR-018", "DR-022", "DR-027"} <= rules["Northwind Traders"]
    assert {"DR-006", "DR-014B", "DR-019", "DR-020"} <= rules["Contoso Health"]
    # What no scenario shows, the demo does.
    assert WITHOUT_SCENARIO.keys() <= rules["Contoso Health"]
    assert "DR-015" not in rules["Default"] | rules["Contoso Health"]
    assert "DR-029" in rules["Northwind Traders"]


def test_plt_04_the_demo_shows_every_label_an_incident_can_have(demo: FastAPI) -> None:
    labels = {
        name: {label for i in rows for label in i.labels}
        for name, rows in by_organization(demo, IncidentRecord).items()
    }
    assert {"ransomware", "fast_exfiltration"} <= labels["Northwind Traders"]
    assert "data_extortion" in labels["Contoso Health"]


def test_plt_04_detection_after_the_stories_finds_nothing_more(demo: FastAPI) -> None:
    cases = by_organization(demo, IncidentRecord).values()
    for organization_id in {row.organization_id for rows in cases for row in rows}:
        counts = detect(demo, organization_id, now=NOW + timedelta(minutes=5), days=90)
        assert (counts.new_alerts, counts.updated_alerts, counts.new_incidents) == (0, 0, 0)


def test_plt_04_playing_a_story_that_the_demo_already_tells_adds_nothing(demo: FastAPI) -> None:
    done = play(
        demo.state.session_factory, demo.state.settings, DEFAULT, "SC-01", [], now=NOW, actor=SYSTEM
    )
    assert (done.events, done.new_alerts) == (0, 0)
    assert done.incident_ids  # and says where to look


@pytest.mark.parametrize("hour", [0, 7, 23])
def test_plt_04_the_stories_end_before_now_at_any_time_of_day(hour: int) -> None:
    app = make_app()
    now = NOW.replace(hour=hour, minute=1)
    with session_scope(app.state.session_factory) as session:
        for stories in STORIES.values():
            scope_session(session, DEFAULT)
            assert load_demo_stories(session, now, stories)


def test_plt_04_a_story_that_would_end_in_the_future_is_refused() -> None:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        scope_session(session, DEFAULT)
        with pytest.raises(ValueError, match="does not end before now"):
            load_demo_stories(session, NOW, [Story("SC-03", 0)])
