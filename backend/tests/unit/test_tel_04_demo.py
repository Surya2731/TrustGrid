"""TEL-04, RSP-05 and RSP-06: the demo has real incidents to look at, in every state."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy import func, select

from helpers import add_user, make_app
from incident_helpers import DEFAULT, detect
from trustgrid.datagen.demo import build_demo, load_demo
from trustgrid.datagen.demo_incidents import assign_demo_incidents
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import (
    AlertRecord,
    IncidentActivityRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
)
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.incidents.describe import story
from trustgrid.incidents.metrics import Times, first_week, weekly
from trustgrid.schemas.user import Role

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
TABLES = (AlertRecord, IncidentRecord, IncidentActivityRecord, IncidentEvidenceRecord)


def loaded() -> FastAPI:
    """One estate as every organization of the demo has it, without the attack stories that are
    played on top (test_plt_04_demo_stories.py): SC-01 is one of those now, and not built in."""
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="small", scenario=None))
    return app


@pytest.fixture(scope="module")
def demo() -> FastAPI:
    return loaded()


def rows(app: FastAPI) -> list[Any]:
    with session_scope(app.state.session_factory) as session:
        found = list(session.scalars(select(IncidentRecord).order_by(IncidentRecord.number)))
        session.expunge_all()
        return found


def test_tel_04_the_demo_has_one_incident_on_three_surfaces_that_says_why(demo: FastAPI) -> None:
    [worst] = [i for i in rows(demo) if len(i.surfaces) == 3]
    assert (worst.status, worst.severity) == ("investigating", "critical")
    with session_scope(demo.state.session_factory) as session:
        alerts = [r.alert for r in IncidentRepository(session).alerts_of(worst.id)]
        text = story(worst, alerts, len(alerts))
    assert "Linked by the login dev.rao" in text
    assert "Linked by the address 203.0.113.66" in text


def test_tel_04_the_demo_has_an_unfinished_incident_raised_for_its_surfaces(demo: FastAPI) -> None:
    raised = [i for i in rows(demo) if i.severity != i.base_severity and i.status != "closed"]
    assert [(i.base_severity, i.severity) for i in raised] == [("high", "critical")]


def test_rsp_06_the_demo_has_every_status_with_notes_and_evidence(demo: FastAPI) -> None:
    assert {i.status for i in rows(demo)} == {"open", "investigating", "contained", "closed"}
    with session_scope(demo.state.session_factory) as session:
        kinds = set(session.scalars(select(IncidentActivityRecord.kind)))
        assert {"created", "status", "note", "evidence"} <= kinds
        for model in TABLES:
            assert session.scalar(select(func.count()).select_from(model))
        states = set(session.scalars(select(AlertRecord.status)))
        assert states == {"open", "acknowledged", "dismissed"}
        last = session.scalar(select(func.max(IncidentActivityRecord.at)))
        assert last is not None
        assert last <= NOW  # nobody has worked in the future


def test_rsp_05_the_demo_trend_gets_better(demo: FastAPI) -> None:
    with session_scope(demo.state.session_factory) as session:
        times = [Times(*t) for t in IncidentRepository(session).times(first_week(NOW, 5))]
    weeks = [w.speed for w in weekly(times, NOW, 5)]
    detect_times = [w.mttd_minutes for w in weeks if w.mttd_minutes is not None]
    contain_times = [w.mttr_minutes for w in weeks if w.mttr_minutes is not None]
    assert len(detect_times) == len(contain_times) == 5
    assert detect_times == sorted(detect_times, reverse=True)
    assert contain_times[0] > 2 * contain_times[-1]


def test_tel_09_detection_after_the_demo_was_loaded_finds_nothing_more(demo: FastAPI) -> None:
    counts = detect(demo, now=NOW + timedelta(minutes=5), days=90)
    assert (counts.new_alerts, counts.updated_alerts, counts.new_incidents,
            counts.updated_incidents) == (0, 0, 0, 0)  # fmt: skip


def test_tel_04_the_demo_is_the_same_every_time(demo: FastAPI) -> None:
    def seen(app: FastAPI) -> list[Any]:
        return [(i.number, i.title, i.status, i.severity, i.priority, i.opened_at,
                 i.contained_at, i.closed_at) for i in rows(app)]  # fmt: skip

    assert seen(loaded()) == seen(demo)


def test_rsp_06_demo_incidents_are_given_to_people_who_may_have_them_and_a_purge_takes_all() -> (
    None
):
    app = loaded()
    analyst = add_user(app, email="analyst@demo.test", role=Role.ANALYST)
    add_user(app, email="viewer@demo.test", role=Role.VIEWER)
    with session_scope(app.state.session_factory) as session:
        assign_demo_incidents(session)
    found = rows(app)
    assert {i.assignee_id for i in found} == {analyst, None}
    assert all(i.assignee_id for i in found if i.status != "open")
    assert all(i.synthetic and i.organization_id == DEFAULT for i in found)

    with session_scope(app.state.session_factory) as session:
        PurgeRepository(session).delete_dataset("synthetic", None)
        for model in TABLES:
            assert session.scalar(select(func.count()).select_from(model)) == 0
