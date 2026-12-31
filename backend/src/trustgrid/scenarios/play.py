"""Play a scenario into an organization as made-up data, and run detection on it (PLT-04).

The story is moved in time so that it ends a few minutes ago. Its events get ids that depend only
on the organization and the scenario, so playing it again finds them all there: no second set of
events, and no second set of alerts. After the generated data was purged it can be played anew.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.audit.recorder import AuditActor, bind_actor, record
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.datagen.generator import run_script
from trustgrid.datagen.scenarios import CATALOG
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.repositories import EventRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.incidents.detection import Rules, detect_and_store
from trustgrid.scenarios.estate import ids_for, write_events, write_inventory
from trustgrid.schemas.event import Event

ENDED = timedelta(minutes=3)  # before now: a clock that is a little slow still sees the past


@dataclass(frozen=True)
class Played:
    events: int  # written now; none when it had been played before
    new_alerts: int
    incident_ids: list[str]  # those with this scenario's events, most urgent first


def play(
    sessions: Callable[[], Session],
    settings: Settings,
    organization_id: str,
    scenario_id: str,
    rules: Rules,
    *,
    now: datetime,
    actor: AuditActor,
) -> Played:
    if scenario_id not in CATALOG:
        raise NotFoundError("No such scenario")
    if settings.real_data_mode:
        raise ConflictError("Real-data mode is on, so made-up events are not loaded")
    script = run_script(scenario_id)
    ids = ids_for(organization_id, scenario_id)
    last = max((*script.attack_events, *script.benign_events), key=lambda e: e.ts)
    with bulk_write_lock, sessions() as session:
        scope_session(session, organization_id)
        bind_actor(session, actor)
        before = EventRepository(session).get(ids(last.id))
        # What is left of an earlier play keeps its place in time, and so does what is added to it.
        shift = (now - ENDED if before is None else before.ts) - last.ts
        written = write_events(session, script, shift, ids)
        if written.added:
            write_inventory(session, script, shift, ids, now)
        record(
            session,
            "scenario.played",
            target_type="scenario",
            target_id=scenario_id,
            after={"name": CATALOG[scenario_id].name, "events": written.added},
            organization_id=organization_id,
        )
        session.commit()
    first = min(e.ts for e in written.events)
    # Takes the lock itself, and only while it stores what it found.
    counts = detect_and_store(
        sessions, settings, organization_id, now, rules, first - timedelta(minutes=1)
    )
    with sessions() as session:
        scope_session(session, organization_id)
        found = _incidents_of(session, organization_id, written.events)
    return Played(written.added, counts.new_alerts, found)


def _incidents_of(session: Session, organization_id: str, events: list[Event]) -> list[str]:
    mine = {e.id for e in events}
    times = [e.ts for e in events]
    rows = IncidentRepository(session).alerts_between(organization_id, min(times), max(times))
    cases = {
        incident.id: incident
        for alert, incident in rows
        if incident is not None and mine.intersection(alert.event_ids)
    }
    return [c.id for c in sorted(cases.values(), key=lambda c: (-c.priority, c.number))]
