"""The guided demo (UI-14): play a scenario in an organization of its own, and clean up again.

The organization has a fixed id, so nothing here ever touches another one, whatever it is called.
It is made by the first start and removed by a reset, unless somebody was given an account in it.
Scenarios add up: each is written once, and starting one again shows what is there already. After a
reset they are played anew, ending a few minutes before now.

What playbooks do depends on TRUSTGRID_ACTION_MODE, as for any other incident:

* `dry_run` (the default): nothing starts.
* `approval`: the playbooks that fit wait in the list of runs until a person approves them.
* `auto`: those marked automatic start at once, inside the usual limits.

They act on simulated targets, which a start makes in the demo's own organization. A real system
is out of reach: a live run never starts by itself, and the demo is refused while its organization
has a connection to one. A reset removes the runs together with everything else.
"""

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from functools import cache

from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.audit.recorder import AuditActor, bind_actor, record
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.datagen.demo_response import seed_simulated_targets
from trustgrid.datagen.generator import run_script
from trustgrid.datagen.scenarios import CATALOG
from trustgrid.db.guided_repository import GuidedRepository
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.guided import ORGANIZATION_ID as ORGANIZATION_ID
from trustgrid.incidents.detection import Rules
from trustgrid.response.units import scoped
from trustgrid.scenarios.estate import ids_for
from trustgrid.scenarios.play import Played, play
from trustgrid.schemas.organization import Organization

NAME = "Guided demo"
KEEPS_IT = {"users", "dataset_purges"}  # an account in it, and the record of a purge
_turn = threading.Lock()  # one start or reset at a time; always taken before bulk_write_lock


@dataclass(frozen=True)
class State:
    reason: str | None  # why it cannot run
    organization_id: str | None
    played: list[str]


@cache
def _last_events() -> dict[str, str]:
    """Scenario -> the id its last event has when it is played here."""
    found = {}
    for scenario_id in CATALOG:
        script = run_script(scenario_id)
        last = max((*script.attack_events, *script.benign_events), key=lambda e: e.ts)
        found[scenario_id] = ids_for(ORGANIZATION_ID, scenario_id)(last.id)
    return found


def _reason(session: Session, settings: Settings) -> str | None:
    """Why it cannot be started."""
    if settings.env == "prod":
        return "This is a production server, so made-up events are not loaded"
    if settings.real_data_mode:
        return "Real-data mode is on, so made-up events are not loaded"
    return _in_the_way(session)


def _in_the_way(session: Session) -> str | None:
    """Why neither a start nor a reset may touch the organization. Production and real-data
    mode are no reason against a reset: a demo from before must be possible to remove."""
    repository = GuidedRepository(session, ORGANIZATION_ID)
    organization = OrganizationRepository(session).get(ORGANIZATION_ID)
    if organization is None:
        if repository.name_taken(NAME):
            return f'Another organization is called "{NAME}". Rename it to use the demo'
        return None
    if not organization.active:
        return f'The organization "{organization.name}" is switched off'
    if found := repository.not_generated():
        where = ", ".join(name.replace("_", " ") for name in found)
        return (
            f'The organization "{organization.name}" holds data that the demo did not make '
            f"({where}). Remove it first"
        )
    return None


def state(session: Session, settings: Settings) -> State:
    with scoped(session, ORGANIZATION_ID):  # whichever one the caller has chosen
        exists = OrganizationRepository(session).get(ORGANIZATION_ID) is not None
        played: list[str] = []
        if exists:
            last = _last_events()
            there = GuidedRepository(session, ORGANIZATION_ID).stored_events(last.values())
            played = [scenario_id for scenario_id, event_id in last.items() if event_id in there]
        return State(_reason(session, settings), ORGANIZATION_ID if exists else None, played)


@contextmanager
def _one_at_a_time() -> Iterator[None]:
    """Whoever comes second is told so and does not wait: every request that waits holds a thread
    of the server, and enough of them would leave none for anybody else."""
    if not _turn.acquire(blocking=False):
        raise ConflictError("The demo is busy. Try again in a moment")
    try:
        yield
    finally:
        _turn.release()


@contextmanager
def _writing(
    sessions: Callable[[], Session],
    actor: AuditActor,
    refused: Callable[[Session], str | None],
) -> Iterator[Session]:
    """A transaction in the demo's organization, unless there is a reason against it."""
    with bulk_write_lock, sessions() as session:
        scope_session(session, ORGANIZATION_ID)
        bind_actor(session, actor)
        if (reason := refused(session)) is not None:
            raise ConflictError(reason)
        yield session
        session.commit()


def start(
    sessions: Callable[[], Session],
    settings: Settings,
    scenario_id: str,
    rules: Rules,
    *,
    now: datetime,
    actor: AuditActor,
) -> Played:
    """The caller must not hold a database connection meanwhile (see `start_demo`)."""
    if scenario_id not in CATALOG:
        raise NotFoundError("No such scenario")

    def refused(session: Session) -> str | None:
        return _reason(session, settings)

    with _one_at_a_time():
        with _writing(sessions, actor, refused) as session:
            organizations = OrganizationRepository(session)
            if organizations.get(ORGANIZATION_ID) is None:
                organizations.add(Organization(id=ORGANIZATION_ID, name=NAME))
                record(
                    session,
                    "organization.created",
                    target_type="organization",
                    target_id=ORGANIZATION_ID,
                    after={"name": NAME, "active": True},
                )
            # Before detection opens an incident, or a playbook would find nothing to act on.
            seed_simulated_targets(session, ORGANIZATION_ID, now)
        played = play(sessions, settings, ORGANIZATION_ID, scenario_id, rules, now=now, actor=actor)
        with _writing(sessions, actor, refused) as session:
            record(
                session,
                "demo.started",
                target_type="scenario",
                target_id=scenario_id,
                after={
                    "events": played.events,
                    "new_alerts": played.new_alerts,
                    "incidents": len(played.incident_ids),
                },
            )
    return played


def reset(sessions: Callable[[], Session], settings: Settings, *, actor: AuditActor) -> None:
    """Remove everything the demo made, and the checks that were recorded in its organization.
    Without its organization there is nothing to do. The caller must not hold a database connection
    meanwhile."""
    with _one_at_a_time(), _writing(sessions, actor, _in_the_way) as session:
        if OrganizationRepository(session).get(ORGANIZATION_ID) is None:
            return
        played = state(session, settings).played
        GuidedRepository(session, ORGANIZATION_ID).delete_verifications()
        # The session is limited to the organization, and so is everything this deletes.
        identities, _, events = PurgeRepository(session).delete_dataset("synthetic", None)
        session.flush()
        repository = GuidedRepository(session, ORGANIZATION_ID)
        left = set(repository.still_used_by())
        if unknown := left - KEEPS_IT:  # rather nothing than half of it
            raise RuntimeError(f"the demo could not be removed from {sorted(unknown)}")
        record(
            session,
            "demo.reset",
            target_type="organization",
            target_id=ORGANIZATION_ID,
            before={"played": played},
            after={
                "events_deleted": events,
                "identities_deleted": identities,
                "organization_removed": not left,
            },
        )
        if not left:
            session.flush()
            repository.remove_organization()
