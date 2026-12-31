"""Playbooks that start on their own when an incident opens or gets worse (RSP-03).

`on_incident` is called inside detection's own transaction. So it is quick, it only writes down
that a run may start (the worker starts it after the commit), and whatever goes wrong in it is
undone and logged: a playbook must never cost us an alert.

A playbook runs once for an incident. It is looked at again each time the incident gets worse, so
one that did not fit before, or that found nothing to act on, still starts later. A run that was
blocked, rejected or asked for by a person counts: from then on a person decides, by asking for the
playbook by hand and having it approved.
"""

from contextlib import nullcontext
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import SYSTEM, actor_of, bind_actor
from trustgrid.core.config import Settings, get_settings
from trustgrid.core.logging import get_logger
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.response_repository import ResponseRepository, run_reference
from trustgrid.response.adapters import Registry, load_adapters
from trustgrid.response.plan import MAX_ROWS, Plan, make_plan, stored_rows
from trustgrid.response.playbook import Playbook
from trustgrid.response.runs import case_of, facts_of, log, many, new_run, verdict_on
from trustgrid.response.stop import Brake
from trustgrid.response.store import PlaybookStore
from trustgrid.response.targets import Case
from trustgrid.response.trail import record
from trustgrid.response.units import scoped

logger = get_logger("trustgrid.response")


def on_incident(
    session: Session,
    incident_id: str,
    *,
    settings: Settings | None = None,
    playbooks: PlaybookStore | None = None,
    now: datetime | None = None,
) -> list[str]:
    """Start, or ask approval for, the automatic playbooks that fit the incident as it is now.
    Returns the ids of the runs it wrote. The caller commits. Never raises."""
    try:
        settings = settings or get_settings()
        if settings.action_mode == "dry_run":
            return []
        store = playbooks or PlaybookStore.of(settings)
        waiting = [(e.playbook, e.version) for e in store.automatic() if e.playbook is not None]
        if not waiting:
            return []
        before = actor_of(session)
        bind_actor(session, SYSTEM)  # not whoever pressed the button that ran detection
        try:
            return _start(session, incident_id, settings, waiting, now or datetime.now(UTC))
        finally:
            bind_actor(session, before)
    except Exception as error:  # noqa: BLE001 - see above; the kind only, never the text
        logger.error("playbooks_not_started", incident_id=incident_id, kind=type(error).__name__)
        return []


def _start(
    session: Session,
    incident_id: str,
    settings: Settings,
    playbooks: list[tuple[Playbook, str]],
    now: datetime,
) -> list[str]:
    incidents = IncidentRepository(session)
    incident = incidents.incident(incident_id)
    if incident is None or incident.status not in ("open", "investigating"):
        return []
    started = []
    with scoped(session, incident.organization_id):
        case = case_of(session, incident)
        fitting = [(p, v) for p, v in playbooks if p.trigger.fits(case.facts)]
        if not fitting:
            return []
        incidents.hold(incident.organization_id)
        handled = ResponseRepository(session).handled(incident_id)
        adapters = load_adapters()
        for playbook, version in fitting:
            if playbook.id in handled:
                continue
            try:
                with session.begin_nested():  # one that fails takes nothing else with it
                    run_id = _one(session, settings, adapters, playbook, version, case, now)
            except Exception as error:  # noqa: BLE001 - as above
                logger.error(
                    "playbook_not_started",
                    incident_id=incident_id,
                    playbook_id=playbook.id,
                    kind=type(error).__name__,
                )
                continue
            if run_id is not None:
                started.append(run_id)
    return started


def _say_why_not(
    session: Session, playbook: Playbook, plan: Plan, incident_id: str, now: datetime
) -> None:
    """One that fits and has nothing to act on is told of, once for each reason. No names: who may
    read them sees them in a dry run."""
    steps = [r for r in plan.rows if r.kind != "none"]
    if any(r.target is not None and r.record is None for r in steps):
        why = "what it would act on was not found in the simulated systems"
    elif any(r.record is not None for r in steps):
        why = "what it found is not something it may act on"
    else:
        why = "the incident has nothing it could act on, or the conditions of its steps do not hold"
    text = (
        f"{playbook.id} {playbook.name} fits this incident but did not start: {why}. A dry run of "
        "it shows each step. It is tried again when the incident grows"
    )
    if not ResponseRepository(session).is_noted(incident_id, text):
        log(session, incident_id, text, now)
        logger.info("playbook_found_nothing", incident_id=incident_id, playbook_id=playbook.id)


def _one(
    session: Session,
    settings: Settings,
    adapters: Registry,
    playbook: Playbook,
    version: str,
    case: Case,
    now: datetime,
) -> str | None:
    incident = case.incident
    plan = make_plan(session, settings, adapters, playbook, case)
    if not plan.affected and not plan.protected and not plan.only_messages:
        _say_why_not(session, playbook, plan, incident.id, now)
        return None  # look again when the incident grows: a run would use up its one chance
    verdict = verdict_on(session, settings, incident.organization_id, plan, now)
    if len(plan.rows) > MAX_ROWS:
        verdict.add(f"It would take {len(plan.rows)} steps, more than the {MAX_ROWS} of one run")
    if (stopped := Brake(lambda: nullcontext(session)).why()) is not None:
        verdict.add(stopped)
    if settings.action_mode == "approval" and stopped is None:
        status = "blocked" if len(plan.rows) > MAX_ROWS else "waiting_approval"
    else:
        status = "blocked" if verdict.reasons else "running"
    rows = (
        stored_rows(plan, "skipped", "The run was blocked")
        if status == "blocked"
        else stored_rows(plan, "waiting")
    )
    run = ResponseRepository(session).add_run(
        incident.organization_id,
        {
            **new_run(playbook, version, incident, plan, now),
            "started_by_rule": True,
            "status": status,
            "blocked_reasons": verdict.reasons,
            "finished_at": now if status == "blocked" else None,
        },
        rows,
    )
    name = f"{run_reference(run.number)} {playbook.name}"
    if status == "blocked":
        text = (
            f"{name} did not start on its own and needs a person: {'; '.join(verdict.summary)}. "
            f"Ask for {playbook.id} by hand to have it approved"
        )
    elif status == "running":
        text = f"{name} started on its own: {many(plan.affected, 'target')}"
    else:
        text = f"{name} is waiting for approval: {many(plan.affected, 'target')}"
    log(session, incident.id, text, now)
    record(
        session,
        "playbook.run_blocked" if status == "blocked" else "playbook.run_requested",
        target_type="playbook_run",
        target_id=run.id,
        after={**facts_of(run), "status": status, "automatic": True, "reasons": verdict.summary},
    )
    logger.info("playbook_run_written", run_id=run.id, playbook_id=playbook.id, status=status)
    return run.id
