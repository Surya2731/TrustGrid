"""Asking for a run, approving it and rejecting it (RSP-01, RSP-03). The caller commits, and then
starts what was approved (engine.py, worker.py).

A run that a person asks for always waits for a person to approve it, whatever the playbook says:
`auto` is about the runs that start on their own when an incident opens (automatic.py).
"""

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import actor_of
from trustgrid.core.config import Settings
from trustgrid.core.errors import (
    ConflictError,
    ForbiddenError,
    InvalidRequestError,
    NotFoundError,
)
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import IncidentRecord, PlaybookRunRecord
from trustgrid.db.response_repository import ResponseRepository, run_reference
from trustgrid.response.adapters import Registry
from trustgrid.response.guardrails import Verdict, judge
from trustgrid.response.live import look as real
from trustgrid.response.live.side import Side, refuse_unless_on
from trustgrid.response.plan import MAX_ROWS, Plan, dry_rows, make_plan, stored_rows
from trustgrid.response.playbook import Playbook
from trustgrid.response.stop import Brake, StoppedError
from trustgrid.response.store import Entry, PlaybookStore
from trustgrid.response.targets import Case
from trustgrid.response.trail import record
from trustgrid.response.units import scoped

if TYPE_CHECKING:  # it imports this file
    from trustgrid.response.engine import Engine

DRY_ONLY = (
    "Nothing can be changed: TRUSTGRID_ACTION_MODE is dry_run. Ask for a dry run, or set it to "
    "approval"
)
# The accounts saved under Settings (settings/service.py): until they are read, nothing may act.
NOT_READY = (
    "The protected accounts could not be read yet, so nothing may act. Try again in a moment, or "
    "save them again under Settings."
)
DRY_RUN_COUNTS = timedelta(hours=24)  # a run on real systems needs a dry run this recent


def refuse_in_dry_run_mode(settings: Settings) -> None:
    if settings.action_mode == "dry_run":
        raise ConflictError(DRY_ONLY, details={"action_mode": settings.action_mode})


def many(n: int, one: str) -> str:
    return f"{n} {one}{'' if n == 1 else 's'}"


def case_of(session: Session, incident: IncidentRecord) -> Case:
    return Case(incident, ResponseRepository(session).alert_rules(incident.id))


def log(session: Session, incident_id: str | None, text: str, at: datetime) -> None:
    """Tell the incident's story, as whoever the session acts for."""
    repository = IncidentRepository(session)
    incident = None if incident_id is None else repository.incident(incident_id)
    if incident is not None:
        repository.log(incident, "note", text, at, actor_of(session).email)


def facts_of(run: PlaybookRunRecord) -> dict[str, Any]:
    """What the audit log says of a run. No account names: an entry can never be deleted."""
    return {
        "reference": run_reference(run.number),
        "playbook": run.playbook_id,
        "version": run.playbook_version,
        "incident_id": run.incident_id,
        "affected": run.affected,
        "dry_run": run.dry_run,
        **({"live": True} if run.live else {}),
    }


def verdict_on(
    session: Session, settings: Settings, organization_id: str, plan: Plan, now: datetime
) -> Verdict:
    return judge(
        session,
        settings,
        organization_id,
        now,
        protected=plan.protected,
        notes=plan.notes,
        affected=plan.affected,
        actions=plan.actions,
        too_many_alerts=plan.too_many_alerts,
    )


def new_run(
    playbook: Playbook, version: str, incident: IncidentRecord, plan: Plan, now: datetime
) -> dict[str, Any]:
    """The columns every new run has."""
    return {
        "playbook_id": playbook.id,
        "playbook_name": playbook.name,
        "playbook_version": version,
        "incident_id": incident.id,
        "dry_run": False,
        "started_by_rule": False,
        "affected": plan.affected,
        "blocked_reasons": [],
        "created_at": now,
        "synthetic": incident.synthetic,
    }


@dataclass(frozen=True)
class Looked:
    """What the real systems had for a playbook, and the questions that were asked."""

    incident_id: str
    version: str
    questions: list[real.Question]
    rows: list[real.LiveRow]


class RunService:
    """`ready` says whether the protected accounts are known. `side` is the way to the real
    systems; without it there is none."""

    def __init__(
        self,
        session: Session,
        settings: Settings,
        store: PlaybookStore,
        adapters: Registry,
        *,
        ready: Callable[[], bool] = lambda: True,
        side: Side | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._store = store
        self._adapters = adapters
        self._ready = ready
        self._side = side
        self._repository = ResponseRepository(session)
        self._incidents = IncidentRepository(session)

    def _playbook(self, playbook_id: str) -> tuple[Entry, Playbook]:
        entry = self._store.get(playbook_id)
        if entry is None:
            raise NotFoundError("Playbook not found")
        if entry.playbook is None:
            raise ConflictError(
                "This playbook cannot run until its file is fixed",
                details={"file": entry.file, "problem": entry.problem},
            )
        return entry, entry.playbook

    def _plan(self, playbook: Playbook, incident: IncidentRecord) -> Plan:
        return make_plan(
            self._session,
            self._settings,
            self._adapters,
            playbook,
            case_of(self._session, incident),
        )

    def _may_act(self) -> None:
        """Refuse what changes something while it must not. Call it before anything is written:
        reading the protected accounts uses a transaction of its own."""
        refuse_in_dry_run_mode(self._settings)
        if (why := Brake(lambda: nullcontext(self._session)).why()) is not None:
            raise StoppedError(why)
        if not self._ready():
            raise ConflictError(NOT_READY)

    # The real systems ---------------------------------------------------------------------------
    def look(self, playbook_id: str, incident_id: str, *, dry_run: bool) -> Looked:
        """Ask the real systems what this would act on. Call it before `ask`, with no lock held:
        it takes as long as they do, and ends the caller's transaction, which has read only."""
        entry, playbook = self._playbook(playbook_id)
        incident = self._incidents.incident(incident_id)
        if incident is None:
            raise NotFoundError("Incident not found")
        if not dry_run:
            self._may_act()
        refuse_unless_on(self._settings)
        if self._side is None:
            raise ConflictError("There is no way to a real system here")
        if (why := self._side.brake.why(self._session)) is not None:  # also of a dry run
            raise StoppedError(why)
        if incident.synthetic:
            raise ConflictError(
                "This incident is made up. Its names could be those of real accounts by accident, "
                "so it never acts on real systems: use the simulated ones"
            )
        if incident.status == "closed" and not dry_run:
            raise ConflictError("The incident is closed: reopen it to act on it")
        with scoped(self._session, incident.organization_id):
            case = case_of(self._session, incident)
            asked = real.questions(self._session, self._adapters, playbook, case)
            connections = real.connections_for(self._session, incident.organization_id, asked)
        self._session.rollback()
        return Looked(incident_id, entry.version, asked, real.look(self._side, connections, asked))

    def look_again(self, run_id: str) -> Looked | None:
        """The same for a run that is to be approved. None: it is not one on real systems."""
        run = _waiting(self._session, run_id)
        if not run.live:
            return None
        if run.incident_id is None:
            raise ConflictError("The incident of this run no longer exists. Reject this run")
        return self.look(run.playbook_id, run.incident_id, dry_run=False)

    def _real_plan(self, playbook: Playbook, incident: IncidentRecord, looked: Looked) -> Plan:
        """The plan from what was found, if the incident still asks for the same."""
        case = case_of(self._session, incident)
        asked = real.questions(self._session, self._adapters, playbook, case)
        if asked != looked.questions:
            raise ConflictError("The incident changed at this moment. Try again")
        real.connections_for(self._session, incident.organization_id, asked)
        return real.make_plan(self._session, self._settings, case, looked.rows)

    def _needs_a_dry_run(
        self, plan: Plan, incident: IncidentRecord, entry: Entry, now: datetime
    ) -> None:
        """Somebody must have seen what the real systems have, and that must still be it."""
        runs = LiveRepository(self._session).dry_runs(
            incident.organization_id, incident.id, entry.id, entry.version, now - DRY_RUN_COUNTS
        )
        if any(real.same_things(plan, self._repository.actions(run.id)) for run in runs):
            return
        why = (
            "What this would act on is not what the last dry run on the real systems found"
            if runs
            else "There was no dry run on the real systems for this playbook and this incident in "
            "the last 24 hours"
        )
        raise ConflictError(
            f"{why}. Do a dry run on the real systems first", details={"needs_dry_run": True}
        )

    def ask(
        self,
        playbook_id: str,
        incident_id: str,
        now: datetime,
        *,
        dry_run: bool,
        looked: Looked | None = None,
    ) -> PlaybookRunRecord:
        """`looked`: what `look` found, for a run on the real systems."""
        entry, playbook = self._playbook(playbook_id)
        found = self._incidents.incident(incident_id)
        if found is None:
            raise NotFoundError("Incident not found")
        if not dry_run:
            self._may_act()
        if looked is not None:
            refuse_unless_on(self._settings)
            if (looked.incident_id, looked.version) != (incident_id, entry.version):
                raise ConflictError("The playbook changed at this moment. Try again")
        with scoped(self._session, found.organization_id):
            self._incidents.hold(found.organization_id)
            incident = self._incidents.incident(incident_id)
            if incident is None:
                raise NotFoundError("Incident not found")
            if incident.status == "closed" and not dry_run:
                raise ConflictError("The incident is closed: reopen it to act on it")
            if looked is None:
                plan = self._plan(playbook, incident)
            else:
                plan = self._real_plan(playbook, incident, looked)
            if len(plan.rows) > MAX_ROWS:
                raise ConflictError(
                    f"This would take {len(plan.rows)} steps. One run takes at most {MAX_ROWS}",
                    details={"steps": len(plan.rows), "limit": MAX_ROWS},
                )
            if looked is not None and not dry_run:
                self._needs_a_dry_run(plan, incident, entry, now)
            verdict = verdict_on(self._session, self._settings, found.organization_id, plan, now)
            if looked is not None:
                rows = real.dry_rows(plan, now) if dry_run else real.live_rows(plan, "waiting")
            else:
                rows = (
                    dry_rows(plan, self._adapters, now) if dry_run else stored_rows(plan, "waiting")
                )
            run = self._repository.add_run(
                found.organization_id,
                {
                    **new_run(playbook, entry.version, incident, plan, now),
                    "dry_run": dry_run,
                    "live": looked is not None,
                    "status": "done" if dry_run else "waiting_approval",
                    "blocked_reasons": verdict.reasons,
                    "requested_by": actor_of(self._session).email,
                    "started_at": now if dry_run else None,
                    "finished_at": now if dry_run else None,
                },
                rows,
            )
            if not dry_run:
                text = (
                    f"{run_reference(run.number)} {playbook.name} asked for and waiting for "
                    f"approval: {many(plan.affected, 'target')}"
                    f"{' in the real systems' if looked is not None else ''}"
                )
                log(self._session, incident_id, text, now)
            record(
                self._session,
                "playbook.run_requested",
                target_type="playbook_run",
                target_id=run.id,
                after={**facts_of(run), "status": run.status},
            )
            return run

    def approve(
        self, run_id: str, now: datetime, looked: Looked | None = None
    ) -> PlaybookRunRecord:
        """Let it start. Of all who approve or reject at the same moment, one is heard. `looked`:
        what `look_again` found."""
        organization_id = _run(self._session, run_id).organization_id
        self._may_act()
        with scoped(self._session, organization_id):
            self._incidents.hold(organization_id)
            run = _waiting(self._session, run_id)
            self._same_plan(run, looked, now)
            who = actor_of(self._session)
            values = {"decided_by": who.email, "decided_at": now, "started_at": None}
            _decide(self._session, run, "running", values)
            record(
                self._session,
                "playbook.run_approved",
                target_type="playbook_run",
                target_id=run_id,
                before={"status": "waiting_approval"},
                after={**facts_of(run), "status": "running"},
            )
        return run

    def _same_plan(self, run: PlaybookRunRecord, looked: Looked | None, now: datetime) -> None:
        """What is approved is what was shown. Anything else has to be asked for again."""

        def ask_again(why: str) -> ConflictError:
            return ConflictError(f"{why}. Reject this run and ask for a new one")

        entry = self._store.get(run.playbook_id)
        if entry is None or entry.playbook is None or entry.version != run.playbook_version:
            raise ask_again("The playbook was changed since this run was asked for")
        incident = None if run.incident_id is None else self._incidents.incident(run.incident_id)
        if incident is None:
            raise ask_again("The incident of this run no longer exists")
        if incident.status == "closed":
            raise ConflictError("The incident was closed: reopen it, or reject this run")
        stored = self._repository.actions(run.id)
        if run.live:
            refuse_unless_on(self._settings)
            if looked is None or (looked.incident_id, looked.version) != (
                run.incident_id, entry.version,
            ):  # fmt: skip
                raise ConflictError("The real systems have to be looked at first. Try again")
            plan = self._real_plan(entry.playbook, incident, looked)
            same = real.same_things(plan, stored)
        else:
            plan = self._plan(entry.playbook, incident)
            same = plan.same_as(stored)
        if not same:
            raise ask_again("What this run would act on has changed since it was asked for")
        if not {note for note, _ in plan.notes} <= set(run.blocked_reasons):
            raise ask_again("There is a new reason not to do this since it was asked for")
        if run.live:
            self._needs_a_dry_run(plan, incident, entry, now)
            # Every step is compared with what the systems call the account now, not when the run
            # was asked for.
            for row, action in zip(plan.rows, stored, strict=True):
                if isinstance(row, real.LiveRow) and row.real is not None and row.skip is None:
                    self._repository.change_action(action.id, {"before": row.held(row.real.state)})


def reject(session: Session, run_id: str, reason: str, now: datetime) -> None:
    """Nothing of the run is done. The caller commits."""
    why = reason.strip()
    if not why:
        raise InvalidRequestError("Say why the run is rejected")
    organization_id = _run(session, run_id).organization_id
    with scoped(session, organization_id):
        IncidentRepository(session).hold(organization_id)
        _reject(session, _waiting(session, run_id), why, now)


def _reject(
    session: Session,
    run: PlaybookRunRecord,
    why: str,
    now: datetime,
    action: str = "playbook.run_rejected",
    word: str = "rejected",
) -> None:
    values = {
        "decided_by": actor_of(session).email,
        "decided_at": now,
        "decision_reason": why,
        "finished_at": now,
    }
    _decide(session, run, "rejected", values)
    ResponseRepository(session).end_waiting(run.id, f"The run was {word}")
    text = f"{run_reference(run.number)} {run.playbook_name} {word}: {why}"
    log(session, run.incident_id, text, now)
    record(
        session,
        action,
        target_type="playbook_run",
        target_id=run.id,
        before={"status": "waiting_approval"},
        after={**facts_of(run), "status": "rejected", "reason_given": True},
    )


def stop_run(
    session: Session, engine: "Engine", run_id: str, reason: str, now: datetime, *, approver: bool
) -> None:
    """A waiting run is rejected: whoever asked for it may take it back, and so may an `approver`.
    A running one ends after the step that is being done, and only an approver may do that. Call
    it with the lock for writing held, and commit."""
    why = reason.strip()
    if not why:
        raise InvalidRequestError("Say why the run is stopped")
    organization_id = _run(session, run_id).organization_id
    with scoped(session, organization_id):
        IncidentRepository(session).hold(organization_id)
        run = _run(session, run_id)
        waiting = run.status == "waiting_approval"
        if not approver and not (waiting and run.requested_by == actor_of(session).email):
            raise ForbiddenError
        if waiting:
            _reject(session, run, why, now, "playbook.run_stopped", "stopped before it began")
            return
        if run.status != "running":
            raise ConflictError(
                f"This run is over already: it is {run.status.replace('_', ' ')}",
                details={"status": run.status},
            )
        who = actor_of(session).email
        user = None if who is None else ResponseRepository(session).user(who)
        # The steps say it to everybody who sees the run. An organization is not told who works
        # for the platform; the incident's story and the audit log have the name.
        own = user is not None and user.organization_id == organization_id
        shown = f"stopped by {who if own else 'the platform team'}: {why}"
        engine.halt(run_id, shown)
        log(session, run.incident_id, f"{run_reference(run.number)} {run.playbook_name} {shown}",
            now)  # fmt: skip
        record(
            session,
            "playbook.run_stopped",
            target_type="playbook_run",
            target_id=run_id,
            before={"status": "running"},
            after={**facts_of(run), "status": "running", "reason_given": True},
        )


def _run(session: Session, run_id: str) -> PlaybookRunRecord:
    run = ResponseRepository(session).run(run_id)
    if run is None:
        raise NotFoundError("Run not found")
    return run


def _waiting(session: Session, run_id: str) -> PlaybookRunRecord:
    run = _run(session, run_id)
    if run.status != "waiting_approval":
        message = f"This run is not waiting for approval: it is {run.status.replace('_', ' ')}"
        if run.status == "blocked":
            message = (
                "This automatic run was blocked and cannot be approved. Ask for the playbook by "
                "hand: that run can"
            )
        raise ConflictError(message, details={"status": run.status})
    return run


def _decide(session: Session, run: PlaybookRunRecord, status: str, values: dict[str, Any]) -> None:
    if not ResponseRepository(session).change_run(
        run.id, "waiting_approval", {"status": status, **values}
    ):
        raise ConflictError("Somebody else decided on this run at the same moment")
