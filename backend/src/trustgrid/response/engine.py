"""Doing what a run says, step by step, and undoing it (RSP-01, RSP-04).

Of each step first is stored that it begins, then the adapter works with no lock held, then its
result is stored: the new state of the target, the state before and after, and the audit entry, all
in one transaction. So the console can follow a run, and a server that stops in the middle leaves
exactly the steps that were stored. `recover` closes such a run when the server starts again. It is
not taken up where it stopped: by then nobody knows whether it is still wanted.
"""

import threading
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import SYSTEM, AuditActor
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import PlaybookRunRecord, RunActionRecord, SimulatedTargetRecord
from trustgrid.db.response_repository import OVER, ResponseRepository, run_reference
from trustgrid.response.adapters import (
    ActionError,
    Adapter,
    Registry,
    State,
    Target,
    changed_fields,
)
from trustgrid.response.calls import TimedOutError, call
from trustgrid.response.guardrails import Protection
from trustgrid.response.live.side import Side, refuse_unless_on
from trustgrid.response.live.steps import (
    GoneError,
    LiveSteps,
    end_step,
    may_have_changed,
    nobody_knows,
)
from trustgrid.response.marks import (
    by,
    marked,
    marks,
    others,
    owner_of,
    plain,
    released,
    relied_on,
    rely,
    signed,
    waiting_undo,
    with_owner,
    with_waiting,
    without_waiting,
)
from trustgrid.response.plan import Plan, make_plan, target_of
from trustgrid.response.playbook import DEFAULT_TIMEOUT, Playbook, filled
from trustgrid.response.runs import (
    NOT_READY,
    case_of,
    facts_of,
    log,
    many,
    refuse_in_dry_run_mode,
)
from trustgrid.response.stop import Brake
from trustgrid.response.store import PlaybookStore
from trustgrid.response.trail import record
from trustgrid.response.units import Units, held

logger = get_logger("trustgrid.response")
TRIES = 3  # when something else changes the target while the adapter works
_CHANGED = "Something else has changed it since, so it was left as it is"
STOPPED = "The server stopped before this step"
FAILED = ("failed", "timed_out")
AT_ONCE = 2  # runs of one organization, so that its hanging steps do not hold up the others


def _utc() -> datetime:
    return datetime.now(UTC)


def outcome(actions: Iterable[RunActionRecord]) -> str | None:
    """What these steps came to, in words. None when none of them acts on anything."""
    ended = [a.status for a in actions if a.target_kind != "none"]
    if not ended:
        return None
    text = f"{ended.count('done')} of {many(len(ended), 'step')} changed something"
    if already := ended.count("no_change"):
        return f"{text}, {already} found it so already"
    return text if "done" in ended else f"Nothing was contained: {text}"


def audited(state: State) -> State:
    """The state for the audit log, without whose key or grant it is."""
    return {k: v for k, v in state.items() if k != "account"}


class Engine:
    def __init__(
        self,
        settings: Settings,
        store: PlaybookStore,
        adapters: Registry,
        units: Units,
        *,
        clock: Callable[[], datetime] = _utc,
        ready: Callable[[], bool] = lambda: True,
        live: Side | None = None,
        brake: Brake | None = None,
    ) -> None:
        """`ready` says whether the protected accounts are known: until then nothing acts. `live`
        is the way to the real systems; without it a run on them is closed and not done."""
        self._settings = settings
        self._store = store
        self._adapters = adapters
        self._units = units
        self._clock = clock
        self._ready = ready
        self._brake = brake or Brake(units)
        self._stopped: dict[str, str] = {}  # runs that a person stopped, and what to say of it
        self._live = None if live is None else LiveSteps(settings, live, units, clock)
        self._undoing: set[str] = set()  # runs being undone at this moment
        self._undoing_lock = threading.Lock()
        self._undo_reasons: dict[str, str] = {}
        self.stopping = threading.Event()
        self._busy: dict[str, int] = {}  # runs being done here, by organization
        self._busy_lock = threading.Lock()
        # What could not be written down, by run: tried again by `finish_what_is_left`.
        self._left: dict[str, Callable[[], None]] = {}

    # Running ------------------------------------------------------------------------------------
    def queued(self) -> list[str]:
        with self._units() as session:
            return ResponseRepository(session).queued()

    def execute(self, run_id: str) -> bool:
        """Do an approved run to its end. False: it is not there to start, or already started, or
        nothing may act yet: then it stays as it is, and the worker tries again."""
        if not self._ready():
            return False
        organization_id = self._place(run_id)
        if organization_id is None:
            return False
        try:
            return self._execute(run_id, organization_id)
        finally:
            with self._busy_lock:
                self._busy[organization_id] -= 1

    def _place(self, run_id: str) -> str | None:
        """Take a place for the run, and return its organization. None: there is no such run, or
        that organization has enough of them running. The run then waits for the next look."""
        with self._units() as session:
            run = ResponseRepository(session).run(run_id)
            organization_id = None if run is None else run.organization_id
        if organization_id is None:
            return None
        with self._busy_lock:
            if self._busy.get(organization_id, 0) >= AT_ONCE:
                return None
            self._busy[organization_id] = self._busy.get(organization_id, 0) + 1
        return organization_id

    def _execute(self, run_id: str, organization_id: str) -> bool:
        claimed = self._claim(run_id)
        if claimed is None:
            return False
        actor, playbook_id, version, why_not = claimed
        try:
            if why_not is not None:
                self._close(organization_id, actor, run_id, why_not)
                return True
            entry = self._store.get(playbook_id)
            if entry is None or entry.playbook is None or entry.version != version:
                self._close(
                    organization_id, actor, run_id, "The playbook was changed before it ran"
                )
                return True
            self._steps(organization_id, actor, run_id, entry.playbook)
        except GoneError:
            self._stopped.pop(run_id, None)
            logger.info("playbook_run_gone", run_id=run_id)
        except Exception as error:  # noqa: BLE001 - the run must be closed; the kind only
            logger.error("playbook_run_failed", run_id=run_id, kind=type(error).__name__)
            self._abandon(organization_id, actor, run_id)
        return True

    def _claim(self, run_id: str) -> tuple[AuditActor, str, str, str | None] | None:
        """Take the run, so that nobody else starts it. The last part is why it must not be done:
        a run on real systems is never automatic, whatever wrote it."""
        with self._units() as session:
            repository = ResponseRepository(session)
            run = repository.run(run_id)
            if run is None or not repository.change_run(
                run_id, "running", {"started_at": self._clock()}, not_started=True
            ):
                return None
            actor = SYSTEM
            if run.decided_by is not None:
                user = repository.user(run.decided_by)
                actor = AuditActor(
                    user.id if user else None, run.decided_by, user.role if user else "unknown"
                )
            why_not = None
            if run.live and (run.decided_by is None or run.started_by_rule or run.dry_run):
                why_not = "A run on real systems needs a person who approves it"
            elif run.live and self._settings.action_mode == "dry_run":
                why_not = "Not done: TRUSTGRID_ACTION_MODE is dry_run"
            elif run.live and self._live is None:
                why_not = "There is no way to a real system here"
            return actor, run.playbook_id, run.playbook_version, why_not

    def _steps(
        self, organization_id: str, actor: AuditActor, run_id: str, playbook: Playbook
    ) -> None:
        with held(self._units, organization_id, actor) as session:
            waiting = [
                (a.id, a.name)
                for a in ResponseRepository(session).actions(run_id)
                if a.status == "waiting"
            ]
            run = ResponseRepository(session).run(run_id)
            live = self._live if run is not None and run.live else None
            behind = None if live else self._behind(session, run_id, playbook)
        for action_id, name in waiting:
            if self.stopping.is_set():
                self._close(organization_id, actor, run_id, STOPPED)
                return
            if why := self._stopped.get(run_id) or self._brake.why():
                self._close(organization_id, actor, run_id, f"Not done: {why}")
                return
            step = playbook.step(name)
            if step is None:
                raise RuntimeError("a step that is not in the playbook")
            if live is not None:
                status = live.do(actor, organization_id, action_id, step.timeout)
            else:
                status = self._step(
                    organization_id, actor, action_id, step.timeout, step.message, behind
                )
            if status in FAILED and playbook.stops_after(step):
                self._close(organization_id, actor, run_id, f"Not done, because '{name}' failed")
                return
        self._close(organization_id, actor, run_id, "Not done")

    def halt(self, run_id: str, why: str) -> None:
        """End a running run after the step that is being done. Call it while the run cannot end:
        with the lock for writing held. A run does not outlive the server, so this is not stored."""
        self._stopped[run_id] = why

    def _behind(self, session: Session, run_id: str, playbook: Playbook) -> Plan | None:
        """Who is behind the incident, as the logs know them, for the last look before each step."""
        run = ResponseRepository(session).run(run_id)
        incident = run and run.incident_id and IncidentRepository(session).incident(run.incident_id)
        if not incident:
            return None
        case = case_of(session, incident)
        return make_plan(session, self._settings, self._adapters, playbook, case)

    def _step(
        self,
        organization_id: str,
        actor: AuditActor,
        action_id: str,
        seconds: int,
        message: str | None,
        behind: Plan | None,
    ) -> str:
        """Do one step and return the status it ended with."""
        left = float(seconds)  # for the adapter alone: waiting for the database is not its fault
        with held(self._units, organization_id, actor) as session:
            action, run = self._action(session, action_id)
            adapter = self._adapters[action.action]
            target, raw, skip = self._target(session, run, action, adapter, behind)
            begin = {"started_at": self._clock()}
            if target is None:
                end = {**begin, "status": "skipped", "reason": skip, "finished_at": self._clock()}
                ResponseRepository(session).change_action(action_id, end)
                return "skipped"
            ResponseRepository(session).change_action(action_id, {**begin, "status": "running"})
        for _try in range(TRIES):
            wanted, start = target, time.monotonic()
            try:
                after = call(
                    lambda t=wanted: adapter.apply(t, self._clock()),  # type: ignore[misc]
                    left,
                )
            except TimedOutError:
                why = f"No answer within {seconds} seconds"
                return self._failed(organization_id, actor, action_id, "timed_out", why)
            except ActionError as error:
                return self._failed(organization_id, actor, action_id, "failed", str(error))
            except Exception as error:  # noqa: BLE001 - the kind only: a text can hold anything
                logger.error("playbook_step_failed", action_id=action_id, kind=type(error).__name__)
                why = "Something went wrong here: see the server log"
                return self._failed(organization_id, actor, action_id, "failed", why)
            left -= time.monotonic() - start
            with held(self._units, organization_id, actor) as session:
                action, run = self._action(session, action_id)
                again, now_raw, skip = self._target(session, run, action, adapter, behind)
                if again is None:
                    return self._end(session, action, "skipped", skip)
                if now_raw != raw:  # something changed it meanwhile: work from what it is now
                    target, raw = again, now_raw
                    continue
                return self._store_result(session, run, action, adapter, again, raw, after, message)
        why = "Something else kept changing the target"
        return self._failed(organization_id, actor, action_id, "failed", why)

    def _action(
        self, session: Session, action_id: str
    ) -> tuple[RunActionRecord, PlaybookRunRecord]:
        repository = ResponseRepository(session)
        action = repository.action(action_id)
        run = None if action is None else repository.run(action.run_id)
        if action is None or run is None or run.status != "running":
            raise GoneError
        return action, run

    def _target(
        self,
        session: Session,
        run: PlaybookRunRecord,
        action: RunActionRecord,
        adapter: Adapter,
        behind: Plan | None,
    ) -> tuple[Target | None, State | None, str | None]:
        """The target and its stored state as they are now, or why it must be left alone."""
        if action.target_kind == "none":
            return Target("none", action.target or ""), None, None
        record_ = self._record(session, action)
        if record_ is None:
            return None, None, "It is no longer in the simulated systems"
        target = target_of(record_)
        why = adapter.refuses(target)
        if why is None:  # the last look before acting, whatever the plan said
            protection = Protection(session, self._settings, action.organization_id)
            known = None if behind is None else behind.known
            why = protection.reasons([record_], known).get(record_.id)
            if why is None and run.decided_by is None and behind is not None:  # nobody approved it
                for name, reason in sorted(protection.why(behind.people).items()):
                    why = f"Left alone: {name} is behind this incident and is {reason}"[:500]
                    break
        return (None, None, why) if why else (target, record_.state, None)

    @staticmethod
    def _record(session: Session, action: RunActionRecord) -> SimulatedTargetRecord | None:
        if action.target is None:
            return None
        return ResponseRepository(session).target(
            action.organization_id, action.target_kind, action.target
        )

    def _store_result(
        self,
        session: Session,
        run: PlaybookRunRecord,
        action: RunActionRecord,
        adapter: Adapter,
        target: Target,
        raw: State | None,
        after: State,
        message: str | None,
    ) -> str:
        now, reference = self._clock(), run_reference(run.number)
        if target.kind == "none":
            words = self._words(session, run, action, message)
            log(session, run.incident_id, f"{reference} to {target.ref}: {words}", now)
            return self._end(session, action, "done", None, None, {**after, "message": words})
        repository = ResponseRepository(session)
        found = self._record(session, action)
        if found is None or raw is None:
            raise GoneError
        fields = changed_fields(target.state, after)
        if not fields:
            stored_after: State = raw
            if (
                adapter.reversible
            ):  # who undoes what is there now has to know that this counts on it
                held_marks = marks(raw)
                owner_ids = [
                    held_marks[name].split(":")[0]
                    for name in adapter.holds
                    if name in held_marks and held_marks[name].split(":")[0] != run.id
                ]
                if owner_ids:
                    noted = relied_on(raw, adapter.holds, run.id, reference)
                    if noted != raw:
                        repository.note_on(found, noted)
                    owner_run = repository.run(owner_ids[0])
                    if owner_run is not None:
                        stored_after = with_owner(
                            raw, owner_run.id, run_reference(owner_run.number)
                        )
            why = adapter.unchanged(target)
            return self._end(session, action, "no_change", why, raw, stored_after)
        state = signed(after, raw, fields, by(run.id, action.position))
        repository.save_target(found, state, reference, now)
        record(
            session,
            "playbook.action_done",
            target_type=f"simulated_{action.target_kind}",
            target_id=found.id,
            before=audited(target.state),
            after={
                **audited(after),
                "action": action.action,
                "run": reference,
                "step": action.position,
                "because_of": run.incident_id,
            },
        )
        return self._end(session, action, "done", None, raw, state)

    @staticmethod
    def _words(
        session: Session, run: PlaybookRunRecord, action: RunActionRecord, message: str | None
    ) -> str:
        """The playbook's message after what really happened: that it was written into the playbook
        does not make it so."""
        incident = run.incident_id and IncidentRepository(session).incident(run.incident_id)
        if not message or not incident:
            words = f"{run.playbook_name} ran"
        else:
            words = filled(message, case_of(session, incident).facts)
        steps = ResponseRepository(session).actions(run.id)
        real = outcome(a for a in steps if a.position < action.position)
        later = any(a.target_kind != "none" and a.position > action.position for a in steps)
        if real is None:
            return f"No step was done yet. {words}" if later else words
        return f"{'So far: ' if later else ''}{real}. {words}"

    def _end(
        self,
        session: Session,
        action: RunActionRecord,
        status: str,
        reason: str | None,
        before: State | None = None,
        after: State | None = None,
    ) -> str:
        values: dict[str, Any] = {
            "status": status,
            "reason": None if reason is None else reason[:500],
            "before": before,
            "after": after,
            "finished_at": self._clock(),
        }
        if status == "done" and not action.reversible:
            adapter = self._adapters[action.action]
            values.update(rollback="irreversible", rollback_reason=adapter.cannot_undo)
        ResponseRepository(session).change_action(action.id, values)
        return status

    def _failed(
        self, organization_id: str, actor: AuditActor, action_id: str, status: str, why: str
    ) -> str:
        with held(self._units, organization_id, actor) as session:
            action, _ = self._action(session, action_id)
            return self._end(session, action, status, why)

    def _close(self, organization_id: str, actor: AuditActor, run_id: str, not_done: str) -> None:
        """End the run. Steps that are still waiting were not done, for that reason."""
        with held(self._units, organization_id, actor) as session:
            repository = ResponseRepository(session)
            run = repository.run(run_id)
            if run is None or run.status != "running":
                return
            if stopped := self._stopped.get(run_id):
                not_done = f"Not done: {stopped}"
            for action in repository.actions(run_id):
                if action.status == "running" and run.live and (why := nobody_knows(action)):
                    end_step(
                        session, run, action, "timed_out", why, action.before, action.after,
                        self._clock(),
                    )  # fmt: skip
                elif action.status == "running":
                    self._end(
                        session, action, "failed", "It was cut off. The target was not changed"
                    )
            left = [a for a in repository.actions(run_id) if a.status == "waiting"]
            repository.end_waiting(run_id, not_done)
            counts: dict[str, int] = {}
            for action in repository.actions(run_id):
                counts[action.status] = counts.get(action.status, 0) + 1
            failed = left or stopped or any(counts.get(s) for s in FAILED)
            status = "failed" if failed else "done"
            repository.change_run(
                run_id, "running", {"status": status, "finished_at": self._clock()}
            )
            told = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in sorted(counts.items()))
            word = "finished" if status == "done" else "failed"
            reference = run_reference(run.number)
            real = outcome(repository.actions(run_id))
            text = f"{reference} {run.playbook_name} {word}. {real + '. ' if real else ''}"
            text += f"Steps: {told}"
            if stopped:
                text += f". It was {stopped}"
            log(session, run.incident_id, text, self._clock())
            record(
                session,
                "playbook.run_finished",
                target_type="playbook_run",
                target_id=run_id,
                before={"status": "running"},
                after={**facts_of(run), "status": status, "steps": counts},
            )
        self._stopped.pop(run_id, None)
        logger.info("playbook_run_finished", run_id=run_id, status=status, steps=counts)

    def _abandon(self, organization_id: str, actor: AuditActor, run_id: str) -> None:
        """Close a run after an unexpected error. When even that fails, it is tried again."""
        why = "Not done: something went wrong, see the server log"
        try:
            self._close(organization_id, actor, run_id, why)
        except Exception as error:  # noqa: BLE001 - as above
            logger.error("playbook_run_not_closed", run_id=run_id, kind=type(error).__name__)
            self._left[run_id] = lambda: self._close(organization_id, actor, run_id, why)

    def finish_what_is_left(self) -> None:
        """Write down the ends that could not be written when they happened. The worker calls it
        at every look."""
        for run_id in list(self._left):
            if (write := self._left.pop(run_id, None)) is None:
                continue  # another worker has it
            try:
                write()
            except Exception as error:  # noqa: BLE001 - e.g. the database is still away
                logger.error("playbook_run_not_closed", run_id=run_id, kind=type(error).__name__)
                self._left[run_id] = write

    def recover(self, before: datetime | None = None) -> int:
        """Close the runs that a stopped server left behind: those that were let start before that
        moment, or all of them. Call it before this process starts any. An undo that was cut off
        is written down as well."""
        with self._units() as session:
            repository = ResponseRepository(session)
            left = [
                (r.id, r.organization_id)
                for i in repository.running()
                if (r := repository.run(i))
                and (before is None or (r.decided_at or r.created_at) < before)
            ]
            half = [
                (r.id, r.organization_id)
                for i in repository.half_undone()
                if i not in self._undoing and (r := repository.run(i))
            ]
        for run_id, organization_id in left:
            self._close(organization_id, SYSTEM, run_id, STOPPED)
        for run_id, organization_id in half:
            self._note_undo(organization_id, SYSTEM, run_id, "The server stopped during the undo")
        return len(left)

    # Undoing ------------------------------------------------------------------------------------
    def undo(self, run_id: str, reason: str, actor: AuditActor) -> None:
        """Put back what the run changed, the last step first. What cannot be put back says so, and
        a target that something else changed since is left as it is."""
        refuse_in_dry_run_mode(self._settings)
        if not self._ready():
            raise ConflictError(NOT_READY)
        why = reason.strip()
        if not why:
            raise InvalidRequestError("Say why the run is undone")
        with self._undoing_lock:
            if run_id in self._undoing:
                raise ConflictError("This run is being undone already")
            self._undoing.add(run_id)
        try:
            self._undo(run_id, why, actor)
        finally:
            with self._undoing_lock:
                self._undoing.discard(run_id)

    def _undo(self, run_id: str, why: str, actor: AuditActor) -> None:
        with self._units() as session:
            repository = ResponseRepository(session)
            row = repository.row(run_id)
            if row is None:
                raise NotFoundError("Run not found")
            actions = repository.actions(run_id)
            steps = [a.id for a in reversed(actions) if may_have_changed(a)]
            released_owners = [
                owner[0]
                for a in reversed(actions)
                if may_have_changed(a)
                and a.status == "no_change"
                and (owner := owner_of(a.after)) is not None
            ]
            if not row.undoable:
                why_not = "There is nothing in this run that can be undone"
                if steps and row.run.status in OVER:
                    why_not = (
                        "What this run acted on was erased with the data of a source, so it can no "
                        "longer be undone"
                    )
                raise ConflictError(why_not, details={"status": row.run.status})
            organization_id = row.run.organization_id
            live = self._live if row.run.live else None
            if row.run.live:
                refuse_unless_on(self._settings)
                if live is None:
                    raise ConflictError("There is no way to a real system here")
        undone = 0
        self._undo_reasons[run_id] = why
        try:
            for step in steps:
                if live is not None:
                    undone += live.undo(actor, organization_id, step, reason=why)
                else:
                    undone += self._undo_step(organization_id, actor, step)
        finally:  # what was undone is written down, also when the rest goes wrong
            self._undo_reasons.pop(run_id, None)
            counts = (undone, len(steps) - undone)
            try:
                self._note_undo(organization_id, actor, run_id, why, counts)
            except Exception:
                self._left[run_id] = lambda: self._note_undo(
                    organization_id, actor, run_id, why, counts
                )
                raise
        if undone and released_owners:
            self._finish_waiting(released_owners, actor)

    def _finish_waiting(self, owner_ids: list[str], actor: AuditActor) -> None:
        """Put back any owner run whose earlier undo was waiting on the hold just released."""
        for owner_id in dict.fromkeys(owner_ids):
            waiting_why = self._ready_waiting_reason(owner_id)
            if waiting_why is None:
                continue
            with self._undoing_lock:
                if owner_id in self._undoing:
                    continue
                self._undoing.add(owner_id)
            try:
                self._undo(owner_id, waiting_why, actor)
            finally:
                with self._undoing_lock:
                    self._undoing.discard(owner_id)

    def _ready_waiting_reason(self, run_id: str) -> str | None:
        with self._units() as session:
            repository = ResponseRepository(session)
            run = repository.run(run_id)
            if run is None or run.status == "rolled_back":
                return None
            actions = repository.actions(run_id)
            for action in actions:
                if action.rollback == "done":
                    continue
                why = waiting_undo(action.after)
                if why is None:
                    continue
                if run.live:
                    if not LiveRepository(session).rely_on(action):
                        return why
                else:
                    found = self._record(session, action)
                    fields = changed_fields(plain(action.before), plain(action.after))
                    if found is None or not others(found.state, fields, action.run_id):
                        return why
        return None

    def _note_undo(
        self,
        organization_id: str,
        actor: AuditActor,
        run_id: str,
        why: str,
        counts: tuple[int, int] | None = None,
    ) -> None:
        """Write an undo down on the run. `counts`: steps undone and not undone; None when only
        the steps themselves still say so."""
        with held(self._units, organization_id, actor) as session:
            repository = ResponseRepository(session)
            run = repository.run(run_id)
            if run is None:
                raise NotFoundError("Run not found")
            actions = repository.actions(run_id)
            if counts is None:
                tried = [a for a in actions if a.rollback == "done" or may_have_changed(a)]
                done = sum(a.rollback == "done" for a in tried)
                counts = done, len(tried) - done
            undone, left = counts
            before = run.status
            # Undone in part is not undone: what is left can be tried again.
            after = "rolled_back" if undone and not left else before
            repository.change_run(run_id, before, {"status": after})
            # It gave up what it did, so it no longer counts on the rest either.
            if after == "rolled_back" and not run.live:
                self._release(session, actions)
            part = " in part" if undone and left else ""
            text = f"{run_reference(run.number)} {run.playbook_name} undone{part}"
            text += f": {many(undone, 'step')}"
            if left:
                text += f"; {many(left, 'step')} could not be"
            log(session, run.incident_id, f"{text}. {why}", self._clock())
            record(
                session,
                "playbook.run_rolled_back",
                target_type="playbook_run",
                target_id=run_id,
                before={"status": before},
                after={
                    **facts_of(run),
                    "status": after,
                    "undone": undone,
                    "not_undone": left,
                    "reason_given": True,
                },
            )

    def _release(self, session: Session, actions: Iterable[RunActionRecord]) -> None:
        for action in actions:
            if action.status == "no_change" and (found := self._record(session, action)):
                state = released(found.state, action.run_id)
                if state != found.state:
                    ResponseRepository(session).note_on(found, state)

    def _undo_step(self, organization_id: str, actor: AuditActor, action_id: str) -> bool:
        with held(self._units, organization_id, actor) as session:
            action = ResponseRepository(session).action(action_id)
            if action is None or action.rollback == "done":
                return False
            reason = self._undo_reasons.get(action.run_id, "")
            if action.status == "no_change":
                owner = owner_of(action.after)
                if owner is None:
                    return False
                if found := self._record(session, action):
                    state = released(found.state, action.run_id)
                    if state != found.state:
                        ResponseRepository(session).note_on(found, state)
                ResponseRepository(session).change_action(
                    action.id,
                    {
                        "rollback": "done",
                        "rollback_reason": (
                            f"{owner[1]} changed it; this run no longer relies on it"
                        ),
                    },
                )
                return True
            found, why, waiting = self._as_we_left_it(session, action)
            if found is None:
                return self._not_undone(
                    session, action, why, waiting_why=reason or "Undone" if waiting else None
                )
            target, raw = target_of(found), found.state
            adapter = self._adapters[action.action]
            before, after = plain(action.before), plain(action.after)
        why = "Something went wrong here: see the server log"
        try:
            state = call(lambda: adapter.undo(target, before, after), DEFAULT_TIMEOUT)
        except TimedOutError:
            state, why = {}, f"No answer within {DEFAULT_TIMEOUT} seconds"
        except ActionError as error:
            state, why = {}, str(error)
        except Exception as error:  # noqa: BLE001 - the kind only
            logger.error("playbook_undo_failed", action_id=action_id, kind=type(error).__name__)
            state = {}
        with held(self._units, organization_id, actor) as session:
            action = ResponseRepository(session).action(action_id)
            if action is None or action.rollback == "done":
                return False
            if not state:
                return self._not_undone(session, action, why)
            found, why, waiting = self._as_we_left_it(session, action)
            if found is None or found.state != raw:
                return self._not_undone(
                    session,
                    action,
                    why or _CHANGED,
                    waiting_why=reason or "Undone" if waiting else None,
                )
            self._put_back(session, action, found, state)
            return True

    def _put_back(
        self, session: Session, action: RunActionRecord, found: SimulatedTargetRecord, state: State
    ) -> None:
        run = ResponseRepository(session).run(action.run_id)
        if run is None:
            raise NotFoundError("Run not found")
        held_before = audited(plain(found.state))
        old, now = marks(action.before), marks(found.state)
        for name in changed_fields(plain(action.before), plain(action.after)):
            if name in old:
                now[name] = old[name]
            else:
                now.pop(name, None)
        reference = run_reference(run.number)
        ResponseRepository(session).save_target(
            found, marked(state, now, rely(found.state)), reference, self._clock()
        )
        ResponseRepository(session).change_action(
            action.id,
            {
                "after": without_waiting(action.after),
                "rollback": "done",
                "rollback_reason": None,
            },
        )
        record(
            session,
            "playbook.action_undone",
            target_type=f"simulated_{action.target_kind}",
            target_id=found.id,
            before=held_before,
            after={
                **audited(state),
                "action": action.action,
                "run": reference,
                "step": action.position,
                "because_of": run.incident_id,
            },
        )

    def _as_we_left_it(
        self, session: Session, action: RunActionRecord
    ) -> tuple[SimulatedTargetRecord | None, str, bool]:
        """The target, if every part that the step changed is still what the step made it.
        Third value is True when it was left alone only because other runs still rely on it."""
        found = self._record(session, action)
        if found is None:
            return None, "It is no longer in the simulated systems", False
        state, after = plain(found.state), plain(action.after)
        who = by(action.run_id, action.position)
        fields = changed_fields(plain(action.before), after)
        for name in fields:
            if state.get(name) != after.get(name) or marks(found.state).get(name) != who:
                return None, _CHANGED, False
        if runs := others(found.state, fields, action.run_id):
            shown = ", ".join(runs[:5]) + (f" and {len(runs) - 5} more" if len(runs) > 5 else "")
            verb = "relies" if len(runs) == 1 else "rely"
            that = "that run is" if len(runs) == 1 else "those runs are"
            why = (
                f"{shown} {verb} on it as well, so it was left as it is. "
                f"It is put back when {that} undone too"
            )
            return None, why, True
        return found, "", False

    @staticmethod
    def _not_undone(
        session: Session, action: RunActionRecord, why: str, *, waiting_why: str | None = None
    ) -> bool:
        values: dict[str, Any] = {"rollback": "failed", "rollback_reason": why[:500]}
        if waiting_why is not None:
            values["after"] = with_waiting(action.after, waiting_why)
        else:
            cleaned = without_waiting(action.after)
            if cleaned != action.after:
                values["after"] = cleaned
        ResponseRepository(session).change_action(action.id, values)
        return False
