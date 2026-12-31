"""Doing one step on a real system, and undoing it (RSP-10).

A step reads the thing as it is now, by the system's own id. Then, right before the request that
changes it, one short transaction looks at everything once more (the switches, the connection, the
protected accounts, the run itself) and writes down what is about to be done. So whatever happens
after that, the run says what may have been changed.

Nothing here runs in a thread that could be left behind: when a step has ended, no request of it
can still be sent.

When no answer comes, the thing is read again. If it is as wanted, the step is done. If not, the
step has `timed_out`: that means nobody knows, never that nothing was changed. When it is found
changed later, nobody can tell whether this run did it or an administrator, so it is not undone.

A system can ask to wait. After that the thing is read and judged again from the start: it can be
protected, gone or changed by then.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import AuditActor
from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import PlaybookRunRecord, RunActionRecord
from trustgrid.db.response_repository import ResponseRepository, run_reference
from trustgrid.response.adapters import State
from trustgrid.response.guardrails import Protection, Somebody
from trustgrid.response.live.errors import (
    WRONG,
    LeftAloneError,
    LiveError,
    NotYetError,
    UnknownError,
)
from trustgrid.response.live.http import ATTEMPTS, Line
from trustgrid.response.live.look import place_of, stored, why_protected
from trustgrid.response.live.side import SYSTEMS, Connected, Side, connected
from trustgrid.response.live.systems import LiveAction, Real, System
from trustgrid.response.marks import (
    LIVE,
    owner_of,
    with_owner,
    with_waiting,
    without_waiting,
)
from trustgrid.response.playbook import DEFAULT_TIMEOUT
from trustgrid.response.trail import record
from trustgrid.response.units import Units, held

logger = get_logger("trustgrid.response")
LOOK_AGAIN = 20.0  # seconds to find out what became of a change
CHANGED = "Something else has changed it since, so it was left as it is"
_NOBODY_KNOWS = "so nobody here knows whether it was changed"
_NOT_OURS_TO_UNDO = (
    "No answer came when this run asked for it, so nobody here knows whether this run did it or "
    "somebody else later. It was left as it is: decide in {}"
)
_LOOK_FIRST = (
    "Look in {} before you undo this. If somebody decided later that it has to stay so, that "
    "cannot be seen here, and the undo would take it back"
)


class GoneError(Exception):
    """The run was purged, or ended, while it ran."""


@dataclass(frozen=True)
class _Place:
    """The thing a step is about, as the plan found it."""

    organization_id: str
    system: type[System]
    act: LiveAction
    id: str
    login: str
    where: str
    who: Somebody


def nobody_knows(action: RunActionRecord) -> str | None:
    """What to say of a step that was cut off after its request may have been sent. None: it had
    not come that far."""
    place = place_of(action.after)
    system = SYSTEMS.get(str(place.get("system")))
    if system is None:
        return None
    return f"It was cut off, {_NOBODY_KNOWS}: look in {system.title}"


def may_have_changed(action: RunActionRecord) -> bool:
    """Whether there can be something to put back or a shared state hold to release."""
    if not action.reversible or action.rollback == "done":
        return False
    return (
        action.status == "done"
        or (action.status == "no_change" and owner_of(action.after) is not None)
        or (action.status == "timed_out" and bool(place_of(action.after)))
    )


class LiveSteps:
    def __init__(
        self, settings: Settings, side: Side, units: Units, clock: Callable[[], datetime]
    ) -> None:
        self._settings = settings
        self._side = side
        self._units = units
        self._clock = clock

    # What both ways need ------------------------------------------------------------------------
    @staticmethod
    def _action(
        session: Session, action_id: str, *, running: bool
    ) -> tuple[RunActionRecord, PlaybookRunRecord]:
        repository = ResponseRepository(session)
        action = repository.action(action_id)
        run = None if action is None else repository.run(action.run_id)
        if action is None or run is None or (running and run.status != "running"):
            raise GoneError
        return action, run

    @staticmethod
    def _place(action: RunActionRecord, state: State | None) -> _Place:
        held_ = place_of(state)
        system = SYSTEMS.get(str(held_.get("system")))
        if system is None or action.action not in system.actions:
            raise LiveError("What this step was about is no longer known here")
        return _Place(
            action.organization_id,
            system,
            system.actions[action.action],
            str(held_["id"]),
            str(held_["login"]),
            str(held_["where"]),
            Somebody(frozenset(held_["names"]), frozenset(held_["identities"])),
        )

    @staticmethod
    def _connection(session: Session, place: _Place) -> Connected:
        row = LiveRepository(session).of(place.organization_id).get(place.system.kind)
        title = place.system.title
        if row is None:
            raise LiveError(f"{title} is no longer connected. Connect it again for this")
        found = connected(row)
        if found.where != place.where:
            raise LiveError(f"The connection to {title} is now to another tenant than this was for")
        Side.still(session, found)  # and switched on
        return found

    def _last_look(
        self, session: Session, connection: Connected, place: _Place, real: Real
    ) -> None:
        """Everything that can forbid the change, as it is now. Raises when something does."""
        self._side.allowed_by_settings()
        Side.still(session, connection)
        protection = Protection(session, self._settings, place.organization_id)
        if (why := why_protected(protection, real, place.who)) is not None:
            raise LeftAloneError(why)

    @staticmethod
    def _patiently(line: Line, once: Callable[[], Any]) -> Any:
        """`once` reads, judges and asks for the change. When that was clearly not done and can be
        asked for again, all of it is done again."""
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return once()
            except NotYetError as error:
                if attempt == ATTEMPTS or not line.pause(error.wait):
                    raise LiveError(str(error)) from None
        raise AssertionError("unreachable")  # pragma: no cover

    # Doing --------------------------------------------------------------------------------------
    def do(self, actor: AuditActor, organization_id: str, action_id: str, seconds: int) -> str:
        """Do one step and return the status it ended with."""
        sent: list[Real] = []  # what the thing was when the change was let through

        def last_look() -> None:
            with held(self._units, organization_id, actor) as session:
                action, run = self._action(session, action_id, running=True)
                if run.decided_by is None or run.started_by_rule or run.dry_run:
                    raise LeftAloneError("Nobody approved this run")
                self._side.not_stopped(session)
                self._last_look(session, connection, place, real)
                before = stored(real, real.state, place.where, place.who)
                after = stored(real, place.act.after(real.state), place.where, place.who)
                ResponseRepository(session).change_action(
                    action.id, {"before": before, "after": after}
                )
            sent.append(real)

        def end(status: str, reason: str | None, before: State | None = None,
                after: State | None = None) -> str:  # fmt: skip
            return self._end(actor, organization_id, action_id, status, reason, before, after)

        real: Real

        def once() -> str | None:
            """What it ended with when there was nothing to do. None: the change was made."""
            nonlocal real
            found = system.read(place.act, place.id, place.login)
            if found is None:
                return end("skipped", f"It is no longer in {place.system.title}")
            real = found
            if real.refuse is not None:
                return end("skipped", real.refuse)
            if place.act.is_so(real.state):
                state = stored(real, real.state, place.where, place.who)
                after_state = state
                with held(self._units, organization_id, actor) as session:
                    act_row, _ = self._action(session, action_id, running=False)
                    if act_row.reversible:
                        owner = LiveRepository(session).owner_run(act_row, place_of(state))
                        if owner is not None:
                            after_state = with_owner(state, owner[0], run_reference(owner[1]))
                return end("no_change", place.act.already, state, after_state)
            system.line.before_change = last_look
            try:
                system.do(place.act, real)
            except NotYetError:
                sent.clear()
                raise
            return None

        try:
            with held(self._units, organization_id, actor) as session:
                action, _run = self._action(session, action_id, running=True)
                ResponseRepository(session).change_action(
                    action_id, {"status": "running", "started_at": self._clock()}
                )
                place = self._place(action, action.before)
                connection = self._connection(session, place)
            system = self._side.open(connection, float(seconds), read_only=False)
            ended: str | None = self._patiently(system.line, once)
            if ended is not None:
                return ended
        except LeftAloneError as error:
            return end("skipped", str(error))
        except UnknownError as error:
            return self._find_out(end, system, place, sent[-1], str(error))
        except LiveError as error:  # a clear answer, or nothing was sent
            return end("failed", str(error))
        except GoneError:
            raise
        except Exception as error:  # noqa: BLE001 - the kind only: a text can hold anything
            logger.error("playbook_step_failed", action_id=action_id, kind=type(error).__name__)
            if sent:
                return self._find_out(end, system, place, sent[-1], WRONG)
            return end("failed", WRONG)
        now = self._again(system, place)
        settled = now if now is not None and place.act.is_so(now.state) else None
        return end("done", None, *self._states(place, real, settled))

    def _states(self, place: _Place, real: Real, now: Real | None) -> tuple[State, State]:
        """Before and after. The system's own mark of when it changed is kept with the second, so
        that undoing sees whether somebody else changed it later."""
        before = stored(real, real.state, place.where, place.who)
        after = stored(
            now or real, now.state if now else place.act.after(real.state), place.where, place.who
        )
        if now is None:
            after[LIVE]["stamp"] = None
        return before, after

    def _again(self, system: System, place: _Place) -> Real | None:
        """The thing as it is after a change, if that can be found out."""
        system.line.give(LOOK_AGAIN)
        try:
            return system.read(place.act, place.id, place.login)
        except Exception as error:  # noqa: BLE001 - that it cannot be read changes nothing
            logger.warning("live_state_not_read", kind=type(error).__name__)
            return None

    def _find_out(
        self, end: Callable[..., str], system: System, place: _Place, real: Real, why: str
    ) -> str:
        """The change was sent, and no usable answer came."""
        now = self._again(system, place)
        title = place.system.title
        if now is not None and (place.act.is_so(now.state) or _ended_since(place.act, real, now)):
            return end("done", None, *self._states(place, real, now))
        text = f"{why}, {_NOBODY_KNOWS}"
        if now is not None and all(name in now.state and now.state[name] != "not known"
                                   for name in place.act.wanted):  # fmt: skip
            text = f"{why}. It was not changed when looked at again, but it can still happen"
        return end("timed_out", f"{text}: look in {title}", *self._states(place, real, None))

    def _end(
        self,
        actor: AuditActor,
        organization_id: str,
        action_id: str,
        status: str,
        reason: str | None,
        before: State | None,
        after: State | None,
    ) -> str:
        with held(self._units, organization_id, actor) as session:
            action, run = self._action(session, action_id, running=False)
            over = run.status != "running"
            if not over:
                end_step(session, run, action, status, reason, before, after, self._clock())
            elif status in ("done", "timed_out"):
                # Somebody deleted the data of this run while the request was on its way. It keeps
                # nothing more, but that a real account was changed is still written down.
                audit_end(session, run, action, status, before, after)
        if over:
            raise GoneError
        return status

    # Undoing ------------------------------------------------------------------------------------
    def undo(
        self, actor: AuditActor, organization_id: str, action_id: str, *, reason: str = ""
    ) -> bool:
        """Put one step back. False: it was not, and the step says why."""
        sent: list[Real] = []  # asked for, and what became of it is not known yet
        marked: list[bool] = []  # that an undo began is written down

        def last_look() -> None:
            with held(self._units, organization_id, actor) as session:
                action, _run = self._action(session, action_id, running=False)
                self._last_look(session, connection, place, real)
                state = dict(action.after or {})
                state[LIVE] = {**place_of(action.after), "undoing": True}
                why = f"Its undo was cut off, {_NOBODY_KNOWS}: look in {place.system.title}"
                ResponseRepository(session).change_action(
                    action_id, {"after": state, "rollback": "failed", "rollback_reason": why}
                )
            sent.append(real)
            marked.append(True)

        def not_undone(why: str, *, refused: bool = False) -> bool:
            """`refused`: the system said no, so this undo cannot turn out to have happened."""
            refused = refused or (bool(marked) and not sent)
            with held(self._units, organization_id, actor) as session:
                action, _run = self._action(session, action_id, running=False)
                _not_undone(session, action, why, refused=refused)
            return False

        real: Real

        def once() -> bool | None:
            """What came of it when there was nothing to ask for. None: it was put back."""
            nonlocal real
            title = place.system.title
            found = system.read(place.act, place.id, place.login)
            if found is None:
                return not_undone(f"It is no longer in {title}")
            real = found
            if not place.act.is_so(real.state):
                if place_of(after).get("undoing"):  # the undo that was cut off did happen
                    return self._undone(actor, organization_id, action_id, place, real, real.state)
                return not_undone(
                    "It is as it was before the run, so there is nothing to put back"
                    if cut_off
                    else CHANGED
                )
            if cut_off:
                return not_undone(_NOT_OURS_TO_UNDO.format(title))
            stamp = place_of(after).get("stamp")
            if stamp is not None and real.stamp is not None and stamp != real.stamp:
                return not_undone(CHANGED)
            system.line.before_change = last_look
            try:
                system.do(place.act, real, undo=True)
            except NotYetError:
                sent.clear()
                raise
            return None

        try:
            with held(self._units, organization_id, actor) as session:
                action, _run = self._action(session, action_id, running=False)
                if not may_have_changed(action):
                    return False
                if action.status == "no_change":
                    owner = owner_of(action.after)
                    if owner is None:
                        return False
                    ResponseRepository(session).change_action(
                        action_id,
                        {
                            "rollback": "done",
                            "rollback_reason": (
                                f"{owner[1]} changed it; this run no longer relies on it"
                            ),
                        },
                    )
                    return True
                place = self._place(action, action.after)
                before, after = dict(action.before or {}), dict(action.after or {})
                cut_off = action.status == "timed_out"
                connection = self._connection(session, place)
                if numbers := LiveRepository(session).rely_on(action):
                    shown = ", ".join(run_reference(n) for n in numbers[:5])
                    if len(numbers) > 5:
                        shown += f" and {len(numbers) - 5} more"
                    verb = "relies" if len(numbers) == 1 else "rely"
                    that = "that run is" if len(numbers) == 1 else "those runs are"
                    why = (
                        f"{shown} {verb} on it as well, so it was left as it is. "
                        f"It is put back when {that} undone too"
                    )
                    ResponseRepository(session).change_action(
                        action.id,
                        {
                            "after": with_waiting(action.after, reason or "Undone"),
                            "rollback": "failed",
                            "rollback_reason": why[:500],
                        },
                    )
                    return False
            system = self._side.open(
                connection, float(DEFAULT_TIMEOUT), read_only=False, undoing=True
            )
            ended: bool | None = self._patiently(system.line, once)
            if ended is not None:
                return ended
        except UnknownError as error:
            now = self._again(system, place)
            if now is None or place.act.is_so(now.state):
                return not_undone(f"{error}, {_NOBODY_KNOWS} back: look in {place.system.title}")
            return self._undone(actor, organization_id, action_id, place, sent[-1], now.state)
        except LiveError as error:
            return not_undone(str(error), refused=bool(marked))
        except GoneError:
            return False
        except Exception as error:  # noqa: BLE001 - the kind only
            logger.error("playbook_undo_failed", action_id=action_id, kind=type(error).__name__)
            known = "" if not sent else f", {_NOBODY_KNOWS} back"
            return not_undone(f"{WRONG}{known}")
        state = {**real.state, **{n: before[n] for n in place.act.after({}) if n in before}}
        return self._undone(actor, organization_id, action_id, place, real, state)

    def _undone(
        self,
        actor: AuditActor,
        organization_id: str,
        action_id: str,
        place: _Place,
        real: Real,
        state: State,
    ) -> bool:
        with held(self._units, organization_id, actor) as session:
            action, run = self._action(session, action_id, running=False)
            ResponseRepository(session).change_action(
                action_id,
                {
                    "after": without_waiting(action.after),
                    "rollback": "done",
                    "rollback_reason": None,
                },
            )
            place_ = place_of(action.after)
            audit(session, "playbook.action_undone", run, action, place_, real.state, state)
        return True


def _not_undone(session: Session, action: RunActionRecord, why: str, *, refused: bool) -> None:
    cleaned = without_waiting(action.after)
    values: dict[str, Any] = {"rollback": "failed", "rollback_reason": why[:500]}
    if cleaned != action.after:
        values["after"] = cleaned
    if refused and cleaned is not None:
        place = {k: v for k, v in place_of(cleaned).items() if k != "undoing"}
        values["after"] = {**cleaned, LIVE: place}
    ResponseRepository(session).change_action(action.id, values)


def _ended_since(act: LiveAction, before: Real, now: Real) -> bool:
    """For a state that no system tells, such as open sessions: whether its own mark moved."""
    return (
        any(value == "not known" for value in now.state.values())
        and before.stamp is not None
        and now.stamp is not None
        and before.stamp != now.stamp
        and act.action == "revoke_sessions"
        and now.system == "entra"  # Okta's mark is about something else
    )


def end_step(
    session: Session,
    run: PlaybookRunRecord,
    action: RunActionRecord,
    status: str,
    reason: str | None,
    before: State | None,
    after: State | None,
    now: datetime,
) -> None:
    """Store how a step ended, and tell the audit log when something was, or may have been,
    changed in a real system."""
    values: dict[str, Any] = {
        "status": status,
        "reason": None if reason is None else reason[:500],
        "before": before,
        "after": after,
        "finished_at": now,
    }
    place = place_of(after)
    if status == "done" and not action.reversible:
        system = SYSTEMS.get(str(place.get("system")))
        act = None if system is None else system.actions.get(action.action)
        values.update(rollback="irreversible", rollback_reason=act and act.cannot_undo)
    elif status == "done" and place and not place.get("stamp"):
        system = SYSTEMS.get(str(place.get("system")))
        values["rollback_reason"] = system and _LOOK_FIRST.format(system.title)
    ResponseRepository(session).change_action(action.id, values)
    if status in ("done", "timed_out") and place:
        audit_end(session, run, action, status, before, after)


def audit_end(
    session: Session,
    run: PlaybookRunRecord,
    action: RunActionRecord,
    status: str,
    before: State | None,
    after: State | None,
) -> None:
    what = "playbook.action_done" if status == "done" else "playbook.action_not_known"
    audit(session, what, run, action, place_of(after), before, after)


def _bare(state: State | None) -> State:
    """Without whose it is: an audit entry can never be deleted."""
    return {k: v for k, v in (state or {}).items() if k not in (LIVE, "name")}


def audit(
    session: Session,
    what: str,
    run: PlaybookRunRecord,
    action: RunActionRecord,
    place: dict[str, Any],
    before: State | None,
    after: State | None,
) -> None:
    record(
        session,
        what,
        target_type=f"live_{action.target_kind}",
        target_id=str(place.get("id")),
        before=_bare(before),
        after={
            **_bare(after),
            "live": True,
            "system": place.get("system"),
            "tenant": place.get("where"),
            "action": action.action,
            "run": run_reference(run.number),
            "step": action.position,
            "because_of": run.incident_id,
        },
    )
