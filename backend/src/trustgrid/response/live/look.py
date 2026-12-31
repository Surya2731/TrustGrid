"""What a playbook would act on in the real systems (RSP-10).

First, from the database: which names the incident gives each step (`questions`). Then, with no
lock held and nothing of the database open: what the systems have under exactly those names
(`look`). It only reads. Then, from the database again: which of these are protected (`make_plan`).

Every step of the playbook is in the plan. One that has no counterpart in a real system says so and
is not done: a live run never falls back to the simulated systems.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError
from trustgrid.core.logging import get_logger
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import RunActionRecord
from trustgrid.detect.names import split_login
from trustgrid.response.adapters import Registry, State
from trustgrid.response.guardrails import NOBODY, Protection, Somebody, named
from trustgrid.response.live.errors import WRONG, LiveError
from trustgrid.response.live.side import STAND_INS_ONLY, SYSTEMS, Connected, Side, connected
from trustgrid.response.live.systems import LiveAction, Real, System
from trustgrid.response.marks import LIVE
from trustgrid.response.plan import Plan, Row, behind, stored_rows
from trustgrid.response.playbook import Playbook
from trustgrid.response.targets import Case, Resolver, Wanted, same_login

logger = get_logger("trustgrid.response")
MOST = 100  # things looked up for one plan, each with a few requests, while somebody waits
PLAN_SECONDS = 60.0  # for each system
_NOTE = f"This run acts on real systems. {STAND_INS_ONLY}"
_NOTHING_LIKE_IT = {
    "isolate_host": "TRUSTGRID is not connected to anything that can cut a real host off",
    "release_host": "TRUSTGRID is not connected to anything that can release a real host",
    "block_address": "TRUSTGRID is not connected to a real firewall",
    "unblock_address": "TRUSTGRID is not connected to a real firewall",
    "notify": "A run on real systems sends no message",
}
_BY_HAND = {
    "grant": "Which apps an account let in is not looked up in a real system. A step on "
    "${incident.grants} takes the apps that the logs name",
    "key": "Which keys an account has is not looked up in a real system. A step on "
    "${incident.keys} takes the keys that the logs name",
}
_WORDS = {"account": "account", "grant": "app", "key": "key"}


@dataclass(frozen=True)
class Question:
    """What to look for, for one step."""

    row: Row
    wanted: tuple[Wanted, ...] = ()


@dataclass(frozen=True)
class LiveRow(Row):
    what: str = field(default="", compare=False)
    act: LiveAction | None = field(default=None, compare=False)
    real: Real | None = field(default=None, compare=False)
    where: str = field(default="", compare=False)
    who: Somebody = field(default=NOBODY, compare=False)

    @property
    def id(self) -> str | None:
        return None if self.real is None or self.skip is not None else self.real.id

    def held(self, state: State) -> State:
        """As it is stored with the step: what is shown, and what the engine needs to find it."""
        if self.real is None:
            raise ValueError("this step acts on nothing")
        return stored(self.real, state, self.where, self.who)


def stored(real: Real, state: State, where: str, who: Somebody) -> State:
    return {
        "name": real.shown,
        **state,
        LIVE: {
            "system": real.system,
            "id": real.id,
            "login": real.login,
            "where": where,
            "stamp": real.stamp,
            "names": sorted(who.names),
            "identities": sorted(who.identity_ids),
        },
    }


def place_of(state: Mapping[str, Any] | None) -> dict[str, Any]:
    """What `stored` kept for the engine. Empty: it is not there, or was erased."""
    found = (state or {}).get(LIVE)
    return dict(found) if isinstance(found, dict) else {}


def _able(action: str) -> list[type[System]]:
    return [system for system in SYSTEMS.values() if action in system.actions]


def _either(names: Sequence[str], word: str = "or") -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} {word} {names[-1]}"


# From the database ------------------------------------------------------------------------------
def questions(
    session: Session, adapters: Registry, playbook: Playbook, case: Case
) -> list[Question]:
    resolver = Resolver(session, case)
    found = []
    for step in playbook.steps:
        adapter = adapters[step.action]
        kind = adapter.target_kind
        row = Row(step.title, step.action, kind, step.channel, adapter.reversible)
        wanted: tuple[Wanted, ...] = ()
        if step.when is not None and not step.when.holds(case.facts):
            row = replace(row, skip=step.when.why_not(case.facts))
        elif not _able(step.action) or step.target is None:
            why = _NOTHING_LIKE_IT.get(step.action, "No real system that is known here does this")
            row = replace(row, skip=f"{why}: do this by hand")
        elif kind in _BY_HAND and step.target in ("actor", "actors"):
            row = replace(row, skip=_BY_HAND[kind])
        else:
            wanted = tuple(resolver.wanted(step.target, kind))
            if not wanted:
                row = replace(row, skip=f"The incident names no {_WORDS[kind]}")
        found.append(Question(row, wanted))
    return found


def connections_for(
    session: Session, organization_id: str, asked: Sequence[Question]
) -> dict[str, Connected]:
    """The ones that are switched on. Refused when a step has none that can do it."""
    rows = LiveRepository(session).of(organization_id)
    found = {kind: connected(row) for kind, row in rows.items() if row.enabled}
    for question in asked:
        able = _able(question.row.action)
        if question.row.skip is None and not any(s.kind in found for s in able):
            raise ConflictError(
                f"'{question.row.name}' needs {_either([s.title for s in able])}, and no such "
                "connection is switched on. Connect it under Live connections, check it and "
                "switch it on",
                details={"systems": [s.kind for s in able]},
            )
    if not found:
        raise ConflictError(
            "No connection to a real system is switched on. Connect one under Live connections, "
            "check it and switch it on"
        )
    return found


# From the systems -------------------------------------------------------------------------------
def look(side: Side, connections: Mapping[str, Connected], asked: list[Question]) -> list[LiveRow]:
    """Ask each system for each name. It reads only: the line refuses anything else."""
    if (n := len({(w.names, w.local, w.ids) for q in asked for w in q.wanted})) > MOST:
        raise ConflictError(
            f"The incident names {n} things to look up in the real systems. One run takes at most "
            f"{MOST}: do this by hand",
            details={"limit": MOST},
        )
    asker = _Asker(side, connections)
    rows: list[LiveRow] = []
    try:
        for question in asked:
            rows += _of_step(question, connections, asker)
    except LiveError as error:
        raise ConflictError(f"The real systems could not be looked at. {error}"[:500]) from None
    except Exception as error:  # noqa: BLE001 - the kind only: the text could hold the credential
        logger.error("live_look_failed", kind=type(error).__name__)
        raise ConflictError(f"The real systems could not be looked at. {WRONG}") from None
    return rows


class _Asker:
    """Asks the connected systems, each thing once for one plan."""

    def __init__(self, side: Side, connections: Mapping[str, Connected]) -> None:
        self._side = side
        self._connections = connections
        self._lines: dict[str, System] = {}
        self._known: dict[tuple[str, str, Wanted], list[Real]] = {}

    def find(self, kind: str, act: LiveAction, wanted: Wanted) -> list[Real]:
        key = kind, act.action, wanted
        if key not in self._known:
            names = wanted.names_in(kind)
            if kind not in self._lines:
                connection = self._connections[kind]
                self._lines[kind] = self._side.open(connection, PLAN_SECONDS, read_only=True)
            self._known[key] = (
                self._lines[kind].find(act, names, wanted.bare) if names or wanted.bare else []
            )
        return self._known[key]

    def everybody(self, action: str, wanted: Wanted) -> Somebody:
        """What all the systems call the accounts behind this name. An account that is protected
        under a name that only Entra ID knows is the same person's in Okta, also when the step
        has nothing to do in Entra ID."""
        who = NOBODY
        for kind in self._connections:
            actions = SYSTEMS[kind].actions
            act = actions.get(action) or actions["disable_account"]
            for real in self.find(kind, act, wanted):
                who = who.and_also(everything_named(real, NOBODY))
        return who


def _of_step(
    question: Question, connections: Mapping[str, Connected], asker: _Asker
) -> list[LiveRow]:
    base = question.row
    plain = LiveRow(base.name, base.action, base.kind, base.target, base.reversible, base.skip)
    if base.skip is not None:
        return [plain]
    able = [s for s in _able(base.action) if s.kind in connections]
    found: dict[tuple[str, str], LiveRow] = {}
    others: list[LiveRow] = []
    for wanted in question.wanted:
        known = False
        everybody = wanted.who.and_also(named(*wanted.names))
        if base.kind == "account":
            everybody = everybody.and_also(asker.everybody(base.action, wanted))
        for system in able:
            act = system.actions[base.action]
            reals = asker.find(system.kind, act, wanted)
            known = known or bool(reals)
            if len(reals) > 1:
                shown = _either([r.login for r in reals[:5]], "and")
                why = f"{system.title} has several that fit: {shown}. Do this by hand"
                others.append(replace(plain, target=wanted.shown[:255], skip=why))
            elif reals:
                real, key = reals[0], (system.kind, reals[0].id)
                if real.refuse is None and (other := another_company(real, wanted)):
                    why = f"The logs say {other[:200]}, and {system.title} does not have this "
                    why += f"account under that company: {real.login}. Do this by hand"
                    real = replace(real, refuse=why)
                who = everybody if key not in found else everybody.and_also(found[key].who)
                found[key] = replace(
                    plain,
                    target=f"{system.kind}:{real.login}"[:255],
                    reversible=act.reversible,
                    skip=real.refuse,
                    what=f"{system.title} has it as {real.shown}. This {act.what}",
                    act=act,
                    real=real,
                    where=connections[system.kind].where,
                    who=who,
                )
        if not known and not wanted.quiet:
            why = _not_found(wanted, able, _WORDS[base.kind])
            others.append(replace(plain, target=wanted.shown[:255], skip=why))
    rows = [*found.values(), *others]
    if not rows:
        rows = [replace(plain, skip=f"The incident names no {_WORDS[base.kind]} known there")]
    return rows


def _not_found(wanted: Wanted, able: Sequence[type[System]], word: str) -> str:
    shown, titles = wanted.shown[:200], _either([s.title for s in able], "and")
    if not any(wanted.names_in(s.kind) for s in able):
        return (
            f"The logs do not say which company or system {shown} is of, and in {titles} that can "
            "be somebody else. Do this by hand"
        )
    verb = "knows" if len(able) == 1 else "know"
    unsure = able[0].unsure if len(able) == 1 else ""
    return f"{titles} {verb} no {word} {shown}{unsure}"


def another_company(real: Real, wanted: Wanted) -> str | None:
    """A login of the logs with the same name as this account, in a company that the system does
    not know it under: ann@one.example is not the ann of another one. The system's own id, and an
    ARN with its account number, leave no doubt."""
    names = {n.lower() for n in (*wanted.names, *wanted.ids)}
    login = split_login(real.login)
    if real.kind != "account" or real.system == "aws" or real.id.lower() in names or login is None:
        return None
    for name in sorted({*wanted.names, *wanted.who.names}):
        said = split_login(name)
        same_name = said is not None and bool(said[1]) and said[0] == login[0]
        if same_name and not any(same_login(name, own) for own in (real.login, *real.names)):
            return name
    return None


# From the database again ------------------------------------------------------------------------
def everything_named(real: Real, who: Somebody) -> Somebody:
    """What the system calls it, and what the logs and the directory know of it."""
    return named(*real.names, *real.also, real.id, real.login, real.shown).and_also(who)


def why_protected(protection: Protection, real: Real, who: Somebody) -> str | None:
    reason = protection.why({"it": everything_named(real, who)}).get("it")
    if reason is None:
        return None
    words = "it belongs to, or is," if real.kind == "key" else "this is"
    return f"Left alone: {words} {reason}"


def make_plan(session: Session, settings: Settings, case: Case, looked: Sequence[LiveRow]) -> Plan:
    protection = Protection(session, settings, case.incident.organization_id)
    rows: list[Row] = []
    said: set[str] = set()
    for row in looked:
        if row.real is not None and (why := why_protected(protection, row.real, row.who)):
            said |= {str(row.target), *row.who.names}
            row = replace(row, skip=why, protected=True)
        rows.append(row)
    resolver = Resolver(session, case)
    people = resolver.people()
    notes = [(_NOTE, "it acts on real systems"), *behind(protection.why(people), said)]
    return Plan(rows, resolver.too_many_alerts, notes, people)


def live_rows(plan: Plan, status: str) -> list[dict[str, Any]]:
    """The plan as the steps of a run, with what was found and what will be done."""
    rows = stored_rows(plan, status)
    for row, values in zip(plan.rows, rows, strict=False):
        if isinstance(row, LiveRow) and row.real is not None and row.skip is None:
            values["reason"] = row.what[:500]
            values["before"] = row.held(row.real.state)
    return rows


def dry_rows(plan: Plan, now: datetime) -> list[dict[str, Any]]:
    """For a dry run: the state as it is, and as it would be. A step sees what the ones before it
    would have left."""
    rows = live_rows(plan, "planned")
    states: dict[tuple[str, str], State] = {}
    for row, values in zip(plan.rows, rows, strict=False):
        values["started_at"] = values["finished_at"] = now
        if not isinstance(row, LiveRow) or row.act is None or row.real is None or row.skip:
            continue
        key = row.real.system, row.real.id
        left = states.setdefault(key, {})
        before = {name: left.get(name, value) for name, value in row.real.state.items()}
        after = row.act.after(before)
        left.update(after)
        values["before"], values["after"] = row.held(before), row.held(after)
        if row.act.is_so(before):
            values["status"], values["reason"] = "no_change", row.act.already
    return rows


def same_things(plan: Plan, stored_: Sequence[RunActionRecord]) -> bool:
    """Whether a stored run, dry or not, is about exactly the same steps on the same things in the
    same tenants."""
    now = [
        (r.name, r.action, r.target, r.id, r.where if r.id else None)
        for r in plan.rows
        if isinstance(r, LiveRow)
    ]
    then = []
    for a in stored_:
        place = place_of(a.before) if a.status != "skipped" else {}
        then.append((a.name, a.action, a.target, place.get("id"), place.get("where")))
    return now == then
