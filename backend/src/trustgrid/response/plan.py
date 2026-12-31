"""What a playbook will do for an incident: every step with its targets, before anything is done
(RSP-01, RSP-03).

The plan is made when a run is asked for and stored with it. It is made again when somebody
approves, and must still be the same: an approval covers exactly the targets the approver saw.
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.models import RunActionRecord, SimulatedTargetRecord
from trustgrid.response.adapters import Registry, State, Target, TargetKind
from trustgrid.response.guardrails import MAX_NAMED, Protection, Somebody
from trustgrid.response.marks import plain
from trustgrid.response.playbook import Playbook, Step
from trustgrid.response.targets import Case, Resolver

MAX_ROWS = 1000  # steps times targets
_WORDS = {"key": "key", "grant": "OAuth grant"}
_KINDS: dict[str, TargetKind] = {
    "account": "account", "grant": "grant", "key": "key", "host": "host", "address": "address",
}  # fmt: skip


@dataclass(frozen=True)
class Row:
    name: str
    action: str
    kind: TargetKind
    target: str | None
    reversible: bool
    skip: str | None = None  # why it will not be done
    record: SimulatedTargetRecord | None = field(default=None, compare=False)
    protected: bool = field(default=False, compare=False)

    @property
    def key(self) -> tuple[str, str, str, str | None, bool]:
        """What an approver agreed to. Reasons may be worded with a severity that moved on."""
        return self.name, self.action, self.kind, self.target, self.skip is None


@dataclass(frozen=True)
class Plan:
    rows: list[Row]
    too_many_alerts: bool
    # What an approver has to know, and why it must not run on its own: with names, and without.
    notes: list[tuple[str, str]] = field(default_factory=list)
    people: dict[str, Somebody] = field(default_factory=dict)  # behind the incident
    known: dict[str, Somebody] = field(default_factory=dict)  # by target, from the logs

    def _acting(self) -> list[Row]:
        return [r for r in self.rows if r.skip is None and r.kind != "none"]

    @property
    def affected(self) -> int:
        """How many different things it acts on."""
        return len({(r.kind, r.target) for r in self._acting()})

    @property
    def actions(self) -> int:
        return len(self._acting())

    @property
    def protected(self) -> list[str]:
        return list(dict.fromkeys(str(r.target) for r in self.rows if r.protected))

    @property
    def only_messages(self) -> bool:
        return all(r.kind == "none" for r in self.rows)

    def same_as(self, stored: Sequence[RunActionRecord]) -> bool:
        return [r.key for r in self.rows] == [
            (a.name, a.action, a.target_kind, a.target, a.status == "waiting") for a in stored
        ]


def make_plan(
    session: Session, settings: Settings, adapters: Registry, playbook: Playbook, case: Case
) -> Plan:
    resolver = Resolver(session, case)
    rows: list[Row] = []
    for step in playbook.steps:
        rows += _rows(resolver, adapters, step, case)
    protection = Protection(session, settings, case.incident.organization_id)
    protected = protection.reasons([r.record for r in rows if r.record is not None], resolver.known)
    rows = [
        replace(r, skip=protected[r.record.id], protected=True)
        if r.record is not None and r.record.id in protected and (r.skip is None)
        else r
        for r in rows
    ]
    if all(s.target is None for s in playbook.steps):  # it only tells somebody
        return Plan(rows, too_many_alerts=False)
    people = resolver.people()
    notes = _notes(rows, resolver, protection.why(people))
    return Plan(rows, resolver.too_many_alerts, notes, people, resolver.known)


def _notes(
    rows: Sequence[Row], resolver: Resolver, protected: dict[str, str]
) -> list[tuple[str, str]]:
    """What the steps would do to protected accounts without acting on them, and what nobody is
    known to own. An automatic run does none of it; a person may, knowing this."""
    acting = {(r.kind, r.target): r for r in rows if r.skip is None and r.record is not None}
    theirs, nobodys = [], []
    said = {str(r.target) for r in rows if r.protected}
    for (kind, ref), row in acting.items():
        if kind in ("host", "address"):
            for name in sorted(resolver.users_of(str(ref)) & protected.keys()):
                said.add(name)
                theirs.append(f"{ref} belongs to {name}, which is {protected[name]}")
        elif kind in ("key", "grant") and row.record is not None:
            owner = row.record.state.get("account")
            if not (isinstance(owner, str) and owner.strip()):
                nobodys.append(f"Nobody is known to own the {_WORDS[kind]} {ref}")
    return [
        *_first(theirs, "it acts on something of a protected account"),
        *behind(protected, said),
        *_first(nobodys, "it acts on a key or grant without a known owner"),
    ]


def behind(protected: dict[str, str], said: Collection[str]) -> list[tuple[str, str]]:
    """The protected ones behind the incident, but for those that something was said of."""
    known = {name.casefold() for name in said}
    notes = [
        f"{name} is behind this incident and is {why}"
        for name, why in sorted(protected.items())
        if name.casefold() not in known
    ]
    return _first(notes, "a protected account is behind the incident")


def _first(notes: list[str], summary: str) -> list[tuple[str, str]]:
    found = [(note[:500], summary) for note in notes[:MAX_NAMED]]
    if (more := len(notes) - MAX_NAMED) > 0:
        found.append((f"And {more} more like the last one", summary))
    return found


def _rows(resolver: Resolver, adapters: Registry, step: Step, case: Case) -> list[Row]:
    adapter = adapters[step.action]
    base = Row(step.title, step.action, adapter.target_kind, None, adapter.reversible)
    if step.when is not None and not step.when.holds(case.facts):
        shown = step.channel if step.target is None else None
        return [replace(base, target=shown, skip=step.when.why_not(case.facts))]
    if step.target is None:
        return [replace(base, target=step.channel)]
    rows = []
    for found in resolver.find(step.target, adapter.target_kind):
        skip = found.why
        if found.target is not None:
            skip = adapter.refuses(target_of(found.target))
        rows.append(replace(base, target=found.name, skip=skip, record=found.target))
    return rows


def target_of(record: SimulatedTargetRecord) -> Target:
    return Target(as_kind(record.kind), record.ref, plain(record.state))


def as_kind(kind: str) -> TargetKind:
    return _KINDS.get(kind, "none")


def stored_rows(
    plan: Plan, status: str, reason: str | None = None, *, most: int = MAX_ROWS
) -> list[dict[str, Any]]:
    """The plan as the steps of a run: those that will be done with that status and reason."""
    return [
        {
            "position": n,
            "name": row.name,
            "action": row.action,
            "target_kind": row.kind,
            "target": row.target,
            "status": status if row.skip is None else "skipped",
            "reason": reason if row.skip is None else row.skip[:500],
            "reversible": row.reversible,
            "before": None,
            "after": None,
            "started_at": None,
            "finished_at": None,
        }
        for n, row in enumerate(plan.rows[:most], start=1)
    ]


def dry_rows(plan: Plan, adapters: Registry, now: datetime) -> list[dict[str, Any]]:
    """The same for a dry run: what each step would change, worked out and not done. A step sees
    what the ones before it would have left."""
    rows = stored_rows(plan, "planned")
    states: dict[tuple[str, str | None], State] = {}
    for row, stored in zip(plan.rows, rows, strict=False):
        stored["started_at"] = stored["finished_at"] = now
        if row.skip is not None or row.record is None or row.target is None:
            continue
        adapter = adapters[row.action]
        before = states.get((row.kind, row.target), plain(row.record.state))
        target = Target(row.kind, row.target, before)
        after = adapter.preview(target, now)
        states[row.kind, row.target] = after
        stored["before"], stored["after"] = before, after
        if after == before:
            stored["status"], stored["reason"] = "no_change", adapter.unchanged(target)
    return rows
