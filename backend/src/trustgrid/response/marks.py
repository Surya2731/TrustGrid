"""Who changed each part of a simulated target last, and who relies on it (RSP-04).

Undo must leave alone what something else has changed since. Comparing values is not enough: when a
run disables an account, a person enables it and another run disables it again, the value is what
the first run left, and undoing that run would undo the second one. So the stored state carries,
under MARKS, which step last changed each field.

A run that finds an account disabled already changes nothing, but its incident counts on it. Under
RELY the state carries which runs do, for each field: what the first run did then stays.

A step on a real system stores under LIVE what it acted on: the system, the tenant and its id
there (live/look.py).

Nobody is shown these parts.
"""

from collections.abc import Iterable, Mapping
from copy import deepcopy
from typing import Any

MARKS = "_by"
RELY = "_rely"
LIVE = "_live"
Rely = dict[str, dict[str, str]]  # field -> the runs that rely on it -> how they are called


def plain(state: Mapping[str, Any] | None) -> dict[str, Any]:
    """The state as people and adapters see it."""
    return deepcopy({k: v for k, v in (state or {}).items() if k not in (MARKS, RELY, LIVE)})


def shown(state: Mapping[str, Any] | None) -> dict[str, Any] | None:
    return None if state is None else plain(state)


def marks(state: Mapping[str, Any] | None) -> dict[str, str]:
    found = (state or {}).get(MARKS)
    return dict(found) if isinstance(found, dict) else {}


def rely(state: Mapping[str, Any] | None) -> Rely:
    found = (state or {}).get(RELY)
    return deepcopy(found) if isinstance(found, dict) else {}


def marked(state: Mapping[str, Any], held: Mapping[str, str], runs: Rely) -> dict[str, Any]:
    runs = {name: who for name, who in runs.items() if who}
    return {
        **plain(state), **({MARKS: dict(held)} if held else {}), **({RELY: runs} if runs else {}),
    }  # fmt: skip


def by(run_id: str, position: int) -> str:
    return f"{run_id}:{position}"


def signed(
    state: Mapping[str, Any], before: Mapping[str, Any], fields: Iterable[str], who: str
) -> dict[str, Any]:
    """The new state, with those fields marked as changed by `who`. Nobody relies on what they
    were any more."""
    changed = set(fields)
    left = {name: runs for name, runs in rely(before).items() if name not in changed}
    return marked(state, {**marks(before), **dict.fromkeys(changed, who)}, left)


def relied_on(
    state: Mapping[str, Any], fields: Iterable[str], run_id: str, reference: str
) -> dict[str, Any]:
    """The state with a note that this run relies on those fields, except on what it did itself."""
    held, runs = marks(state), rely(state)
    for name in fields:
        if held.get(name, "").split(":")[0] != run_id:
            runs.setdefault(name, {})[run_id] = reference
    return marked(state, held, runs)


def released(state: Mapping[str, Any], run_id: str) -> dict[str, Any]:
    """The state without this run's notes."""
    runs = {n: {r: v for r, v in who.items() if r != run_id} for n, who in rely(state).items()}
    return marked(state, marks(state), runs)


def others(state: Mapping[str, Any], fields: Iterable[str], run_id: str) -> list[str]:
    """How the other runs that rely on those fields are called."""
    found = rely(state)
    return sorted({v for n in fields for r, v in found.get(n, {}).items() if r != run_id})


def owner_of(state: Mapping[str, Any] | None) -> tuple[str, str] | None:
    """(run_id, reference) of the earlier run whose change a `no_change` step relies on."""
    raw = (state or {}).get(RELY)
    owner = raw.get("owner") if isinstance(raw, dict) else None
    if isinstance(owner, dict) and isinstance(owner.get("run_id"), str):
        return owner["run_id"], str(owner.get("reference", ""))
    return None


def with_owner(state: Mapping[str, Any], run_id: str, reference: str) -> dict[str, Any]:
    """Store on a `no_change` action's state which earlier run owns the state it counts on."""
    copy = dict(state)
    raw = copy.get(RELY)
    meta = dict(raw) if isinstance(raw, dict) else {}
    meta["owner"] = {"run_id": run_id, "reference": reference}
    copy[RELY] = meta
    return copy


def waiting_undo(state: Mapping[str, Any] | None) -> str | None:
    """The rollback reason saved when an undo had to wait for relying runs to give up first."""
    raw = (state or {}).get(RELY)
    why = raw.get("waiting_why") if isinstance(raw, dict) else None
    return why if isinstance(why, str) else None


def with_waiting(state: Mapping[str, Any] | None, why: str) -> dict[str, Any]:
    copy = dict(state or {})
    raw = copy.get(RELY)
    meta = dict(raw) if isinstance(raw, dict) else {}
    meta["waiting_why"] = why
    copy[RELY] = meta
    return copy


def without_waiting(state: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if state is None:
        return None
    copy = dict(state)
    raw = copy.get(RELY)
    if isinstance(raw, dict) and "waiting_why" in raw:
        meta = {k: v for k, v in raw.items() if k != "waiting_why"}
        if meta:
            copy[RELY] = meta
        else:
            copy.pop(RELY, None)
    return copy
