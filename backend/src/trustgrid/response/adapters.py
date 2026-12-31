"""The interface every containment action implements, and the loader that decides which ones exist
(RSP-02).

An adapter knows one action on one kind of target. The engine reads the target's state, asks the
adapter what would change (`preview`) or to change it (`apply`), and stores the state it gives back
with the step that caused it. `preview` never changes anything; `apply` may take a while, so it runs
under a timeout with no database lock held. Doing the same thing twice changes nothing the second
time, which the engine sees by the state staying the same.

This version acts on simulated systems only. Adapters for real ones (RSP-10) will use this same
interface; until then `load_adapters` refuses to register one.
"""

from collections.abc import Iterable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from trustgrid.core.errors import ConfigError

State = dict[str, Any]
TargetKind = Literal["account", "grant", "key", "host", "address", "none"]


class ActionError(Exception):
    """The action did not work. The message is shown to people."""


@dataclass(frozen=True)
class Target:
    kind: TargetKind
    ref: str
    state: State = field(default_factory=dict)  # a copy: changing it changes nothing


class Adapter(Protocol):
    @property
    def action(self) -> str: ...  # as playbooks write it
    @property
    def title(self) -> str: ...
    @property
    def noun(self) -> str: ...  # what it acts on, in words
    @property
    def target_kind(self) -> TargetKind: ...
    @property
    def live(self) -> bool: ...  # whether it reaches a real system
    @property
    def reversible(self) -> bool: ...
    @property
    def cannot_undo(self) -> str | None: ...  # why not, when it is not reversible
    @property
    def holds(self) -> tuple[str, ...]: ...  # the fields a run relies on once they are as it wants

    def refuses(self, target: Target) -> str | None:
        """Why this must not be done to that target, whatever a playbook says. None: it may."""

    def preview(self, target: Target, now: datetime) -> State:
        """The state it would leave."""

    def unchanged(self, target: Target) -> str:
        """What to say when there was nothing to change."""

    def apply(self, target: Target, now: datetime) -> State:
        """Do it, and return the state after. Raises ActionError when it does not work."""

    def undo(self, target: Target, before: State, after: State) -> State:
        """Put back what `apply` changed, and return the state after that."""


Registry = dict[str, Adapter]


def changed_fields(before: State, after: State) -> list[str]:
    return sorted(k for k in {*before, *after} if before.get(k) != after.get(k))


def put_back(now: State, before: State, after: State) -> State:
    """`now` with only what changed between `before` and `after` as it was before."""
    state = deepcopy(now)
    for name in changed_fields(before, after):
        if name in before:
            state[name] = deepcopy(before[name])
        else:
            state.pop(name, None)
    return state


def load_adapters(candidates: Iterable[Adapter] | None = None) -> Registry:
    """The actions playbooks can use, by name. Only the simulated ones of this package, whatever
    the settings say: being called simulated is not enough, it must be built on that class."""
    from trustgrid.response.simulated import ADAPTERS, SimulatedAdapter

    found: Registry = {}
    for adapter in ADAPTERS if candidates is None else candidates:
        if not isinstance(adapter, SimulatedAdapter) or adapter.live:
            raise ConfigError(
                f"The adapter for {adapter.action} is not a simulated one. This version acts on "
                "simulated systems only (RSP-10 adds real ones)."
            )
        if adapter.action in found:
            raise ConfigError(f"Two adapters for {adapter.action}")
        found[adapter.action] = adapter
    return found
