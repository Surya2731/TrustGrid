"""What Entra ID, Okta and AWS IAM have in common, as the plan and the steps see them.

A system finds a thing only by its exact id or its exact login, and gives back everything the system
itself calls it. The protected accounts are compared with those names too: an account that nobody
here ever linked to `break-glass@corp.example` is still that account when the system says so.
"""

import json
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal

from trustgrid.collect.http import HttpResponse
from trustgrid.response.adapters import State, TargetKind
from trustgrid.response.live.errors import LiveError
from trustgrid.response.live.http import USER_AGENT, Line

SystemKind = Literal["entra", "okta", "aws"]


@dataclass(frozen=True)
class Real:
    """One account, app or key of a real system, as it is now."""

    system: SystemKind
    kind: TargetKind
    id: str  # what the system itself knows it by; never given to another one
    login: str  # what people know it by
    shown: str  # its name, for people
    state: State  # only what the action has to do with
    names: tuple[str, ...]  # everything it is called, or its owner is
    refuse: str | None = None  # why this action must not, or cannot, be done to it
    stamp: str | None = None  # the system's own mark of when that state last changed
    also: tuple[str, ...] = ()  # more that can name it: only to compare with protected accounts


@dataclass(frozen=True)
class LiveAction:
    """What an action of a playbook does in one system."""

    action: str
    kind: TargetKind
    what: str  # said in the plan, before anybody approves
    wanted: State
    already: str = ""
    cannot_undo: str | None = None
    leaves: State = field(default_factory=dict)  # what else is so once it is done

    @property
    def reversible(self) -> bool:
        return self.cannot_undo is None

    def after(self, state: State) -> State:
        return {**state, **self.wanted, **self.leaves}

    def is_so(self, state: State) -> bool:
        return all(state.get(name) == value for name, value in self.wanted.items())


@dataclass(frozen=True)
class SettingSpec:
    pattern: str
    example: str


@dataclass(frozen=True)
class Spec:
    """What a connection of this kind is made of. The credential's values are never shown."""

    settings: dict[str, SettingSpec]
    credential: dict[str, SettingSpec] = field(repr=False)


class System(ABC):
    kind: ClassVar[SystemKind]
    title: ClassVar[str]
    spec: ClassVar[Spec]
    actions: ClassVar[dict[str, LiveAction]]
    unsure: ClassVar[str] = ""  # what else it can mean when it knows no such thing

    def __init__(self, settings: dict[str, str], credential: dict[str, str], line: Line) -> None:
        self._settings = settings
        self._credential = credential
        self.line = line

    def __repr__(self) -> str:  # it holds the credential
        return f"<{type(self).__name__}>"

    @classmethod
    @abstractmethod
    def hosts(cls, settings: dict[str, str]) -> frozenset[str]:
        """The only hosts it is ever asked at."""

    @classmethod
    @abstractmethod
    def where(cls, settings: dict[str, str]) -> str:
        """The tenant, so that nothing is done or undone in another one."""

    @abstractmethod
    def check(self) -> None:
        """One read. Raises LiveError when the connection does not work."""

    @abstractmethod
    def find(self, action: LiveAction, names: Sequence[str], ids: Sequence[str] = ()) -> list[Real]:
        """Everything with exactly one of these ids or logins, or with one of `ids`, which can be
        logins of some other system and so count as this system's own ids only. More than one is
        for the caller to refuse."""

    @abstractmethod
    def read(self, action: LiveAction, thing_id: str, login: str) -> Real | None:
        """The one with this id, as it is now."""

    @abstractmethod
    def do(self, action: LiveAction, real: Real, *, undo: bool = False) -> None:
        """Make the change, or the opposite one. Returns only when the system said it is done."""


def unique(found: Sequence[Real | None]) -> list[Real]:
    return list({real.id: real for real in found if real is not None}.values())


def texts(*values: Any) -> tuple[str, ...]:
    """Those that are text, once each."""
    flat = [v for value in values for v in (value if isinstance(value, list) else [value])]
    return tuple(dict.fromkeys(v.strip() for v in flat if isinstance(v, str) and v.strip()))


def headers(**more: str) -> dict[str, str]:
    return {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
        **{name.replace("_", "-"): value for name, value in more.items()},
    }


def document(answer: HttpResponse, title: str) -> dict[str, Any]:
    try:
        found = json.loads(answer.body)
    except (ValueError, RecursionError):
        found = None
    if not isinstance(found, dict):
        raise LiveError(f"{title} answered with something that could not be read")
    return found


def refused(status: int, title: str, needs: str) -> LiveError:
    """A clear no. Nothing was changed."""
    if status == 401:
        return LiveError(f"{title} refused the credential of this connection")
    if status == 403:
        return LiveError(f"{title} does not allow this credential to do that. It needs {needs}")
    return LiveError(f"{title} refused the request (status {status})")
