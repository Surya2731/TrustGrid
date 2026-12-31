"""Which dependencies deserve a look, and why (TRM-09). Pure code.

A flag is a reason to look and not a verdict: most install scripts and most new packages are fine.
That is why only a lookalike name is `high`, and an install script counts for more in a package
that has just come in, because that is how a poisoned release runs its code first.
"""

from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from typing import Literal
from uuid import UUID, uuid5

from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface, Target
from trustgrid.supply.changes import Change, ChangeKind
from trustgrid.supply.lookalike import lookalike_of
from trustgrid.supply.model import Package
from trustgrid.supply.names import PUBLIC_REGISTRIES

FlagCode = Literal[
    "lookalike", "unknown_registry", "install_script", "unpinned", "new", "version_changed"
]
Severity = Literal["info", "low", "medium", "high"]
CODES: tuple[FlagCode, ...] = (
    "lookalike", "unknown_registry", "install_script", "unpinned", "new", "version_changed",
)  # fmt: skip
_SEVERITIES: tuple[Severity, ...] = ("high", "medium", "low", "info")
_EVENT_IDS = UUID("5b0f6b8e-3f0c-4a7e-9d5b-6c1f0a2e7d11")
SOURCE = "supply-import"  # what the events are filed under


@dataclass(frozen=True)
class Flag:
    code: FlagCode
    severity: Severity
    text: str


Codes = tuple[tuple[FlagCode, Severity], ...]


@lru_cache(maxsize=256)
def codes_of(
    *,
    own: bool,
    lookalike: bool,
    known_host: bool,
    install_script: bool,
    pinned: bool,
    change: ChangeKind | None,
) -> Codes:
    """What is worth a look about a package, most serious first. `own`: it is the application
    itself. Only a few dozen answers exist, so a very long list is judged quickly."""
    if own:
        return (("install_script", "low"),)
    found: list[tuple[FlagCode, Severity]] = []
    if lookalike:
        found.append(("lookalike", "high"))
    if not known_host:
        found.append(("unknown_registry", "medium"))
    if install_script:
        found.append(("install_script", "low" if change is None else "medium"))
    if not pinned:
        found.append(("unpinned", "low"))
    if change is not None:
        found.append((change, "info"))
    return tuple(sorted(found, key=lambda f: _SEVERITIES.index(f[1])))


@lru_cache(maxsize=256)
def rank(codes: Codes) -> tuple[int, int]:
    """For sorting: the most serious flag first, then the number of flags."""
    return min(_SEVERITIES.index(severity) for _, severity in codes), -len(codes)


def flags_of(package: Package, change: Change | None, codes: Codes) -> tuple[Flag, ...]:
    """The same with a text each."""
    return tuple(Flag(code, severity, _text(code, package, change)) for code, severity in codes)


def _text(code: FlagCode, package: Package, change: Change | None) -> str:
    if code == "lookalike":
        popular = lookalike_of(package.ecosystem, package.name)
        return f"The name is one letter away from the well-known package {popular}"
    if code == "unknown_registry":
        return f"It is downloaded from {package.package_host}, which is not an approved registry"
    if code == "install_script":
        if package.depth == 0:
            return "The application itself runs a script when it is installed"
        if change is None:
            return "It runs a script when it is installed"
        return "It runs a script when it is installed, and this version has just come in"
    if code == "unpinned":
        return "No exact version is set, so the next install can bring another one"
    if code == "new" or change is None:
        return "It was not in the list before this one"
    was, now = change.from_version or "not pinned", change.to_version or "not pinned"
    return f"The version changed: {was} to {now}"


def is_public_registry(host: str) -> bool:
    return host in PUBLIC_REGISTRIES


def dependency_events(
    project: str,
    project_id: str,
    packages: Iterable[Package],
    changes: Collection[Change],
    now: datetime,
    *,
    synthetic: bool,
) -> list[Event]:
    """One `dependency_added` event for each new package, for the rules (DR-024)."""
    new = {(c.ecosystem, c.name) for c in changes if c.kind == "new"}
    copies: dict[tuple[str, str], list[Package]] = defaultdict(list)
    for p in packages:
        if (p.ecosystem, p.name) in new:
            copies[(p.ecosystem, p.name)].append(p)
    events = []
    for (ecosystem, name), found in copies.items():
        first = min(found, key=lambda p: p.depth)
        # of several copies, the one from an unusual place is the one to know of
        hosts = sorted(
            {p.package_host for p in found if p.package_host},
            key=lambda h: (is_public_registry(h), h),
        )
        about = {
            "version": first.version,
            "registry": hosts[0] if hosts else None,
            "lookalike_of": lookalike_of(ecosystem, name),
        }
        key = f"{project_id}|{ecosystem}|{name}|{first.version}|{now.isoformat()}"
        events.append(
            Event(
                id=str(uuid5(_EVENT_IDS, key)),  # storing one list twice tells it once
                ts=now,
                source_type=SourceType.BUILD,
                source_id=SOURCE,
                surface=Surface.BUILD,
                actor=Actor(id=project, type=ActorType.MACHINE, name=project),
                action="dependency_added",
                target=Target(type="package", id=name),
                outcome=Outcome.SUCCESS,
                attributes={  # what is not known is left out: "no registry" is not a bad one
                    "ecosystem": ecosystem,
                    "install_script": any(p.install_script for p in found),
                    **{key: value for key, value in about.items() if value is not None},
                },
                synthetic=synthetic,
            )
        )
    return events
