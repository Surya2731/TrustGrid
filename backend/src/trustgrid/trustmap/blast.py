"""The blast radius of a vendor or an integration: what could be reached if it were
compromised (TRM-05).

Starting from the integrations of a vendor (or one integration), it adds everything they can
create, and what those can create, until nothing new appears (a circle is visited once). Over all
the integrations reached it gives:

* the data they can reach: each category (mail, files, ...) at the highest access any of them has;
* the systems they sit in (the source each was imported from);
* the people who authorised them, and whether a scope reaches everyone's data, not only theirs;
* how risky the worst scope is.

Only what the inventory says is reported. A scope we do not recognise adds no data and is counted,
so it cannot make the radius look smaller than it is. Pure code: no database, no clock.
"""

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from trustgrid.trustmap.scopes import NormalizedScope, RiskLevel, highest_risk, is_org_wide

_RANK = {"read": 0, "write": 1, "admin": 2}
_ACCESS = ("read", "write", "admin")


@dataclass(frozen=True)
class BlastItem:
    id: str
    source: str
    external_id: str
    vendor: str
    name: str
    scopes: Sequence[NormalizedScope]
    users: Sequence[str] = ()
    can_create: Sequence[str] = ()  # "source:external_id", or an id in the same source


@dataclass(frozen=True)
class Reached:
    id: str
    name: str
    vendor: str
    source: str
    via: str | None  # the integration that can create it; None for a starting point
    depth: int


@dataclass(frozen=True)
class BlastResult:
    found: bool
    message: str | None
    integrations: list[Reached]
    data: dict[str, str]
    systems: list[str]
    users: list[str]
    organization_wide: bool
    organization_wide_scopes: list[str]
    unrecognised_scopes: int
    risk: RiskLevel


def _empty(message: str) -> BlastResult:
    return BlastResult(False, message, [], {}, [], [], False, [], 0, "unknown")


def blast_radius(
    items: Sequence[BlastItem], *, vendor: str | None = None, integration_id: str | None = None
) -> BlastResult:
    """The radius of every integration of `vendor` (any case), or of one integration by id."""
    by_key = {(i.source, i.external_id): i for i in items}
    if integration_id is not None:
        start = [i for i in items if i.id == integration_id]
        missing = "No integration is recorded with that id"
    else:
        wanted = (vendor or "").strip().casefold()
        start = [i for i in items if wanted and i.vendor.casefold() == wanted]
        missing = "No integration is recorded for that vendor"
    if not start:
        return _empty(missing)

    seen: dict[str, Reached] = {}
    queue: deque[tuple[BlastItem, str | None, int]] = deque((i, None, 0) for i in start)
    reached: list[BlastItem] = []
    while queue:
        current, via, depth = queue.popleft()
        if current.id in seen:
            continue
        seen[current.id] = Reached(
            current.id, current.name, current.vendor, current.source, via, depth
        )
        reached.append(current)
        for ref in current.can_create:
            source, _, external = ref.partition(":")
            made = by_key.get((source, external)) or by_key.get((current.source, ref))
            if made is not None and made.id not in seen:
                queue.append((made, current.name, depth + 1))

    data: dict[str, int] = {}
    users: dict[str, str] = {}
    wide: list[str] = []
    unrecognised = 0
    scopes: list[NormalizedScope] = []
    for item in reached:
        for scope in item.scopes:
            scopes.append(scope)
            if scope.access is None:
                unrecognised += 1
                continue
            data[scope.category] = max(data.get(scope.category, -1), _RANK[scope.access])
            if is_org_wide(scope) and scope.raw not in wide:
                wide.append(scope.raw)
        for user in item.users:
            users.setdefault(user.casefold(), user)
    return BlastResult(
        True,
        None,
        [seen[i.id] for i in reached],
        {category: _ACCESS[rank] for category, rank in data.items()},
        sorted({i.source for i in reached}),
        sorted(users.values(), key=str.casefold),
        bool(wide),
        wide,
        unrecognised,
        highest_risk(scopes),
    )
