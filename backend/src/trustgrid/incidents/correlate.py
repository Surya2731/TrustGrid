"""Which alerts are one incident (TEL-04). Pure code.

Alerts of one organization belong together when they share a person, a device, an address or a
session (their keys, see people.py) and no more than `incident_window_minutes` pass between the end
of one and the start of the other. It chains: A with B and B with C puts all three together.

Severity is the highest among the alerts, one step higher when they cover more than one surface:
an attacker who is moving between systems is worse than any single step of it.
"""

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from trustgrid.incidents.priority import RANK, SEVERITIES

OPENS_ALONE = "high"  # one alert this severe is worth a case; a lesser one waits for company


@dataclass(frozen=True)
class Item:
    """What correlation reads of an alert."""

    id: str
    keys: frozenset[str]
    first_seen: datetime
    last_seen: datetime
    severity: str
    surfaces: tuple[str, ...] = ()
    synthetic: bool = False
    incident_id: str | None = None  # an open incident it is in already
    incident_number: int = 0


@dataclass(frozen=True)
class Group:
    items: tuple[Item, ...]
    incident_id: str | None  # the open incident they join; None: they are one of their own


def incident_severity(severities: Iterable[str], surfaces: Iterable[str]) -> tuple[str, str]:
    """(severity, base severity): the highest one, and one step up for more than one surface."""
    base = max((RANK[s] for s in severities), default=0)
    bonus = 1 if len(set(surfaces)) > 1 else 0
    return SEVERITIES[min(base + bonus, len(SEVERITIES) - 1)], SEVERITIES[base]


def _order(item: Item) -> tuple[datetime, datetime, list[str], str]:
    """By time. Ids are random, so they decide last: the same alerts give the same numbers."""
    return item.first_seen, item.last_seen, sorted(item.keys), item.id


def opens_incident(group: Sequence[Item]) -> bool:
    return len(group) > 1 or any(RANK[i.severity] >= RANK[OPENS_ALONE] for i in group)


def correlate(items: Iterable[Item], window: timedelta) -> list[Group]:
    """The alerts that are in no incident yet, grouped, oldest group first. A group that touches
    an open incident joins it (the one opened first, when it touches several: cases people may be
    working on are never merged for them). Generated and real alerts never share a group."""
    everyone = sorted(items, key=_order)
    loose = [i for i in everyone if i.incident_id is None]
    parent = {i.id: i.id for i in loose}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_key: dict[tuple[bool, str], list[Item]] = defaultdict(list)
    for item in everyone:
        for key in item.keys:
            by_key[(item.synthetic, key)].append(item)

    touching: dict[str, set[tuple[int, str]]] = defaultdict(set)
    for sharing in by_key.values():  # in order of first_seen
        latest: Item | None = None  # of the loose ones so far, the one that ends last
        for item in sharing:
            if item.incident_id is not None:
                continue
            if latest is not None and item.first_seen - latest.last_seen <= window:
                parent[find(item.id)] = find(latest.id)
            if latest is None or item.last_seen > latest.last_seen:
                latest = item
        cases = [i for i in sharing if i.incident_id is not None]
        for item in sharing if cases else ():
            if item.incident_id is not None:
                continue
            for case in cases:
                if (
                    item.first_seen - case.last_seen <= window
                    and case.first_seen - item.last_seen <= window
                ):
                    touching[item.id].add((case.incident_number, case.incident_id or ""))

    groups: dict[str, list[Item]] = defaultdict(list)
    for item in loose:
        groups[find(item.id)].append(item)
    found = []
    for members in groups.values():
        incidents = sorted({t for m in members for t in touching[m.id]})
        found.append(Group(tuple(members), incidents[0][1] if incidents else None))
    return sorted(found, key=lambda g: _order(g.items[0]))
