"""What an alert and an incident say to the person who reads them. Pure code.

Names come from the events themselves, never from the identity inventory: when a log source is
purged, its alerts go with it and no name from another source is left behind.
"""

from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Protocol

from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.rule import (
    AnyRule,
    BaselineRule,
    FirstSeenRule,
    SequenceRule,
    ThresholdRule,
)
from trustgrid.incidents.exfil import COMPOSITE
from trustgrid.incidents.priority import RANK
from trustgrid.incidents.privacy import HIDDEN

MAX_LISTED = 10
_NOUNS = {
    "account": "accounts",
    "actor.id": "accounts",
    "actor.name": "accounts",
    "src_ip": "addresses",
    "device_id": "devices",
    "session_id": "sessions",
    "target.id": "targets",
    "geo.country": "countries",
}
_LISTS = (
    ("actions", "action"),
    ("addresses", "src_ip"),
    ("countries", "country"),
    ("devices", "device_id"),
    ("targets", "target_id"),
    ("outcomes", "outcome"),
)
_ONE_PERSON = frozenset({"account", "actor.id", "actor.name", "actor.type", "session_id"})


class AlertFacts(Protocol):
    """What the words about an incident need of its alerts."""

    @property
    def rule_id(self) -> str: ...
    @property
    def rule_name(self) -> str: ...
    @property
    def severity(self) -> str: ...
    @property
    def entity(self) -> str: ...
    @property
    def message(self) -> str: ...
    @property
    def evidence(self) -> dict[str, Any]: ...
    @property
    def first_seen(self) -> datetime: ...
    @property
    def last_seen(self) -> datetime: ...
    @property
    def fired_at(self) -> datetime: ...
    @property
    def surfaces(self) -> list[str]: ...
    @property
    def correlation_keys(self) -> list[str]: ...


class IncidentFacts(Protocol):
    @property
    def severity(self) -> str: ...
    @property
    def base_severity(self) -> str: ...
    @property
    def surfaces(self) -> list[str]: ...
    @property
    def first_seen(self) -> datetime: ...
    @property
    def last_seen(self) -> datetime: ...


def group_field(rule: AnyRule) -> str | None:
    return rule.group_by


def name_of(rule: AnyRule, entity: str, events: Sequence[DetectEvent]) -> str:
    """Who or what the alert is about, as a person would say it: the login behind an opaque id or
    a session when there is one, otherwise the value the rule grouped on."""
    if entity == "*":
        return "the whole organization"
    if group_field(rule) in _ONE_PERSON:
        people = {e.actor_id: e.actor_name or e.actor_id for e in events}
        if len(people) == 1:
            return next(iter(people.values()))
    return entity


def facts(
    engine: Mapping[str, Any], events: Iterable[DetectEvent], earlier: Mapping[str, Any]
) -> dict[str, Any]:
    """The evidence kept with an alert: what the engine measured, and short lists of what its
    events name. `earlier` is the evidence it already had."""
    found = {k: v for k, v in engine.items() if v is not None}
    events = list(events)
    for name, attribute in _LISTS:
        values = list(earlier.get(name, ()))
        for event in events:
            value = getattr(event, attribute)
            if value and value not in values and len(values) < MAX_LISTED:
                values.append(value)
        if values:
            found[name] = values
    return found


def _span(length: timedelta) -> str:
    seconds = int(length.total_seconds())
    if seconds < 60:
        return "under a minute"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = round(seconds / size)
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return ""  # not reached


def _plain(action: str) -> str:
    return action.replace("_", " ")


def message(
    rule: AnyRule,
    who: str,
    evidence: Mapping[str, Any],
    count: int,
    first_seen: datetime,
    last_seen: datetime,
) -> str:
    actions = [_plain(a) for a in evidence.get("actions", ())]
    what = " or ".join(actions[:3]) or "matching"
    if evidence.get("outcomes") == ["failure"]:
        what = f"failed {what}"
    span = _span(last_seen - first_seen)
    if isinstance(rule, SequenceRule):
        steps = " then ".join(s.name or f"step {i + 1}" for i, s in enumerate(rule.steps))
        text = f"{steps}, in {span}"
    elif isinstance(rule, FirstSeenRule):
        values = [v for some in evidence.get("new", {}).values() for v in some]
        shown = ", ".join(values[:3]) or "a value"
        text = f"{what} with {shown}, not seen in the {rule.history} before"
    elif evidence.get("unit"):
        text = f"{what}: {evidence.get('measured', 0):,.0f} {_plain(evidence['unit'])} in {span}"
    elif isinstance(rule, BaselineRule):
        text = (
            f"{evidence.get('events_in_bucket', count)} {what} events in {rule.bucket}; "
            f"about {evidence.get('usual', 0)} is usual"
        )
    elif isinstance(rule, ThresholdRule) and rule.distinct:
        noun = _NOUNS.get(rule.distinct, f"values of {rule.distinct}")
        text = f"{what} with {evidence.get('distinct', count)} different {noun}"
        if rule.also_distinct and "also_distinct" in evidence:
            noun = _NOUNS.get(rule.also_distinct, f"values of {rule.also_distinct}")
            text += f" in {evidence['also_distinct']} different {noun}"
        text += f" in {span}"
    elif count == 1:
        text = what
    else:
        text = f"{count} {what} events in {span}"
    addresses = evidence.get("addresses", [])
    if addresses:
        text += f", from {', '.join(addresses[:2])}"
        if len(addresses) > 2:
            text += f" and {len(addresses) - 2} more"
    if countries := evidence.get("countries"):
        text += f" ({', '.join(countries[:3])})"
    if related := evidence.get("relates_to"):
        text += f"; not known yet when {related}"
    return f"{who}: {text}"[:1000]


def label_of(alert: AlertFacts) -> str:
    return str(alert.evidence.get("who") or alert.entity)


def title(alerts: Sequence[AlertFacts]) -> str:
    """Named after its worst alert, the earliest one when several are as bad."""
    worst = min(alerts, key=lambda a: (-RANK[a.severity], a.fired_at, a.rule_id))
    who = label_of(worst)
    rest = len(alerts) - 1
    tail = "" if rest == 0 else f" and {rest} more alert{'' if rest == 1 else 's'}"
    room = 200 - len(tail) - len(worst.rule_name) - 2
    return f"{worst.rule_name}: {who[: max(room, 20)]}{tail}"[:200]


def entities(alerts: Iterable[AlertFacts]) -> list[str]:
    ordered = sorted(alerts, key=lambda a: (a.first_seen, a.rule_id))
    return list(dict.fromkeys(label_of(a) for a in ordered))[:20]


_LINKS = {  # in the order a reader understands them best
    "user": "the login",
    "person": "the same person",
    "session": "the session",
    "ip": "the address",
    "device": "the device",
}


def _and(names: Sequence[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def links(alerts: Sequence[AlertFacts], *, every: bool = True) -> list[str]:
    """Why these alerts are one incident: the fewest shared values that hold all of them together,
    the one that most of them share first. `every`: these are all of its alerts."""
    if len(alerts) < 2:
        return []
    labels = {label_of(a).lower() for a in alerts}
    sharing: dict[str, list[int]] = {}
    for n, alert in enumerate(alerts):
        for key in alert.correlation_keys:
            sharing.setdefault(key, []).append(n)

    def rank(key: str) -> tuple[int, int, bool, int, str]:
        kind, _, value = key.partition(":")
        order = list(_LINKS).index(kind) if kind in _LINKS else len(_LINKS)
        return -len(sharing[key]), order, value not in labels, len(value), key

    part = list(range(len(alerts)))  # which piece each alert is in so far
    found = []
    for key in sorted((k for k, held in sharing.items() if len(held) > 1), key=rank):
        pieces = {part[n] for n in sharing[key]}
        if len(pieces) < 2:
            continue  # the values before it hold these together already
        part = [min(pieces) if p in pieces else p for p in part]
        kind, _, value = key.partition(":")
        who = list(dict.fromkeys(label_of(alerts[n]) for n in sharing[key]))
        shown = _and(who if len(who) <= 5 else [*who[:4], f"{len(who) - 4} more"])
        name = _LINKS.get(kind, kind)
        if kind != "person":  # that one is an id of ours, which says nothing to a reader
            name += f" {value}"
        about = "" if who == [value] else f": {shown}"
        found.append(f"Linked by {name} in {len(sharing[key])} alerts{about}.")
    if len(found) > 5:
        found = [*found[:5], f"And {len(found) - 5} more links."]
    if every and len(set(part)) > 1:  # put together by hand, or a purge took the one in the middle
        found.append("Not every alert shares a login, address, device or session with the others.")
    return found


def _moment(when: datetime) -> str:
    """It says UTC each time: around it, the page shows times in the reader's own zone."""
    return when.strftime("%d %b %H:%M UTC")


def story(incident: IncidentFacts, alerts: Sequence[AlertFacts], total: int) -> str:
    """What it covers, what holds it together, and what happened in order. `alerts` may be only
    the most urgent ones of `total`."""
    if not alerts:
        return "It has no alerts left."
    ordered = sorted(alerts, key=lambda a: (a.first_seen, a.fired_at, a.rule_id))
    surfaces, first, last = sorted(incident.surfaces), incident.first_seen, incident.last_seen
    many = "1 alert" if total == 1 else f"{total} alerts"
    where = f"the {surfaces[0]} surface" if len(surfaces) == 1 else ", ".join(surfaces)
    when = (
        f"at {_moment(first)}" if first == last else f"between {_moment(first)} and {_moment(last)}"
    )
    known = [a for a in ordered if HIDDEN not in a.evidence]
    joined = [a for a in known if a.rule_id != COMPOSITE.id]  # that one is about the others
    text = [f"{many} on {where}, {when}.", *links(joined, every=len(known) == total)]
    text += [f"{_moment(a.first_seen)} {a.rule_name}: {a.message}." for a in ordered[:8]]
    if total > 8:
        text.append(f"And {total - 8} more.")
    if incident.severity != incident.base_severity:
        text.append(
            f"Raised from {incident.base_severity} to {incident.severity} because it covers "
            f"{len(surfaces)} surfaces."
        )
    return "\n".join(text)
