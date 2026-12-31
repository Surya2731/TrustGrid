"""Run rules over events and produce alerts (TEL-05). Pure code: events in, alerts out.

An alert is raised once per *episode*: when a rule fires for an entity, further matching events
for that entity inside the same window are folded into the same alert (its `count` and
`last_seen` grow) instead of raising a new one. Only a quiet gap longer than the rule's window
ends the episode, so a flood of matching events is one alert, not thousands.

An event that does not carry the field a rule groups on is left out of that rule: with no value
there is no entity to blame. Nothing is guessed to fill the gap.

Many rules over the same events: put the events in a `Timeline` once and give that to `evaluate`.
"""

import math
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import partial
from itertools import pairwise
from operator import attrgetter
from typing import Any
from zoneinfo import ZoneInfo

from trustgrid.detect import commands, names
from trustgrid.detect.lists import NO_LISTS, Kind, ReferenceLists
from trustgrid.detect.rule import (
    TIME,
    BaselineRule,
    Condition,
    Conditions,
    FirstSeenRule,
    SequenceRule,
    Step,
    ThresholdRule,
    matches_of,
    parse_days,
    parse_hours,
)
from trustgrid.detect.rule import AnyRule as AnyRule  # other modules import it from here

EVIDENCE_EVENTS = 25  # an alert names at most this many of its events


@dataclass(frozen=True, slots=True)
class DetectEvent:
    """The fields of an event a rule can look at, flat so a rule run stays fast."""

    id: str
    ts: datetime
    source_type: str
    source_id: str
    surface: str
    actor_id: str
    actor_name: str
    actor_type: str
    action: str
    outcome: str
    target_type: str | None = None
    target_id: str | None = None
    src_ip: str | None = None
    device_id: str | None = None
    session_id: str | None = None
    country: str | None = None
    city: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)


_FIELD = {
    "action": "action",
    "outcome": "outcome",
    "source_type": "source_type",
    "source_id": "source_id",
    "surface": "surface",
    "actor.id": "actor_id",
    "actor.name": "actor_name",
    "actor.type": "actor_type",
    "target.type": "target_type",
    "target.id": "target_id",
    "src_ip": "src_ip",
    "device_id": "device_id",
    "session_id": "session_id",
    "geo.country": "country",
    "geo.city": "city",
}


def _text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _of_command(work_out: Callable[[str], str | None]) -> Callable[[DetectEvent], str | None]:
    def read(event: DetectEvent) -> str | None:
        command = _text(event.attributes.get("command_line"))
        return (work_out(command) or None) if command else None

    return read


def _scopes(event: DetectEvent) -> str | None:
    given = event.attributes.get("scopes")
    if isinstance(given, list | tuple):
        given = " ".join(str(scope) for scope in given)
    text = _text(given)
    return names.scopes(text) or None if text else None


_DERIVED: dict[str, Callable[[DetectEvent], str | None]] = {
    "account": lambda e: names.account_of(e.actor_id, e.actor_name),
    "account.realm": lambda e: names.account_realm(e.actor_id, e.actor_name),
    "url_path": lambda e: names.url_path(e.target_id) or None if e.target_id else None,
    "scopes": _scopes,
    "command": _of_command(commands.tidy),
    "makes_archive": _of_command(commands.makes_archive),
    "stops_protection": _of_command(commands.stops_protection),
    "runs_unseen": _of_command(commands.runs_unseen),
    "outside_hosts": _of_command(lambda c: " ".join(commands.outside_hosts(c))),
    "runs_file": lambda e: commands.runs_file(
        _text(e.attributes.get("image")), _text(e.attributes.get("command_line"))
    ),
    "drive_top": lambda e: commands.drive_top(
        _text(e.attributes.get("image")), _text(e.attributes.get("command_line"))
    ),
    "role_is_admin": lambda e: (
        names.role_is_admin(role) if (role := _text(e.attributes.get("role"))) else None
    ),
    "device_or_source": lambda e: e.device_id or e.source_id or None,
    "document_kind": lambda e: names.document_kind(e.target_id),
    "target.account": lambda e: names.target_account(e.target_id),
    "remote_tool": lambda e: names.remote_tool(
        e.action, _text(e.attributes.get("image")), e.target_id
    ),
    "odd_ending": lambda e: names.odd_ending(e.target_id) if e.target_id else None,
    "odd_ending_by": lambda e: names.odd_ending_by(
        e.device_id, _text(e.attributes.get("image")), e.target_id
    ),
    "word_ending_by": lambda e: names.odd_ending_by(
        e.device_id, _text(e.attributes.get("image")), e.target_id, made_up=False
    ),
}


def _registered(event: DetectEvent) -> str | None:
    """The id of a device that was registered. A log can give it next to the fingerprint of the
    browser, which is the device_id: whichever of the two was seen before, it is that device."""
    value = event.attributes.get("registered_device")
    return None if value is None else _text(value)


def _reader(path: str) -> Callable[[DetectEvent], str | None]:
    """What `value_of` does for one field, worked out once instead of for every event."""
    if path in _DERIVED:
        return _DERIVED[path]
    if path.startswith("attributes."):
        name = path[11:]
        return lambda event: _text(event.attributes.get(name))
    get = attrgetter(_FIELD[path])
    return lambda event: get(event) or None


def value_of(event: DetectEvent, path: str) -> str | None:
    """The event's value for a rule field, as text; None when the event does not say."""
    if path in _DERIVED:
        return _DERIVED[path](event)
    if path.startswith("attributes."):
        return _text(event.attributes.get(path[11:]))
    return _text(getattr(event, _FIELD[path]))


def _number(value: Any) -> float | None:
    """A size or a count. Below zero, not a number and anything else are no value at all."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def _amount(path: str) -> Callable[[DetectEvent], float | None]:
    name = path[11:]  # after "attributes."; the rule was checked for that
    return lambda event: _number(event.attributes.get(name))


@dataclass(frozen=True)
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    technique: str
    entity: str  # the value of the field the rule groups on
    fired_at: datetime
    first_seen: datetime
    last_seen: datetime
    count: int
    event_ids: tuple[str, ...]
    message: str
    evidence: dict[str, Any]
    tactic: str = ""
    # Every event of the episode, oldest first; `event_ids` are the first of them. For the code
    # that stores alerts, never shown. threshold: the events that matched from the first one in
    # the window on. sequence: those that completed a step, not others in between. baseline: all
    # of the buckets that were too high. first_seen: only those with the new value.
    all_event_ids: tuple[str, ...] = ()
    # The first moment that is not normal, never shown: a session used twice begins with its
    # owner, and an hour with too many downloads with the ordinary ones. first_seen unless given.
    onset_at: datetime = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.onset_at is None:
            object.__setattr__(self, "onset_at", self.first_seen)


Test = Callable[[DetectEvent], bool]
_ACCOUNTS = frozenset({"account", "actor.id", "actor.name", "target.account"})


def _spellings(path: str) -> Callable[[DetectEvent], tuple[str, ...]]:
    """What to look up on a reference list: an account as the log wrote it, with its domain."""
    if path == "account":
        return lambda e: (e.actor_id, e.actor_name)
    if path == "target.account":
        return lambda e: (e.target_id,) if e.target_id else ()
    read = _reader(path)

    def one(event: DetectEvent) -> tuple[str, ...]:
        value = read(event)
        return () if value is None else (value,)

    return one


def _listed(path: str, name: str, expected: bool, or_missing: bool, lists: ReferenceLists) -> Test:
    spell = _spellings(path)
    kind: Kind | None = (
        "account" if path in _ACCOUNTS else "device" if path == "device_id" else None
    )

    if path == "outside_hosts":  # several values, and one that is not listed is what matters

        def each(event: DetectEvent) -> bool:
            hosts = (spell(event) or ("",))[0].split()
            if not hosts:
                return or_missing
            found = [lists.has(name, (h,), scope=event.device_id, at=event.ts) for h in hosts]
            return any(f is False for f in found) if not expected else all(found)

        return each

    def test(event: DetectEvent) -> bool:
        values = spell(event)
        if not values:
            return or_missing
        found = lists.has(name, values, scope=event.device_id, at=event.ts, kind=kind)
        return found is expected  # an unknown list (None) meets neither

    return test


def _outside(condition: Condition) -> Test:
    start, end = parse_hours(condition.outside_hours or "")
    days, zone = parse_days(condition.days), ZoneInfo(condition.time_zone)

    def test(event: DetectEvent) -> bool:
        local = event.ts.astimezone(zone)
        now, day = local.time(), local.weekday()
        if start < end:
            return day not in days or not start <= now < end
        if now < end:  # past midnight, in the shift that began the day before
            return (day - 1) % 7 not in days
        return day not in days or now < start

    return test


def _word_tests(condition: Condition) -> list[Callable[[str], bool]]:
    """What the condition asks of the text of a value."""
    fold = str.lower if condition.ignore_case else str

    def folded(values: Iterable[Any]) -> frozenset[str]:
        return frozenset(fold(_text(v) or "") for v in values)

    found: list[Callable[[str], bool]] = []
    if condition.equals is not None:
        found.append(folded([condition.equals]).__contains__)
    if condition.any_of is not None:
        found.append(folded(condition.any_of).__contains__)
    for values in (
        condition.none_of,
        None if condition.not_equal is None else (condition.not_equal,),
    ):
        if values is not None:
            unwanted = folded(values)
            found.append(lambda v, unwanted=unwanted: v not in unwanted)  # type: ignore[misc]
    if condition.prefix is not None:
        starts = tuple(fold(p) for p in condition.prefix)
        found.append(lambda v: v.startswith(starts))
    if condition.suffix is not None:
        ends = tuple(fold(p) for p in condition.suffix)
        found.append(lambda v: v.endswith(ends))
    if condition.contains is not None:
        parts = tuple(fold(p) for p in condition.contains)
        found.append(lambda v: any(p in v for p in parts))
    if condition.contains_all is not None:
        sets = tuple(tuple(fold(p) for p in parts) for parts in condition.contains_all)
        found.append(lambda v: any(all(p in v for p in needed) for needed in sets))
    if condition.any_word is not None:
        wanted = folded(condition.any_word)
        found.append(lambda v: not wanted.isdisjoint(v.replace(",", " ").split()))
    return found


def _value_test(path: str, condition: Condition) -> Test | None:
    """Everything the condition says apart from reference lists; None when that is nothing."""
    if path == TIME:
        return _outside(condition)
    words = _word_tests(condition)
    fold = condition.ignore_case
    named = None if condition.file_name is None else {n.lower() for n in condition.file_name}
    at_least, address = condition.at_least, condition.address
    if not words and named is None and at_least is None and address is None:
        if condition.exists is None:
            return None
        read, wanted = _reader(path), condition.exists
        return lambda event: (read(event) is not None) == wanted
    read = _reader(path)
    or_missing, must_miss = condition.or_missing, condition.exists is False

    def test(event: DetectEvent) -> bool:
        value = read(event)
        if value is None:
            return or_missing or must_miss
        if must_miss:
            return False
        text = value.lower() if fold else value
        for word in words:
            if not word(text):
                return False
        if named is not None and names.file_name(value) not in named:
            return False
        if at_least is not None:
            number = _number(value)
            if number is None or number < at_least:
                return False
        return address is None or names.address_kind(value) == address

    if len(words) == 1 and named is None and at_least is None and address is None:
        only = words[0]
        if not fold and not or_missing and not must_miss:  # the common case, for speed
            return lambda event: (value := read(event)) is not None and only(value)
    return test


def _all_of(conditions: Conditions, lists: ReferenceLists) -> Test:
    tests: list[Test] = []
    last: list[Test] = []  # a list may have to be worked out first: only for what is left
    for path, condition in conditions.items():
        if (said := _value_test(path, condition)) is not None:
            # The action rules most events out, so it comes first.
            tests.insert(0 if path == "action" else len(tests), said)
        for name, expected in ((condition.in_list, True), (condition.not_in_list, False)):
            if name is not None:
                last.append(_listed(path, name, expected, condition.or_missing, lists))
    tests += last
    if len(tests) == 1:
        return tests[0]

    def matches(event: DetectEvent) -> bool:
        for test in tests:  # noqa: SIM110 - all() with a generator is twice as slow here
            if not test(event):
                return False
        return True

    return matches


def compile_match(match: Sequence[Conditions], lists: ReferenceLists = NO_LISTS) -> Test:
    """A test for one event: does it meet one of these sets of conditions."""
    if len(match) == 1:
        return _all_of(match[0], lists)
    tests = [(actions_of([conditions]), _all_of(conditions, lists)) for conditions in match]
    named = {action for actions, _ in tests for action in actions or ()}
    # Only the sets that can hold for the event's action are tried.
    by_action = {a: [t for actions, t in tests if actions is None or a in actions] for a in named}
    rest = [test for actions, test in tests if actions is None]

    def matches(event: DetectEvent) -> bool:
        for test in by_action.get(event.action, rest):  # noqa: SIM110 - faster than any()
            if test(event):
                return True
        return False

    return matches


def actions_of(match: Sequence[Conditions]) -> frozenset[str] | None:
    """The only actions that can match; None when it could be any."""
    found: set[str] = set()
    for conditions in match:
        action = conditions.get("action")
        if action is None or action.ignore_case or action.or_missing:
            return None
        if isinstance(action.equals, str):
            found.add(action.equals)
        elif action.any_of is not None:
            found.update(_text(v) or "" for v in action.any_of)
        else:
            return None
    return frozenset(found)


def _in_order(events: Iterable[DetectEvent]) -> list[DetectEvent]:
    found = list(events)
    for a, b in pairwise(found):
        if b.ts < a.ts or (b.ts == a.ts and b.id < a.id):
            found.sort(key=lambda e: (e.ts, e.id))
            break
    return found


class Timeline:
    """Events in order of time, and by action so that a rule reads only what it can match.

    `first` is for events that are not all there: for a field, when each of its values was seen
    first, also in what was left out. A rule that asks how long something was watched needs it."""

    def __init__(
        self,
        events: Iterable[DetectEvent],
        *,
        first: Mapping[str, Mapping[str, datetime]] | None = None,
    ) -> None:
        self.events = _in_order(events)
        self.first = first or {}
        self._by_action: dict[str, list[int]] = defaultdict(list)
        for n, event in enumerate(self.events):
            self._by_action[event.action].append(n)

    def __iter__(self) -> Iterator[DetectEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)

    def only(
        self, actions: frozenset[str] | None, since: datetime | None = None
    ) -> list[DetectEvent]:
        """The events with one of these actions (None: all), from `since` on."""
        start = 0 if since is None else bisect_left(self.events, since, key=lambda e: e.ts)
        if actions is None:
            return self.events[start:] if start else self.events
        there = [self._by_action[a] for a in actions if a in self._by_action]
        places = there[0] if len(there) == 1 else sorted(n for part in there for n in part)
        return [self.events[n] for n in places[bisect_left(places, start) if start else 0 :]]


class _Open:
    """An alert still being extended by further events of the same episode."""

    def __init__(
        self, first_seen: datetime, fired_at: datetime, ids: list[str], count: int
    ) -> None:
        self.first_seen = first_seen
        self.fired_at = fired_at
        self.last_seen = fired_at
        self.ids = ids
        self.count = count

    def extend(self, event: DetectEvent) -> None:
        self.last_seen = event.ts
        self.count += 1
        self.ids.append(event.id)


def _begins_when_it_fires(rule: AnyRule) -> bool:
    if isinstance(rule, ThresholdRule | SequenceRule):
        return rule.onset == "fired"
    return isinstance(rule, BaselineRule)  # what came before in that bucket was still normal


def _alert(rule: AnyRule, entity: str, open_: _Open, message: str, **evidence: Any) -> Alert:
    return Alert(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity.value,
        technique=rule.technique,
        entity=entity,
        fired_at=open_.fired_at,
        first_seen=open_.first_seen,
        last_seen=open_.last_seen,
        count=open_.count,
        event_ids=tuple(open_.ids[:EVIDENCE_EVENTS]),
        message=message,
        evidence=evidence,
        tactic=rule.tactic or "",
        all_event_ids=tuple(open_.ids),
        onset_at=open_.fired_at if _begins_when_it_fires(rule) else open_.first_seen,
    )


def _shown(amount: float) -> str:
    return f"{round(amount):,}"


MAX_LINKED = 200


class _Different:
    """How many different values there are among the events of a window. Two spellings of a device
    are one, and so are two that share a registered device or a browser. Countries are only
    compared when they are written in the same way."""

    def __init__(self, field: str) -> None:
        self._field = field
        self._read = _reader(field)
        self._device = field == "device_id"
        self._folds = field in ("device_id", "geo.country")
        self._pairs: Counter[tuple[str | None, str]] = Counter()  # browser and registered device
        self._devices: int | None = None  # counted already, for the pairs as they are
        self._values: Counter[str] = Counter()
        self._short: Counter[str] = Counter()  # device names with a domain, without it
        self._codes = 0  # different countries that are written as a code

    def add(self, event: DetectEvent) -> None:
        if (value := self._read(event)) is not None:
            value = value.lower() if self._folds else value
            self._values[value] += 1
            if self._values[value] == 1:
                self._count(value, 1)
        if self._device and (registered := _registered(event)) is not None:
            self._pairs[value, registered] += 1
            if self._pairs[value, registered] == 1:
                self._devices = None

    def drop(self, event: DetectEvent) -> None:
        if (value := self._read(event)) is not None:
            value = value.lower() if self._folds else value
            self._values[value] -= 1
            if not self._values[value]:
                del self._values[value]
                self._count(value, -1)
        if self._device and (registered := _registered(event)) is not None:
            self._pairs[value, registered] -= 1
            if not self._pairs[value, registered]:
                del self._pairs[value, registered]
                self._devices = None

    def _count(self, value: str, one: int) -> None:
        self._devices = None
        if self._field == "geo.country":
            self._codes += one if len(value) == 2 else 0
        elif self._field == "device_id" and (short := names.short_host(value)) is not None:
            self._short[short] += one
            if not self._short[short]:
                del self._short[short]

    def __len__(self) -> int:
        if self._field == "geo.country":
            return max(self._codes, len(self._values) - self._codes)
        if self._pairs:
            if self._devices is None:
                self._devices = self._linked()
            return self._devices
        if not self._short:
            return len(self._values)
        a, b = sorted((self._short, self._values), key=len)
        return len(self._values) - sum(1 for name in a if name in b)

    def _linked(self) -> int:
        """The devices, when some are registered. A browser and a registered device that were never
        seen together are not known to be two, so each kind of id is counted for itself."""
        registered = {r for _, r in self._pairs}
        if len(self._values) + len(self._pairs) > MAX_LINKED:  # far beyond what a person has
            return max(len(self._values), len(registered))
        group: dict[tuple[bool, str], tuple[bool, str]] = {}

        def of(name: tuple[bool, str]) -> tuple[bool, str]:
            while (up := group.get(name, name)) != name:
                name = up
            return name

        links = [((True, b), (False, r)) for b, r in self._pairs if b is not None]
        for value in self._values:
            short = names.short_host(value)
            if short is not None and short in self._values:
                links.append(((True, value), (True, short)))
        for a, b in links:
            group[of(a)] = of(b)
        return max(
            len({of((True, value)) for value in self._values}),
            len({of((False, value)) for value in registered}),
        )


def _whose(path: str | None) -> Callable[[DetectEvent], str | None]:
    """The entity of a rule that counts. An account that every host has gets the host with it."""
    if path is None:
        return lambda _: "*"
    if path == "actor.id":
        return lambda e: names.on_host(e.actor_id, e.device_id) if e.actor_id else None
    return _reader(path)


def _threshold(
    rule: ThresholdRule, events: Sequence[DetectEvent], lists: ReferenceLists
) -> list[Alert]:
    matches = compile_match(rule.match, lists)
    window = rule.window_span
    entity = _whose(rule.group_by)
    amount = _amount(rule.sum) if rule.sum else None
    fields = rule.distinct_any or ((rule.distinct,) if rule.distinct else ())
    counted = " or ".join(fields)
    groups: dict[str, list[DetectEvent]] = defaultdict(list)
    for event in events:
        if not matches(event):
            continue
        key = entity(event)
        if key is None or (rule.distinct and value_of(event, rule.distinct) is None):
            continue
        if amount is not None and amount(event) is None:
            continue
        groups[key].append(event)

    alerts: list[Alert] = []
    for key, items in groups.items():
        inside: deque[DetectEvent] = deque()
        seen = [_Different(name) for name in fields]
        also = _Different(rule.also_distinct) if rule.also_distinct else None
        counters = seen if also is None else [*seen, also]
        total = 0.0  # of the events inside the window, for a sum
        episode: _Open | None = None
        measure = 0.0
        second = 0  # the most different values of also_distinct

        def close(
            current: _Open | None, key: str = key, measure_now: float = 0, second_now: int = 0
        ) -> None:
            if current is not None:
                what = f"{measure_now} different {counted}" if counted else "events"
                if rule.sum:
                    what = f"{_shown(measure_now)} {rule.sum[11:]}"
                if rule.also_distinct:
                    what += f" and {second_now} different {rule.also_distinct}"
                alerts.append(
                    _alert(
                        rule,
                        key,
                        current,
                        f"{what} within {rule.window} for {key}"
                        if key != "*"
                        else f"{what} within {rule.window}",
                        threshold=rule.threshold,
                        window=rule.window,
                        distinct=measure_now if fields else None,
                        **({"measured": measure_now, "unit": rule.sum[11:]} if rule.sum else {}),
                        **({"also_distinct": second_now} if rule.also_distinct else {}),
                    )
                )

        for event in items:
            if episode is not None and event.ts - episode.last_seen > window:
                close(episode, measure_now=measure, second_now=second)
                episode = None
            inside.append(event)
            for values in counters:
                values.add(event)
            if amount is not None:
                total += amount(event) or 0
            while event.ts - inside[0].ts > window:
                old = inside.popleft()
                for values in counters:
                    values.drop(old)
                if amount is not None:
                    total -= amount(old) or 0
            now = total if rule.sum else max(map(len, seen)) if seen else len(inside)
            others = 0 if also is None else len(also)
            if episode is not None:
                episode.extend(event)
                measure = max(measure, now)
                second = max(second, others)
                continue
            measure, second = now, others
            enough = also is None or others >= (rule.also_threshold or 0)
            if measure >= rule.threshold and enough:
                episode = _Open(inside[0].ts, event.ts, [e.id for e in inside], len(inside))
        close(episode, measure_now=measure, second_now=second)
    return alerts


class _Chain:
    """A first step that was completed, and what followed it so far."""

    __slots__ = ("events", "first", "got", "step", "total", "upto")

    def __init__(self, first: DetectEvent, events: list[DetectEvent], upto: DetectEvent) -> None:
        self.first = first  # the oldest event it cannot do without: the window begins here
        self.upto = upto  # the last event of the first step
        self.events = events
        self.step = 1  # the step being collected
        self.got = 0  # events collected for that step
        self.total = 0.0  # what they add up to, for a step with a sum

    @property
    def begun(self) -> bool:
        return self.step > 1 or self.got > 0


MAX_CHAINS = 64  # that one entity has open at a time, with the same values to compare


class _Thread:
    """What one entity has done towards a sequence: every start that can still lead to an alert.

    There can be several. A newer start takes the place of an older one that nothing followed yet,
    because its window ends later. One that something followed is kept beside it: it is further, but
    ends earlier. Starts with other values in the fields that later steps compare are apart."""

    def __init__(self) -> None:
        self.firsts: deque[DetectEvent] = deque()  # of the first step, when it takes several
        self.needed: deque[tuple[DetectEvent, float]] = deque()  # the last of them that suffice
        self.total = 0.0  # of those
        self.chains: dict[tuple[str | None, ...], list[_Chain]] = {}

    def start(self, values: tuple[str | None, ...], chain: _Chain, oldest: datetime) -> None:
        if values not in self.chains and len(self.chains) >= MAX_CHAINS:
            self.expire(oldest)
            if len(self.chains) >= MAX_CHAINS:
                del self.chains[next(iter(self.chains))]
        open_ = self.chains.setdefault(values, [])
        if open_ and not open_[-1].begun:
            open_.pop()
        elif len(open_) >= MAX_CHAINS:
            del open_[1::2]  # those left are near enough: a start is only lost to one beside it
        open_.append(chain)

    def expire(self, oldest: datetime) -> None:
        for values, open_ in list(self.chains.items()):
            if open_[0].first.ts < oldest:
                open_[:] = [c for c in open_ if c.first.ts >= oldest]
                if not open_:
                    del self.chains[values]


def _complete(rule: SequenceRule, step: Step, got: int, total: float) -> bool:
    return got >= step.count and (step.sum is None or total >= (rule.threshold or 0))


def _allowed(step: Step, first: DetectEvent, event: DetectEvent) -> bool:
    for fields, wanted in ((step.same, True), (step.different, False)):
        for name in fields:
            a, b = value_of(first, name), value_of(event, name)
            # An unknown value never counts as the same, nor as a different one.
            if a is None or b is None or names.same_value(name, a, b) is not wanted:
                return False
    return True


class _Memory:
    """Which values each entity has shown, and whether we have watched it for long enough to call
    one new. Too little history means no answer: nothing is new then."""

    def __init__(
        self,
        rule: SequenceRule | FirstSeenRule,
        fields: Sequence[str],
        watched: Callable[[str, DetectEvent], datetime | None] | None = None,
    ) -> None:
        self._fields = [(name, _reader(name)) for name in fields]
        self._history, self._least = rule.history_span, rule.min_history_span
        self._events = rule.min_events
        self._watched = watched  # since when, by something else than these values
        self._last: dict[tuple[str, str, str], datetime] = {}
        self._since: dict[tuple[str, str], tuple[datetime, int]] = {}

    def new(self, key: str, event: DetectEvent) -> dict[str, str]:
        """The fields whose value is new for this entity. The event is remembered from now on."""
        found: dict[str, str] = {}
        for name, read in self._fields:
            value = read(event)
            kinds = [] if value is None else [self._filed(key, name, value, event.ts)]
            if name == "device_id" and (registered := _registered(event)) is not None:
                kinds.append(self._filed(key, "registered", registered, event.ts))
                value = value or registered
            if value is None or any(seen for seen, _, _ in kinds):
                continue
            if self._watched is not None:
                start = self._watched(key, event)
                known = start is not None and event.ts - start >= self._least
            else:
                known = any(
                    count >= self._events and event.ts - since >= self._least
                    for _, since, count in kinds
                )
            if known:
                found[name] = value
        return found

    def _filed(self, key: str, kind: str, value: str, ts: datetime) -> tuple[bool, datetime, int]:
        """Remember the value. Whether the entity had it already, since when it gives values that
        this one can be compared with, and how many it gave before."""
        other = None
        if kind == "device_id":  # a name with a domain is also filed without it, and so found
            value = value.lower()
            short = names.short_host(value)
            other = f"{value}." if short is None else short
            if short is not None:
                self._last[key, kind, f"{short}."] = ts
        elif kind == "geo.country":  # a code says nothing about names seen earlier
            value = value.casefold()
            kind = "country code" if len(value) == 2 else "country name"
        since, count = self._since.get((key, kind), (ts, 0))
        self._since[key, kind] = (since, count + 1)
        last = self._last.get((key, kind, value))
        self._last[key, kind, value] = ts
        seen = last is not None and ts - last <= self._history
        if not seen and other is not None:
            last = self._last.get((key, kind, other))
            seen = last is not None and ts - last <= self._history
        return seen, since, count


_Group = tuple[str | None, ...]  # an entity, and what else tells it from others of that name


def _full_realms(events: Sequence[DetectEvent]) -> Callable[[DetectEvent], str]:
    """Reads whose account it is, in one spelling: for CORP\\ann it is corp.example when there is an
    ann@corp.example, and no second ann whose domain begins like that."""
    known: dict[tuple[str | None, str], set[str]] = defaultdict(set)
    for event in events:
        realm = names.account_realm(event.actor_id, event.actor_name)
        if "." in realm:
            who = names.account_of(event.actor_id, event.actor_name)
            known[who, realm.split(".", 1)[0]].add(realm)

    def read(event: DetectEvent) -> str:
        realm = names.account_realm(event.actor_id, event.actor_name)
        full = known.get((names.account_of(event.actor_id, event.actor_name), realm), ())
        return next(iter(full)) if len(full) == 1 else realm

    return read


def _person(events: Iterable[DetectEvent]) -> str | None:
    """Whom they are about, with the domain in the spelling that says most."""
    found = [names.person_of(e.actor_id, e.actor_name) for e in events]
    full = (p for p in found if p is not None and "." in p.partition("@")[2])
    return next(full, found[-1])


def _sequence(
    rule: SequenceRule, events: Sequence[DetectEvent], lists: ReferenceLists
) -> list[Alert]:
    window = rule.window_span
    steps = rule.steps
    tests = [compile_match(step.match, lists) for step in steps]
    keys = [_reader(step.key or rule.group_by) for step in steps]
    memories = [_Memory(rule, step.new) if step.new else None for step in steps]
    amounts = [_amount(step.sum) if step.sum else None for step in steps]
    compared = list(dict.fromkeys(f for step in steps for f in (*step.same, *step.different)))
    # What every later step must have in common with the first keeps apart what goes by one entity:
    # with `same: [account.realm]`, the Ann of one company and the Ann of another. Neither ends or
    # extends what is open for the other, and the alert says whose Ann it is.
    shared = [f for f in compared if all(f in step.same for step in steps[1:])]
    named = (
        rule.group_by == "account"
        and "account.realm" in shared
        and all(step.key is None for step in steps)
    )
    in_common: list[Callable[[DetectEvent], str | None]] = [
        _full_realms(events) if f == "account.realm" else partial(value_of, path=f) for f in shared
    ]
    several = steps[0].count > 1 or steps[0].sum is not None
    summed = any(step.sum for step in steps)
    threads: dict[_Group, _Thread] = {}
    open_by_key: dict[_Group, _Open] = {}
    alerts: list[Alert] = []
    done: dict[_Group, tuple[_Open, str, str]] = {}

    def finish(key: _Group) -> None:
        if key in done:
            current, entity, message = done.pop(key)
            alerts.append(_alert(rule, entity, current, message, window=rule.window))

    def begin(key: _Group, event: DetectEvent, size: float) -> None:
        """An event of the first step: with those before it, it may be a new start."""
        values = tuple([value_of(event, name) for name in compared])
        if None in values:
            return  # nothing can be compared with it
        thread = threads.get(key)
        if thread is None:
            thread = threads[key] = _Thread()
        oldest = event.ts - window
        if not several:
            thread.start(values, _Chain(event, [event], event), oldest)
            return
        thread.firsts.append(event)
        while thread.firsts[0].ts < oldest:
            thread.firsts.popleft()
        needed = thread.needed
        needed.append((event, size))
        thread.total += size
        while needed[0][0].ts < oldest or (
            len(needed) > 1
            and _complete(rule, steps[0], len(needed) - 1, thread.total - needed[0][1])
        ):
            thread.total -= needed.popleft()[1]
        if _complete(rule, steps[0], len(needed), thread.total):
            first = needed[0][0]
            values = tuple([value_of(first, name) for name in compared])
            thread.start(values, _Chain(first, [], event), oldest)

    def go_on(key: _Group, index: int, event: DetectEvent, size: float) -> _Chain | None:
        """Give the event to every start that waits for it; the one that is complete now, if any."""
        thread = threads.get(key)
        if thread is None:
            return None
        thread.expire(event.ts - window)
        step, complete = steps[index], []
        for open_ in thread.chains.values():
            if not _allowed(step, open_[0].first, event):
                continue
            for chain in open_:
                if chain.step != index:
                    continue
                chain.events.append(event)
                chain.got += 1
                chain.total += size
                if _complete(rule, step, chain.got, chain.total):
                    chain.step, chain.got, chain.total = index + 1, 0, 0.0
                    if chain.step == len(steps):
                        complete.append(chain)
        if not complete:
            return None
        # The nearest start explains it best; for a sum, the one that everything counted for.
        found = (min if summed else max)(complete, key=lambda c: (c.first.ts, c.first.id))
        if several:  # every event of the first step that is in reach, not only the needed ones
            last = (found.upto.ts, found.upto.id)
            found.events[:0] = [
                e for e in thread.firsts if e.ts >= event.ts - window and (e.ts, e.id) <= last
            ]
        del threads[key]
        return found

    for event in events:
        for index in range(len(steps) - 1, -1, -1):
            if not tests[index](event):
                continue
            entity = keys[index](event)
            if entity is None:
                continue
            memory = memories[index]
            if memory is not None and not memory.new(entity, event):
                continue  # asked for every event, so that each one is remembered
            amount = amounts[index]
            size = 0.0 if amount is None else amount(event)
            if size is None:
                continue
            key = (entity, *[read(event) for read in in_common])
            if index == 0:
                begin(key, event, size)
                continue
            chain = go_on(key, index, event, size)
            if chain is None:
                continue
            previous = open_by_key.get(key)
            if previous is not None and event.ts - previous.last_seen <= window:
                # The event that ended one round can be the one that begins the next.
                more = [e.id for e in chain.events if e.id != previous.ids[-1]]
                previous.last_seen = event.ts
                previous.count += len(more)
                previous.ids += more
                continue
            finish(key)
            current = _Open(
                chain.events[0].ts, event.ts, [e.id for e in chain.events], len(chain.events)
            )
            open_by_key[key] = current
            said = " then ".join(s.name or f"step {i + 1}" for i, s in enumerate(steps))
            if named:
                entity = _person(chain.events) or entity
            done[key] = (current, entity, f"{said} within {rule.window} for {entity}")
    for key in list(done):
        finish(key)
    return alerts


def _baseline(
    rule: BaselineRule, events: Sequence[DetectEvent], lists: ReferenceLists
) -> list[Alert]:
    matches = compile_match(rule.match, lists)
    entity = _reader(rule.group_by)
    amount = _amount(rule.sum) if rule.sum else (lambda _: 1.0)
    size = rule.bucket_span.total_seconds()
    groups: dict[str, dict[int, list[DetectEvent]]] = defaultdict(lambda: defaultdict(list))
    for event in events:
        if not matches(event):
            continue
        key = entity(event)
        if key is not None and amount(event) is not None:
            groups[key][int(event.ts.timestamp() // size)].append(event)

    alerts: list[Alert] = []
    for key, buckets in groups.items():
        episode: _Open | None = None
        flagged: set[int] = set()
        last_bucket = -10
        facts: dict[str, Any] = {}
        sizes = {b: sum(amount(e) or 0 for e in items) for b, items in buckets.items()}
        # The clock may cut a burst in two. So where a bucket is ordinary, the busiest stretch as
        # long as a bucket that ends in it is looked at as well, and compared with the same of the
        # buckets before: a job that crosses the full hour every night is no news.
        peaks: dict[int, float] | None = None
        if any(n + sizes.get(b - 1, 0) >= rule.min_count for b, n in sizes.items()):
            peaks = _peaks(buckets, amount, rule.bucket_span)
        for b in sorted(buckets):
            items, size_now = buckets[b], sizes[b]
            usual = _usual(rule, sizes, b, flagged) if size_now >= rule.min_count else None
            if usual is None or size_now <= usual[1]:
                if peaks is None or b - 1 in flagged or peaks[b] < rule.min_count:
                    continue
                # Not the bucket before: the stretch begins in it.
                usual = _usual(rule, peaks, b - 1, flagged)
                size_now = peaks[b]
                if usual is None or size_now <= usual[1]:
                    continue
                items = _burst([*buckets.get(b - 1, ()), *items], amount, rule, usual[1])
                flagged.add(b - 1)
            mean, limit = usual
            flagged.add(b)
            fire_at = _crossing(items, amount, max(rule.min_count, math.floor(limit) + 1))
            if episode is not None and b - last_bucket <= 1:
                episode.last_seen = items[-1].ts
                episode.count += len(items)
                episode.ids += [e.id for e in items]
            else:
                if episode is not None:
                    alerts.append(
                        _alert(rule, key, episode, _baseline_text(rule, key, facts), **facts)
                    )
                episode = _Open(items[0].ts, fire_at.ts, [e.id for e in items], len(items))
                episode.last_seen = items[-1].ts
                facts = {
                    "bucket": rule.bucket,
                    "events_in_bucket": len(items),
                    "usual": round(mean, 1),
                    "limit": round(limit, 1),
                    "history_buckets": rule.history,
                }
                if rule.sum:
                    facts |= {"measured": round(size_now, 1), "unit": rule.sum[11:]}
            last_bucket = b
        if episode is not None:
            alerts.append(_alert(rule, key, episode, _baseline_text(rule, key, facts), **facts))
    return alerts


def _usual(
    rule: BaselineRule, sizes: Mapping[int, float], b: int, flagged: set[int]
) -> tuple[float, float] | None:
    """The mean of the buckets before `b` and the most that is still ordinary; None when there is
    too little history to say. Buckets already flagged are not normal: they would hide a spike
    that goes on."""
    earlier = [sizes.get(i, 0) for i in range(b - rule.history, b) if i not in flagged]
    if not earlier or sum(1 for n in earlier if n) < rule.needed_history:
        return None
    mean = sum(earlier) / len(earlier)
    spread = math.sqrt(sum((n - mean) ** 2 for n in earlier) / len(earlier))
    limit = mean + rule.sigma * max(spread, 1.0)
    if rule.above_peak is not None:
        limit = max(limit, rule.above_peak * max(earlier))
    return mean, limit


def _sliding(
    items: Iterable[DetectEvent], amount: Callable[[DetectEvent], float | None], span: timedelta
) -> Iterator[tuple[DetectEvent, DetectEvent, float]]:
    """For each event, the first event of the stretch of that length that ends with it, and what
    the stretch adds up to."""
    inside: deque[tuple[DetectEvent, float]] = deque()
    total = 0.0
    for event in items:
        size = amount(event) or 0
        inside.append((event, size))
        total += size
        while event.ts - inside[0][0].ts >= span:
            total -= inside.popleft()[1]
        yield event, inside[0][0], total


def _peaks(
    buckets: Mapping[int, list[DetectEvent]],
    amount: Callable[[DetectEvent], float | None],
    span: timedelta,
) -> dict[int, float]:
    """The busiest stretch of a bucket's length that ends in each bucket."""
    found = dict.fromkeys(buckets, 0.0)
    size, order = span.total_seconds(), [e for b in sorted(buckets) for e in buckets[b]]
    for event, _, total in _sliding(order, amount, span):
        b = int(event.ts.timestamp() // size)
        found[b] = max(found[b], total)
    return found


def _burst(
    items: list[DetectEvent],
    amount: Callable[[DetectEvent], float | None],
    rule: BaselineRule,
    limit: float,
) -> list[DetectEvent]:
    """The events from the first stretch that is over the limit on."""
    for _, first, total in _sliding(items, amount, rule.bucket_span):
        if total >= rule.min_count and total > limit:
            return items[items.index(first) :]
    return items


def _crossing(
    items: Sequence[DetectEvent], amount: Callable[[DetectEvent], float | None], limit: float
) -> DetectEvent:
    """The event that took the bucket over the limit."""
    total = 0.0
    for event in items:
        total += amount(event) or 0
        if total >= limit:
            return event
    return items[-1]  # over it by less than one


def _first_seen(
    rule: FirstSeenRule, timeline: Timeline, lists: ReferenceLists, start: datetime | None
) -> list[Alert]:
    matches = compile_match(rule.match, lists)
    entity = _reader(rule.group_by)
    since: dict[str, datetime] = {}
    watched: Callable[[str, DetectEvent], datetime | None] | None = None
    if rule.judged_on != "matches":
        by = rule.group_by if rule.judged_on == "entity" else "source_id"
        whose = _reader(by)
        for event in timeline.events:
            if (name := whose(event)) is not None:
                since.setdefault(name, event.ts)
        for name, ts in timeline.first.get(by, {}).items():
            since[name] = min(ts, since.get(name, ts))

        def watched(_: str, event: DetectEvent) -> datetime | None:
            return since.get(whose(event) or "")

    memory = _Memory(rule, rule.fields, watched)
    excused = compile_match(rule.unless, lists) if rule.unless else None
    open_: dict[str, tuple[_Open, dict[str, list[str]]]] = {}
    alerts: list[Alert] = []

    def close(key: str) -> None:
        if key not in open_:
            return
        episode, values = open_.pop(key)
        what = "; ".join(f"{name} {', '.join(v)}" for name, v in values.items())
        text = f"not seen in {rule.history} for {key}: {what}"
        alerts.append(_alert(rule, key, episode, text, window=rule.window, new=values))

    for event in timeline.only(actions_of(rule.match), start):
        if not matches(event) or (key := entity(event)) is None:
            continue
        # Only an event with a new value counts. What follows from the same address is not news,
        # and to fold it in would make an alert of everything a steady connection does.
        if not (new := memory.new(key, event)) or (excused is not None and excused(event)):
            continue
        if key in open_ and event.ts - open_[key][0].last_seen <= rule.window_span:
            open_[key][0].extend(event)
        else:
            close(key)
            open_[key] = (_Open(event.ts, event.ts, [event.id], 1), {})
        for name, value in new.items():
            shown = open_[key][1].setdefault(name, [])
            if len(shown) < 10:
                shown.append(value[:255])
    for key in list(open_):
        close(key)
    return alerts


def _baseline_text(rule: BaselineRule, key: str, facts: dict[str, Any]) -> str:
    if rule.sum:
        return (
            f"{_shown(facts['measured'])} {facts['unit']} in {rule.bucket} for {key}; "
            f"usual is about {_shown(facts['usual'])}"
        )
    return (
        f"{facts['events_in_bucket']} events in {rule.bucket} for {key}; "
        f"usual is about {facts['usual']}"
    )


def evaluate(
    rule: AnyRule,
    events: Iterable[DetectEvent],
    *,
    report_from: datetime | None = None,
    lists: ReferenceLists = NO_LISTS,
    start: datetime | None = None,
) -> list[Alert]:
    """The alerts a rule raises on these events, oldest first. `report_from` hides alerts that
    fired earlier (the events before it are still used: they are the history a baseline needs).
    `lists` are those of the organization the events belong to; without them only the built-in
    values are known, and a rule that needs a list from the inventory says nothing. `start`
    leaves out older events of a timeline: there not all that this rule needs were read."""
    if isinstance(rule, FirstSeenRule):
        timeline = events if isinstance(events, Timeline) else Timeline(events)
        found = _first_seen(rule, timeline, lists, start)
    else:
        actions = actions_of(matches_of(rule))
        if isinstance(events, Timeline):
            ordered = events.only(actions, start)
        elif actions is None:
            ordered = _in_order(events)
        else:
            ordered = _in_order(e for e in events if e.action in actions)
        if isinstance(rule, ThresholdRule):
            found = _threshold(rule, ordered, lists)
        elif isinstance(rule, SequenceRule):
            found = _sequence(rule, ordered, lists)
        else:
            found = _baseline(rule, ordered, lists)
    if report_from is not None:
        found = [a for a in found if a.fired_at >= report_from]
    return sorted(found, key=lambda a: (a.fired_at, a.entity, a.rule_id))
