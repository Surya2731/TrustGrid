"""Which events a set of rules needs, and how to share the room when there are too many (TEL-05).
Pure code.

A run reads at most so many events. On a busy estate most of them are of kinds that no rule asks
about, or that a rule only wants for the last minutes, while another rule needs two weeks of a few
sign-ins. So the events are read by kind (action and log type), each as far back as some rule needs
it. If that is still too much, rare kinds are read whole and the frequent ones give way, from the
oldest on; the rules that lose something by it are named.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from trustgrid.detect.engine import DetectEvent, actions_of
from trustgrid.detect.rule import AnyRule, FirstSeenRule, lookback_of, matches_of

TIERS = (timedelta(days=1), timedelta(days=4))  # each tier costs a pass over the table
_NARROWS = ("source_type", "outcome")  # what is worth asking the database for
_PRESENT = ("session_id", "device_id", "src_ip")
FIRST_COLUMNS = {"source_id": "source_id", "device_id": "device_id", "actor.id": "actor_id"}


@dataclass(frozen=True)
class Kind:
    """Events of one kind. None or nothing: whatever it is."""

    action: str | None = None
    values: tuple[tuple[str, tuple[str, ...]], ...] = ()  # column, and what it may be
    present: tuple[str, ...] = ()  # columns that must not be empty


@dataclass(frozen=True)
class Needs:
    """What the rules need. `back` is how far, for each action and log type it names."""

    by_action: Mapping[tuple[str, str | None], timedelta]
    others: Mapping[Kind, timedelta]  # of rules that name no action
    rules: Mapping[str, tuple[tuple[str, str | None] | Kind, ...]]
    first: frozenset[str]  # fields for which the first time of each value is needed

    def back(self, action: str, source_type: str) -> timedelta | None:
        found = [
            span
            for key in ((action, source_type), (action, None))
            if (span := self.by_action.get(key)) is not None
        ]
        return max(found, default=None)

    def named(self, span: timedelta) -> list[str]:
        """The actions that some rule needs exactly that far back."""
        return sorted({action for (action, _), back in self.by_action.items() if back == span})

    def kinds_of(self, rule_id: str, there: Iterable[Kind]) -> list[Kind]:
        """Those of these kinds that the rule reads."""
        mine = set(self.rules[rule_id])
        return [
            kind
            for kind in there
            if kind in mine
            or (kind.action, None) in mine
            or any((kind.action, value) in mine for _, values in kind.values for value in values)
        ]

    def span_of(self, rule_id: str) -> timedelta:
        """How far back all that the rule reads was asked for."""
        return min(
            self.others[key] if isinstance(key, Kind) else self.by_action[key]
            for key in self.rules[rule_id]
        )


def _tier(span: timedelta, longest: timedelta) -> timedelta:
    return next((t for t in TIERS if span <= t < longest), longest)


def needs_of(rules: Iterable[AnyRule]) -> Needs:
    all_rules = list(rules)
    longest = max((lookback_of(rule) for rule in all_rules), default=timedelta())
    by_action: dict[tuple[str, str | None], timedelta] = {}
    others: dict[Kind, timedelta] = {}
    used: dict[str, tuple[tuple[str, str | None] | Kind, ...]] = {}
    first: set[str] = set()
    for rule in all_rules:
        span = _tier(lookback_of(rule), longest)
        mine: dict[tuple[str, str | None] | Kind, None] = {}
        for conditions in matches_of(rule):
            said: dict[str, tuple[str, ...]] = {}
            for name in _NARROWS:
                condition = conditions.get(name)
                if condition is None or condition.ignore_case or condition.or_missing:
                    continue
                if isinstance(condition.equals, str):
                    said[name] = (condition.equals,)
                elif condition.any_of is not None:
                    said[name] = tuple(sorted(str(v) for v in condition.any_of))
            actions = actions_of([conditions])
            if actions is None:
                there = tuple(
                    name for name in _PRESENT if (c := conditions.get(name)) and c.exists is True
                )
                kind = Kind(None, tuple(sorted(said.items())), there)
                others[kind] = max(span, others.get(kind, span))
                mine[kind] = None
                continue
            for action in actions:
                for source_type in said.get("source_type") or (None,):
                    key = (action, source_type)
                    by_action[key] = max(span, by_action.get(key, span))
                    mine[key] = None
        used[rule.id] = tuple(mine)
        if isinstance(rule, FirstSeenRule) and rule.judged_on != "matches":
            first.add("source_id" if rule.judged_on == "source" else rule.group_by)
    return Needs(by_action, others, used, frozenset(first & FIRST_COLUMNS.keys()))


def shares(sizes: Mapping[Kind, int], room: int) -> dict[Kind, int]:
    """How many events of each kind to read. The small ones whole; what they leave is shared
    equally by the others."""
    found: dict[Kind, int] = {}
    waiting = sorted(sizes, key=lambda kind: (sizes[kind], str(kind)))
    for n, kind in enumerate(waiting):
        found[kind] = min(sizes[kind], room // (len(waiting) - n))
        room -= found[kind]
    return found


FirstTimes = Mapping[tuple[str, bool], Mapping[str, Mapping[str, datetime]]]


@dataclass(frozen=True)
class EventsRead:
    """What a run got. `starts` and `first` are only there when not everything was read."""

    rows: Sequence[tuple[str, DetectEvent]]  # organization and event, oldest first
    # For each event, its place in the order of arrival and whether it is a generated one.
    arrivals: Mapping[str, tuple[int, bool]] = field(default_factory=dict)
    left_out: bool = False  # not everything was read
    period_cut: bool = False  # also not all of the period that was asked about
    cut: tuple[str, ...] = ()  # the rules that miss something they needed
    starts: Mapping[str, datetime] = field(default_factory=dict)  # rule: complete from here on
    # Organization and whether generated: field: value: when it was seen first.
    first: FirstTimes = field(default_factory=dict)

    def first_times(
        self, organization_id: str, generated: bool | None = None
    ) -> dict[str, dict[str, datetime]]:
        """For a Timeline of that organization; of generated events, of the others or of both."""
        found: dict[str, dict[str, datetime]] = {}
        for (organization, synthetic), fields in self.first.items():
            if organization != organization_id or generated not in (None, synthetic):
                continue
            for name, times in fields.items():
                of = found.setdefault(name, {})
                for value, ts in times.items():
                    of[value] = min(ts, of.get(value, ts))
        return found
