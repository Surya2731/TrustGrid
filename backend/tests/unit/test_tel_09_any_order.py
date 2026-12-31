"""TEL-09: the same events give the same alerts, whatever parts and order they arrive in, and what a
person decided covers only what was known then. The real rule engine over random events."""

from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from itertools import count

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from trustgrid.detect.engine import DetectEvent, evaluate
from trustgrid.detect.rule import ThresholdRule
from trustgrid.incidents.merge import Known, Look, merge_one

T0 = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
KEY = ("DR-900", "ann", False)
FAR = timedelta(days=30)


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def rule(threshold: int, window: int, onset: str = "first") -> ThresholdRule:
    return ThresholdRule.model_validate(
        {
            "id": "DR-900", "name": "x", "description": "x", "technique": "T1110 Brute Force",
            "severity": "medium", "type": "threshold", "match": {"action": "login"},
            "group_by": "actor.id", "threshold": threshold, "window": f"{window}m",
            "onset": onset,
        }
    )  # fmt: skip


class Database:
    """Events in order of arrival and the alerts stored about them."""

    def __init__(self, rule_: ThresholdRule, gap: int, history: timedelta = FAR) -> None:
        self.rule, self.gap, self.history = rule_, timedelta(minutes=gap), history
        self.events: list[DetectEvent] = []
        self.arrival: dict[str, int] = {}
        self.alerts: dict[str, Known] = {}
        self.surfaces: dict[str, set[str]] = {}
        self._ids = count(1)

    def add(self, arrived: Sequence[tuple[int, int]]) -> None:
        """(event number, its minute); its surface depends on its number."""
        for number, minute in arrived:
            made = DetectEvent(
                id=f"e{number:03}", ts=at(minute), source_type="idp", source_id="s",
                surface=f"surface{number % 4}", actor_id="ann", actor_name="ann",
                actor_type="human", action="login", outcome="success",
            )  # fmt: skip
            self.arrival[made.id] = len(self.arrival) + 1
            self.events.append(made)

    def look(self, since: datetime) -> int:
        """One run, as detection does it. Returns how many alerts changed."""
        look = Look(since, since - self.history, at(100_000), len(self.arrival), self.gap)
        read = sorted((e for e in self.events if e.ts >= look.start), key=lambda e: (e.ts, e.id))
        changes = merge_one(
            KEY, self.rule, list(self.alerts.values()), evaluate(self.rule, read), read,
            self.arrival.__getitem__, look, lambda: f"a{next(self._ids)}",
        )  # fmt: skip
        for c in changes:
            before = set() if c.whole else self.surfaces.get(c.id, set())
            for gone in c.absorbed:
                before |= set() if c.whole else self.surfaces[gone]
                del self.alerts[gone]
            self.surfaces[c.id] = before | {e.surface for e in c.events}
            newest = max((self.arrival[e.id] for e in c.events), default=0)
            old = self.alerts.get(c.id)
            made = Known(
                c.id, KEY, c.first_seen, c.last_seen, c.fired_at, c.count, c.event_ids,
                c.occurrences, max(newest, (old and old.newest) or 0), onset_at=c.onset_at,
            )  # fmt: skip
            if old is not None:
                made = replace(made, status=old.status, incident_id=old.incident_id)
            self.alerts[c.id] = made
        return len(changes)

    def settle(self, when: datetime) -> None:
        self.alerts = {i: replace(a, settled_at=when) for i, a in self.alerts.items()}

    def seen(self, *, occurrences: bool = True) -> list[object]:
        return sorted(
            (
                a.settled_at is not None, a.first_seen, a.last_seen, a.fired_at, a.onset_at,
                a.count, a.event_ids, sorted(self.surfaces[a.id]),
                a.occurrences if occurrences else 0,
            )
            for a in self.alerts.values()
        )  # fmt: skip


minutes = st.lists(st.integers(0, 90), min_size=1, max_size=40)
rules = st.builds(rule, st.integers(1, 5), st.integers(1, 12), st.sampled_from(["first", "fired"]))


@st.composite
def parts(
    draw: st.DrawFn, of: st.SearchStrategy[list[int]] = minutes
) -> list[list[tuple[int, int]]]:
    """Events in any order of arrival, in any number of parts."""
    shuffled = draw(st.permutations(list(enumerate(draw(of)))))
    cuts = sorted(draw(st.lists(st.integers(0, len(shuffled)), max_size=5)))
    edges = [0, *cuts, len(shuffled)]
    return [list(shuffled[a:b]) for a, b in zip(edges, edges[1:], strict=False) if b > a]


def arrive(database: Database, batches: Sequence[Sequence[tuple[int, int]]]) -> None:
    """Each part is looked at from its oldest event on, as the scheduler does."""
    for batch in batches:
        database.add(batch)
        database.look(min(at(m) for _, m in batch))
        assert database.look(min(at(m) for _, m in batch)) == 0  # and once more changes nothing


@settings(max_examples=300, deadline=None)
@given(parts(), rules, st.integers(0, 15))
def test_tel_09_any_split_and_order_gives_the_same_alerts(
    batches: list[list[tuple[int, int]]], rule_: ThresholdRule, gap: int
) -> None:
    once, bit_by_bit = Database(rule_, gap), Database(rule_, gap)
    once.add([e for batch in batches for e in batch])
    once.look(at(0))
    arrive(bit_by_bit, batches)
    assert bit_by_bit.seen() == once.seen()
    assert bit_by_bit.look(at(0)) == 0  # nor does a look at everything


@settings(max_examples=300, deadline=None)
@given(parts(), rules, st.integers(0, 15))
def test_tel_09_so_does_a_run_that_reads_only_as_far_back_as_the_rule_needs(
    batches: list[list[tuple[int, int]]], rule_: ThresholdRule, gap: int
) -> None:
    once, bit_by_bit = Database(rule_, gap), Database(rule_, gap, rule_.window_span)
    once.add([e for batch in batches for e in batch])
    once.look(at(0))
    arrive(bit_by_bit, batches)
    # how many duplicates an alert was made of cannot be known from a part of it
    assert bit_by_bit.seen(occurrences=False) == once.seen(occurrences=False)


@settings(max_examples=300, deadline=None)
@given(parts(), parts(), rules, st.integers(0, 15))
def test_tel_09_a_decision_covers_what_was_known_and_the_rest_is_never_lost(
    before: list[list[tuple[int, int]]],
    after: list[list[tuple[int, int]]],
    rule_: ThresholdRule,
    gap: int,
) -> None:
    after = [[(n + 100, m) for n, m in batch] for batch in after]
    once, bit_by_bit = Database(rule_, gap), Database(rule_, gap)
    for database in (once, bit_by_bit):
        arrive(database, before)
        database.settle(at(200))
    settled = once.seen()
    arrive(once, [[e for batch in after for e in batch]])
    arrive(bit_by_bit, after)

    assert [a for a in bit_by_bit.seen() if a[0]] == settled  # type: ignore[index]
    assert bit_by_bit.seen() == once.seen()
    assert all(a.first_seen <= a.fired_at <= a.last_seen for a in once.alerts.values())
    # every new event near what was settled is in an alert, and in one only
    new = [m for batch in after for _, m in batch]
    fresh = [a for a in once.alerts.values() if a.settled_at is None]
    for old in (a for a in once.alerts.values() if a.settled_at is not None):
        for m in new:
            if old.first_seen <= at(m) <= old.last_seen:
                assert sum(a.first_seen <= at(m) <= a.last_seen for a in fresh) == 1


@pytest.mark.parametrize(
    "different", [{"incident_id": "i2"}, {"incident_id": "i1", "status": "acknowledged"}]
)
def test_tel_09_two_alerts_people_work_on_differently_are_not_made_one(
    different: dict[str, str],
) -> None:
    database = Database(rule(1, 5), 0)
    database.add([(0, 0), (1, 20)])
    database.look(at(0))
    first, second = database.alerts.values()
    database.alerts[first.id] = replace(first, incident_id="i1")
    database.alerts[second.id] = replace(second, **different)  # type: ignore[arg-type]
    database.add([(2, 4), (3, 8), (4, 12), (5, 16)])  # late: it was all one stretch
    database.look(at(0))
    assert database.look(at(0)) == 0
    assert sorted(a.count for a in database.alerts.values()) == [1, 5]
    assert all(a.first_seen <= a.fired_at <= a.last_seen for a in database.alerts.values())
