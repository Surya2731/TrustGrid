"""TEL-09: the events a rule counts, as the engine itself names them, and what messages say."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import TypeAdapter

from trustgrid.detect.engine import DetectEvent, evaluate
from trustgrid.detect.rule import AnyRule, Rule, lookback_of
from trustgrid.incidents.describe import message
from trustgrid.incidents.merge import Known, Look, merge_one

T0 = datetime(2026, 12, 25, tzinfo=UTC)


def rule(**more: Any) -> AnyRule:
    made: AnyRule = TypeAdapter(Rule).validate_python(
        {"id": "DR-900", "name": "x", "severity": "low", "match": {"action": "read"},
         "group_by": "actor.id", **more}
    )  # fmt: skip
    return made


RULES = {
    "events": rule(type="threshold", threshold=3, window="5m"),
    "distinct": rule(type="threshold", threshold=2, window="5m", distinct="src_ip"),
    "sum": rule(type="threshold", threshold=40, window="5m", sum="attributes.size"),
    "baseline": rule(type="baseline", bucket="10m", history=6, min_history=1, sigma=1, min_count=3),
    "first_seen": rule(type="first_seen", fields=["src_ip"], window="5m", history="1h",
                       min_history="1m", min_events=1),
}  # fmt: skip


def made(n: int, minute: int, who: str, action: str, ip: int, size: object) -> DetectEvent:
    return DetectEvent(
        id=f"e{n:03}", ts=T0 + timedelta(minutes=minute), source_type="idp", source_id="s",
        surface="identity", actor_id=who, actor_name=who, actor_type="human", action=action,
        outcome="success", src_ip=f"10.0.0.{ip}" if ip else None, attributes={"size": size},
    )  # fmt: skip


some = st.lists(
    st.tuples(
        st.integers(0, 200), st.sampled_from(["ann", "bob", ""]),
        st.sampled_from(["read", "read", "read", "write"]), st.integers(0, 6),
        st.sampled_from([1, "20", 30.5, None, "many", -4, True, float("inf")]),
    ),
    max_size=60,
)  # fmt: skip


@pytest.mark.parametrize("kind", ["events", "distinct", "sum"])
@settings(max_examples=300, deadline=None)
@given(rows=some)
def test_tel_09_a_threshold_of_0_names_every_event_the_rule_counts(
    kind: str, rows: list[Any]
) -> None:
    """What stored alerts are extended with when only the end of an episode was read."""
    events = [made(n, *row) for n, row in enumerate(sorted(rows, key=lambda r: r[0]))]
    every: dict[str, set[str]] = {}
    for alert in evaluate(RULES[kind].model_copy(update={"threshold": 0}), events):
        every.setdefault(alert.entity, set()).update(alert.all_event_ids)
    by_id = {e.id: e for e in events}
    for who, ids in every.items():
        assert {(by_id[i].actor_id, by_id[i].action) for i in ids} == {(who, "read")}
    if kind == "events":
        assert set().union(*every.values()) == {
            e.id for e in events if e.action == "read" and e.actor_id
        }
    for alert in evaluate(RULES[kind], events):
        assert set(alert.all_event_ids) <= every[alert.entity]


def test_tel_09_a_history_of_weeks_does_not_join_activity_weeks_apart() -> None:
    """What a rule remembers is longer than what it takes for one episode."""
    one = rule(type="first_seen", fields=["src_ip"], window="1h", history="30d", min_history="1d",
               min_events=1)  # fmt: skip
    assert lookback_of(one) > timedelta(days=30)
    day = 24 * 60
    events = [made(0, 0, "ann", "read", 1, 1), made(1, 3 * day, "ann", "read", 2, 1),
              made(2, 20 * day, "ann", "read", 3, 1)]  # fmt: skip
    first, second = evaluate(one, events)
    known = Known("a1", ("DR-900", "ann", False), first.first_seen, first.last_seen,
                  first.fired_at, 1, first.event_ids, newest=2)  # fmt: skip
    look = Look(T0 + timedelta(days=19), T0 - timedelta(days=12), T0 + timedelta(days=21), 3,
                timedelta(minutes=10))  # fmt: skip
    [change] = merge_one(known.key, one, [known], [first, second],
                         events,
                         lambda i: int(i[1:]) + 1, look, lambda: "a2")  # fmt: skip
    assert (change.id, change.new, change.count) == ("a2", True, 1)


@pytest.mark.parametrize(
    ("kind", "evidence", "said"),
    [
        ("first_seen", {"actions": ["read"], "new": {"src_ip": ["203.0.113.9"]}},
         "ann: read with 203.0.113.9, not seen in the 1h before"),
        ("sum", {"actions": ["read"], "measured": 120_000.0, "unit": "records_read"},
         "ann: read: 120,000 records read in 5 minutes"),
    ],
)  # fmt: skip
def test_tel_09_the_message_says_what_the_newer_kinds_of_rule_measured(
    kind: str, evidence: dict[str, Any], said: str
) -> None:
    assert message(RULES[kind], "ann", evidence, 9, T0, T0 + timedelta(minutes=5)) == said


def test_tel_08_an_alert_keeps_the_onset_the_rule_found_and_late_logs_move_it() -> None:
    one = rule(type="threshold", threshold=2, window="5m")
    look = Look(T0 - timedelta(hours=1), T0 - timedelta(days=1), T0 + timedelta(days=1), 99,
                timedelta(minutes=10))  # fmt: skip

    def merged(known: list[Known], onset: int, events: list[DetectEvent]) -> Any:
        found = [replace(a, onset_at=T0 + timedelta(minutes=onset)) for a in evaluate(one, events)]
        [change] = merge_one(("DR-900", "ann", False), one, known, found, events,
                             lambda i: int(i[1:]) + 1, look, lambda: "new")  # fmt: skip
        return change

    events = [made(1, 10, "ann", "read", 1, 1), made(2, 12, "ann", "read", 1, 1)]
    first = merged([], 11, events)
    assert (first.first_seen, first.onset_at) == (T0 + timedelta(minutes=10),
                                                  T0 + timedelta(minutes=11))  # fmt: skip
    known = Known("a", first.key, first.first_seen, first.last_seen, first.fired_at, first.count,
                  first.event_ids, newest=3, onset_at=first.onset_at)  # fmt: skip
    later = merged([known], 8, [made(5, 8, "ann", "read", 1, 1), *events])
    assert (later.id, later.onset_at) == ("a", T0 + timedelta(minutes=8))
