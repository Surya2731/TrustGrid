"""TEL-09: duplicates are one alert, and the most urgent alert comes first. Pure logic."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any

import pytest

from trustgrid.detect.engine import EVIDENCE_EVENTS, Alert, DetectEvent
from trustgrid.detect.rule import ThresholdRule
from trustgrid.incidents.merge import Change, Known, Look, merge_one
from trustgrid.incidents.priority import (
    BULK_READS,
    HOW_IT_IS_RANKED,
    SEVERITIES,
    data_leaving,
    incident_priority,
    score,
    severity_of,
    total,
)

T0 = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
GAP = timedelta(minutes=10)


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def event(minutes: float) -> DetectEvent:
    return DetectEvent(
        id=f"e{float(minutes):g}", ts=at(minutes), source_type="idp", source_id="s",
        surface="identity",
        actor_id="ann", actor_name="ann", actor_type="human", action="login", outcome="failure",
    )  # fmt: skip


def rule(window: int) -> ThresholdRule:
    return ThresholdRule.model_validate(
        {
            "id": "DR-900", "name": "x", "description": "x", "technique": "T1110 Brute Force",
            "severity": "high", "type": "threshold", "match": {"action": "login"},
            "group_by": "actor.id", "threshold": 2, "window": f"{window}m",
        }
    )  # fmt: skip


def found(*minutes: float, entity: str = "ann", name: str = "R1") -> Alert:
    """An alert over events at these minutes; it fired at the second one."""
    return Alert(
        rule_id=name, rule_name=name, severity="high", technique="", entity=entity,
        fired_at=at(minutes[min(1, len(minutes) - 1)]), first_seen=at(minutes[0]),
        last_seen=at(minutes[-1]), count=len(minutes),
        event_ids=tuple(f"e{float(m):g}" for m in minutes[:EVIDENCE_EVENTS]), message="",
        evidence={},
    )  # fmt: skip


@dataclass
class Row:
    """A stored alert."""

    known: Known

    def __getattr__(self, name: str) -> Any:
        return getattr(self.known, name)


class Store:
    """What detection has stored. `events` are the minutes a run read, by default those of its
    findings; each event keeps its place in the order of arrival. A run that read every event
    there is had history before them too; one that did not, read from its first to its last."""

    def __init__(self) -> None:
        self.alerts: list[Row] = []
        self._ids = count(1)
        self._arrival: dict[tuple[str, str, float], int] = {}

    def look(
        self, *findings: Alert, events: Sequence[float] = (), since: float = -1000
    ) -> list[Change]:
        changed: list[Change] = []
        for rule_id, entity in dict.fromkeys((f.rule_id, f.entity) for f in findings):
            mine = [f for f in findings if (f.rule_id, f.entity) == (rule_id, entity)]
            named = {float(i[1:]) for f in mine for i in f.event_ids}.union(events)
            read = [event(m) for m in sorted(named)]
            numbers = {}
            for m in sorted(named):
                key = (rule_id, entity, m)
                numbers[event(m).id] = self._arrival.setdefault(key, len(self._arrival) + 1)
            arrived = {m for r, e, m in self._arrival if (r, e) == (rule_id, entity)}
            start, until = (
                (at(since) - timedelta(days=9), at(10_000))
                if named == arrived
                else (at(min(named)), at(max(named)))
            )
            changed += merge_one(
                (rule_id, entity, False), rule(1),
                [r.known for r in self.alerts if r.known.key[:2] == (rule_id, entity)],
                mine, read, numbers.__getitem__,
                Look(at(since), start, until, len(self._arrival), GAP),
                lambda: f"a{next(self._ids)}",
            )  # fmt: skip
            for c in changed:
                newest = max(numbers.get(e.id, 0) for e in c.events)
                known = Known(c.id, c.key, c.first_seen, c.last_seen, c.fired_at, c.count,
                              c.event_ids, c.occurrences, newest,
                              onset_at=c.onset_at)  # fmt: skip
                row = next((r for r in self.alerts if r.known.id == c.id), None)
                if row is None:
                    self.alerts.append(Row(known))
                else:
                    row.known = replace(known, newest=max(newest, row.known.newest or 0))
        return changed

    def close(self, minute: float) -> None:
        self.alerts[0].known = replace(self.alerts[0].known, settled_at=at(minute))


@pytest.fixture
def store() -> Store:
    return Store()


# one alert ------------------------------------------------------------------------------------
def test_tel_09_t01_duplicates_merged(store: Store) -> None:
    store.look(found(0, 1, 2), found(9, 10))

    [alert] = store.alerts
    assert (alert.occurrences, alert.count) == (2, 5)
    assert (alert.first_seen, alert.last_seen, alert.fired_at) == (at(0), at(10), at(1))


@pytest.mark.parametrize(("start", "alerts"), [(12, 1), (12.1, 2)])
def test_tel_09_the_gap_runs_from_the_end_and_its_edge_still_merges(
    store: Store, start: float, alerts: int
) -> None:
    store.look(found(0, 1, 2))
    store.look(found(start, 20))
    assert len(store.alerts) == alerts


def test_tel_09_other_rules_and_other_entities_are_other_alerts(store: Store) -> None:
    store.look(found(0, 1), found(0, 1, entity="bob"), found(0, 1, name="R2"))
    assert len(store.alerts) == 3


def test_tel_09_looking_again_changes_nothing(store: Store) -> None:
    findings = [found(0, 1, 2), found(9, 10), found(40, 41), found(5, 6, entity="bob")]
    assert len(store.look(*findings)) == 3
    before = [(a.id, a.count, a.occurrences, a.last_seen) for a in store.alerts]
    for again in (findings, findings[1:2], findings[:1], list(reversed(findings))):
        assert store.look(*again) == []
    assert before == [(a.id, a.count, a.occurrences, a.last_seen) for a in store.alerts]


def test_tel_09_a_growing_episode_updates_its_alert(store: Store) -> None:
    store.look(found(0, 1, 2))
    [changed] = store.look(found(0, 1, 2, 3, 4), events=(0, 1, 2, 3, 4))
    assert (changed.id, changed.count, changed.occurrences) == ("a1", 5, 1)
    assert changed.last_seen == at(4)
    assert changed.event_ids == ("e0", "e1", "e2", "e3", "e4")


def test_tel_09_a_run_that_sees_only_the_end_counts_only_what_is_new(store: Store) -> None:
    store.look(found(0, 1, 2))
    store.look(found(1, 2, 3), events=(1, 2, 3))  # its window began later
    store.look(found(0, 1, 2, 3), events=(0, 1, 2, 3))
    [alert] = store.alerts
    assert (alert.count, alert.first_seen, alert.last_seen) == (4, at(0), at(3))


def test_tel_09_the_last_of_two_merged_ones_can_grow(store: Store) -> None:
    store.look(found(0, 1, 2), found(9, 10))
    store.look(found(9, 10, 11), events=(9, 10, 11))
    [alert] = store.alerts
    assert (alert.count, alert.occurrences, alert.last_seen) == (6, 2, at(11))


def test_tel_09_logs_that_arrive_late_extend_the_alert_backwards_once(store: Store) -> None:
    store.look(found(5, 6, 7))
    for _ in range(2):
        store.look(found(3, 4, 5, 6, 7))
    [alert] = store.alerts
    assert (alert.first_seen, alert.fired_at, alert.count, alert.occurrences) == (
        at(3), at(4), 5, 1,
    )  # fmt: skip
    for _ in range(2):
        store.look(found(-5, -4), found(3, 4, 5, 6, 7))  # a separate one just before it
    assert (alert.first_seen, alert.count, alert.occurrences) == (at(-5), 7, 2)


def test_tel_09_late_events_in_the_middle_are_counted_once(store: Store) -> None:
    store.look(found(0, 2, 4))
    assert store.look(found(0, 1, 2, 3, 4))[0].count == 5
    assert store.look(found(0, 1, 2, 3, 4)) == []


def test_tel_09_one_that_fired_before_the_period_is_raised_if_it_goes_on(store: Store) -> None:
    assert store.look(found(0, 1, 2), since=5) == []  # over before the period asked about
    [alert] = store.look(found(0, 1, 2, 6), since=5)  # e.g. a rule switched on meanwhile
    assert (alert.new, alert.count, alert.fired_at) == (True, 4, at(1))


def test_tel_09_an_alert_names_at_most_25_events(store: Store) -> None:
    store.look(found(*range(20)))
    store.look(found(*range(40)), events=range(40))
    [alert] = store.alerts
    assert alert.count == 40
    assert len(alert.event_ids) == len(set(alert.event_ids)) == EVIDENCE_EVENTS


# after a case was closed ----------------------------------------------------------------------
def test_tel_09_activity_after_its_incident_closed_is_a_new_alert(store: Store) -> None:
    store.look(found(0, 1, 2))
    store.close(3)

    store.look(found(0, 1, 2, 5, 6), events=(0, 1, 2, 5, 6))

    old, new = store.alerts
    assert (old.count, old.last_seen) == (3, at(2))
    assert (new.first_seen, new.fired_at, new.last_seen, new.count) == (at(5), at(5), at(6), 2)
    assert new.event_ids == ("e5", "e6")
    assert store.look(found(0, 1, 2, 5, 6), events=(0, 1, 2, 5, 6)) == []
    store.look(found(0, 1, 2, 5, 6, 7), events=(0, 1, 2, 5, 6, 7))
    assert (len(store.alerts), new.count, new.first_seen) == (2, 3, at(5))


def test_tel_09_a_new_episode_near_a_closed_one_is_a_new_alert(store: Store) -> None:
    store.look(found(0, 1, 2))
    store.close(3)
    store.look(found(8, 9))
    assert [a.count for a in store.alerts] == [3, 2]


def test_tel_09_late_logs_from_before_the_closing_are_a_new_alert(store: Store) -> None:
    store.look(found(0, 1, 2))
    store.close(30)
    [new] = store.look(found(0, 0.5, 1, 2, 3), events=(0, 0.5, 1, 2, 3))
    assert [a.count for a in store.alerts] == [3, 2]
    assert (new.after, new.event_ids) == (store.alerts[0].id, ("e0.5", "e3"))
    assert store.look(found(0, 0.5, 1, 2, 3), events=(0, 0.5, 1, 2, 3)) == []


# priority -------------------------------------------------------------------------------------
def points(severity: str, **more: object) -> int:
    values: dict[str, object] = {
        "privileged": None, "known_account": True, "actions": ["login"], "count": 1,
        "surfaces": ["identity"], **more,
    }  # fmt: skip
    return total(score(severity, **values))  # type: ignore[arg-type]


def test_tel_09_t02_priority_ordering() -> None:
    worst = points(
        "critical", privileged="holds an administrator role", actions=["export"],
        surfaces=["saas", "identity"],
    )  # fmt: skip
    lone = points("low")
    assert worst > lone
    # even a modest rule about the wrong account taking data out goes before a lone high one
    assert points("low", privileged="x", actions=["download"]) > points("high")


def test_tel_09_the_sentence_about_the_order_says_what_the_numbers_do() -> None:
    """A low alert above a critical one is meant (ADR 0028, row 6), so the page has to say why."""
    everything: dict[str, object] = {
        "privileged": "x",
        "actions": ["export"],
        "surfaces": ["a", "b", "c"],
    }
    assert points("low", **everything) == 60 > points("critical") == 50
    assert points("critical", **everything) == 100  # with the same around them severity decides
    for part in ("low 10,", "medium 25,", "high 40,", "critical 50)", "adds 20 for a privileged",
                 "20 when data may be leaving", "up to 10 for more than one surface"):  # fmt: skip
        assert part in HOW_IT_IS_RANKED


def test_tel_09_priority_is_the_sum_of_its_reasons_and_stays_in_range() -> None:
    everything = score(
        "critical",
        privileged="x",
        known_account=True,
        actions=["bulk_export"],
        count=500,
        surfaces=["a", "b", "c", "d", "e"],
    )
    assert sum(r.points for r in everything) == total(everything) == 100
    assert [r.kind for r in everything] == ["severity", "identity", "data", "surfaces"]
    assert all(r.text for r in everything)
    ranked = [points(s) for s in SEVERITIES]
    assert ranked == sorted(set(ranked))
    assert ranked[0] > 0


def test_tel_09_an_unknown_account_is_said_to_be_unknown_and_costs_nothing() -> None:
    reasons = score(
        "low", privileged=None, known_account=False, actions=[], count=1, surfaces=["identity"]
    )
    assert [(r.kind, r.points) for r in reasons] == [("severity", 10), ("identity", 0)]
    assert "unknown" in reasons[1].text


@pytest.mark.parametrize(
    ("actions", "n", "expected"),
    [
        (["file_download"], 1, "file_download"),
        (["get_object"], BULK_READS, "get_object"),
        (["get_object"], BULK_READS - 1, None),
        (["login", "widget_update"], 500, None),
        ([], 500, None),
    ],
)
def test_tel_09_what_counts_as_data_leaving(
    actions: list[str], n: int, expected: str | None
) -> None:
    assert data_leaving(actions, n) == expected


def test_tel_09_a_rule_of_severity_info_gives_a_low_alert() -> None:
    assert [severity_of(s) for s in ("info", *SEVERITIES)] == ["low", *SEVERITIES]


def test_tel_09_an_incident_is_never_less_urgent_than_its_alerts() -> None:
    one = score("high", privileged="x", known_account=True, actions=[], count=1, surfaces=["a"])
    two = score(
        "medium", privileged=None, known_account=True, actions=["export"], count=1, surfaces=["b"]
    )
    both = incident_priority(
        "critical", [[r.stored() for r in one], [r.stored() for r in two]], ["a", "b"]
    )
    assert both == 50 + 20 + 20 + 5
    assert both >= max(total(one), total(two))
