"""TEL-05: the rule engine. Events in, one alert per episode out."""

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from trustgrid.detect.engine import DetectEvent, evaluate, value_of
from trustgrid.detect.loader import load_rule_text

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def rule(text: str):  # type: ignore[no-untyped-def]
    result = load_rule_text(text)
    assert result.loaded, result.errors
    return result.loaded.rule


def ev(n: int, seconds: float = 0, **fields: object) -> DetectEvent:
    base: dict[str, object] = {
        "id": f"e{n:05d}",
        "ts": T0 + timedelta(seconds=seconds),
        "source_type": "idp",
        "source_id": "okta",
        "surface": "identity",
        "actor_id": "u1",
        "actor_name": "ana@example.test",
        "actor_type": "human",
        "action": "login",
        "outcome": "failure",
    }
    return DetectEvent(**{**base, **fields})  # type: ignore[arg-type]


BRUTE = """
id: T-BRUTE
name: Failed logins for one account
severity: medium
type: threshold
match: {action: login, outcome: failure}
group_by: actor.id
threshold: 10
window: 5m
"""


# T01: threshold ------------------------------------------------------------------------------
def test_tel_05_t01_ten_failed_logins_in_five_minutes_fire_on_the_tenth() -> None:
    events = [ev(n, seconds=n * 20) for n in range(10)]

    (alert,) = evaluate(rule(BRUTE), events)

    assert alert.fired_at == events[9].ts
    assert alert.first_seen == events[0].ts
    assert (alert.entity, alert.count, alert.severity) == ("u1", 10, "medium")
    assert alert.event_ids == tuple(e.id for e in events)
    assert evaluate(rule(BRUTE), events[:9]) == []  # nine is not enough


def test_tel_05_t01_events_spread_beyond_the_window_do_not_add_up() -> None:
    events = [ev(n, seconds=n * 40) for n in range(10)]  # 40s apart: 10 events span 6 minutes

    assert evaluate(rule(BRUTE), events) == []


def test_tel_05_the_window_edge_is_inclusive() -> None:
    inside = [ev(n, seconds=n * 300 / 9) for n in range(10)]  # first and last exactly 5m apart
    outside = [ev(n, seconds=n * 301 / 9) for n in range(10)]

    assert len(evaluate(rule(BRUTE), inside)) == 1
    assert evaluate(rule(BRUTE), outside) == []


def test_tel_05_each_entity_is_counted_on_its_own() -> None:
    events = [ev(n, seconds=n, actor_id=f"u{n % 3}") for n in range(27)]  # 9 each

    assert evaluate(rule(BRUTE), events) == []
    events += [ev(100, seconds=30, actor_id="u1")]
    (alert,) = evaluate(rule(BRUTE), events)
    assert alert.entity == "u1"


def test_tel_05_only_matching_events_count() -> None:
    events = [ev(n, seconds=n, outcome="success" if n % 2 else "failure") for n in range(17)]

    assert evaluate(rule(BRUTE), events) == []  # 17 events, but only 9 are failures
    assert len(evaluate(rule(BRUTE), [*events, ev(99, seconds=18)])) == 1  # the tenth failure


def test_tel_05_an_event_without_the_grouping_field_is_left_out() -> None:
    events = [ev(n, seconds=n, actor_id="") for n in range(12)]

    assert evaluate(rule(BRUTE), events) == []


def test_tel_05_distinct_counts_different_values_not_events() -> None:
    spray = BRUTE.replace("group_by: actor.id", "group_by: src_ip\ndistinct: actor.id").replace(
        "threshold: 10", "threshold: 5"
    )
    one_account = [ev(n, seconds=n, src_ip="203.0.113.9") for n in range(30)]
    many = [ev(n, seconds=n, src_ip="203.0.113.9", actor_id=f"u{n}") for n in range(6)]

    assert evaluate(rule(spray), one_account) == []
    (alert,) = evaluate(rule(spray), many)
    assert alert.entity == "203.0.113.9"
    assert alert.fired_at == many[4].ts
    assert alert.evidence["distinct"] == 6  # it kept growing during the episode


# T05: one alert per episode ------------------------------------------------------------------
def test_tel_05_t05_a_flood_of_matching_events_is_one_alert() -> None:
    events = [ev(n, seconds=n * 5) for n in range(600)]  # 50 minutes of failures

    (alert,) = evaluate(rule(BRUTE), events)

    assert alert.count == 600
    assert alert.last_seen == events[-1].ts
    assert len(alert.event_ids) == 25  # names some of its events, not all


def test_tel_05_t05_a_quiet_gap_longer_than_the_window_starts_a_new_alert() -> None:
    first = [ev(n, seconds=n) for n in range(10)]
    second = [ev(100 + n, seconds=3600 + n) for n in range(10)]

    alerts = evaluate(rule(BRUTE), first + second)

    assert [a.fired_at for a in alerts] == [first[-1].ts, second[-1].ts]


def test_tel_05_a_gap_shorter_than_the_window_keeps_the_episode() -> None:
    burst = [ev(n, seconds=n) for n in range(10)]
    more = [ev(100, seconds=9 + 200)]  # 200s after the last: inside the 5m window

    (alert,) = evaluate(rule(BRUTE), burst + more)

    assert alert.count == 11


# T02: sequence -------------------------------------------------------------------------------
SEQUENCE = """
id: T-SEQ
name: Reset then sign-in
severity: high
type: sequence
group_by: actor.id
window: 15m
steps:
  - name: reset
    match: {action: password_reset}
  - name: sign-in
    match: {action: login, outcome: success}
"""


def test_tel_05_t02_a_then_b_fires_and_b_then_a_does_not() -> None:
    a = ev(1, 0, action="password_reset", outcome="success")
    b = ev(2, 60, action="login", outcome="success")
    a_late = ev(3, 120, action="password_reset", outcome="success")
    b_early = ev(4, -60, action="login", outcome="success")

    (alert,) = evaluate(rule(SEQUENCE), [b, a])  # given out of order: the engine sorts by time
    assert (alert.first_seen, alert.fired_at, alert.count) == (a.ts, b.ts, 2)
    assert evaluate(rule(SEQUENCE), [b_early, a_late]) == []  # B then A
    assert evaluate(rule(SEQUENCE), [a]) == []  # A alone


def test_tel_05_a_sequence_must_finish_inside_its_window() -> None:
    a = ev(1, 0, action="password_reset")
    late = ev(2, 15 * 60 + 1, action="login", outcome="success")
    on_time = ev(3, 15 * 60, action="login", outcome="success")

    assert evaluate(rule(SEQUENCE), [a, late]) == []
    assert len(evaluate(rule(SEQUENCE), [a, on_time])) == 1


def test_tel_05_steps_are_tied_to_one_entity() -> None:
    a = ev(1, 0, action="password_reset", actor_id="u1")
    other = ev(2, 60, action="login", outcome="success", actor_id="u2")
    same = ev(3, 90, action="login", outcome="success", actor_id="u1")

    assert evaluate(rule(SEQUENCE), [a, other]) == []
    (alert,) = evaluate(rule(SEQUENCE), [a, other, same])
    assert alert.entity == "u1"


def test_tel_05_steps_can_tie_through_different_fields() -> None:
    text = SEQUENCE.replace(
        "match: {action: password_reset}", "match: {action: password_reset}\n    key: target.id"
    ).replace(
        "match: {action: login, outcome: success}",
        "match: {action: login, outcome: success}\n    key: actor.name",
    )
    reset = ev(1, 0, action="password_reset", actor_id="helpdesk", target_id="ana@example.test")
    login = ev(2, 300, action="login", outcome="success", actor_id="u1")

    (alert,) = evaluate(rule(text), [reset, login])
    assert alert.entity == "ana@example.test"


TRAVEL = """
id: T-TRAVEL
name: Two countries
severity: high
type: sequence
group_by: actor.id
window: 1h
steps:
  - match: {action: login, outcome: success}
  - match: {action: login, outcome: success}
    different: [geo.country]
"""


def test_tel_05_a_step_can_require_a_field_to_differ_from_the_first() -> None:
    us = ev(1, 0, outcome="success", country="US")
    us2 = ev(2, 600, outcome="success", country="US")
    ng = ev(3, 1200, outcome="success", country="NG")
    unknown = ev(4, 1300, outcome="success", country=None)

    assert evaluate(rule(TRAVEL), [us, us2]) == []
    (alert,) = evaluate(rule(TRAVEL), [us, us2, ng])
    assert alert.first_seen == us2.ts  # the latest place before the move
    assert evaluate(rule(TRAVEL), [us, unknown]) == []  # an unknown place is not "different"


def test_tel_05_a_step_can_need_several_events() -> None:
    text = """
id: T-FATIGUE
name: Prompts then approval
severity: high
type: sequence
group_by: actor.id
window: 10m
steps:
  - match: {action: mfa_push_denied}
    count: 3
  - match: {action: login, outcome: success}
"""
    pushes = [ev(n, n * 30, action="mfa_push_denied") for n in range(3)]
    ok = ev(9, 200, outcome="success")

    assert evaluate(rule(text), [*pushes[:2], ok]) == []
    assert len(evaluate(rule(text), [*pushes, ok])) == 1


# baseline ------------------------------------------------------------------------------------
BASELINE = """
id: T-BASE
name: Reads far above normal
severity: high
type: baseline
match: {action: get_object}
group_by: actor.id
bucket: 1h
history: 24
sigma: 4
min_count: 30
"""


def usual(hours: int = 24, per_hour: int = 3) -> list[DetectEvent]:
    return [
        ev(h * 100 + i, seconds=-(h + 1) * 3600 + i * 600, action="get_object", outcome="success")
        for h in range(hours)
        for i in range(per_hour)
    ]


def test_tel_05_baseline_fires_when_a_bucket_is_far_above_the_identitys_own_history() -> None:
    spike = [
        ev(9000 + i, seconds=i * 10, action="get_object", outcome="success") for i in range(120)
    ]

    (alert,) = evaluate(rule(BASELINE), usual() + spike)

    assert alert.entity == "u1"
    assert alert.evidence["events_in_bucket"] == 120
    assert alert.evidence["usual"] == pytest.approx(3.0, abs=0.5)
    assert alert.fired_at >= spike[0].ts


def test_tel_05_baseline_does_not_fire_on_normal_variation_or_below_the_minimum() -> None:
    busy = [
        ev(9000 + i, seconds=i * 100, action="get_object", outcome="success") for i in range(12)
    ]
    small = [ev(9000 + i, seconds=i, action="get_object", outcome="success") for i in range(25)]

    assert evaluate(rule(BASELINE), usual() + busy) == []
    assert evaluate(rule(BASELINE), usual() + small) == []  # a spike, but under min_count


def test_tel_05_baseline_does_not_judge_an_identity_with_no_history() -> None:
    spike = [ev(9000 + i, seconds=i, action="get_object", outcome="success") for i in range(200)]

    assert evaluate(rule(BASELINE), spike) == []  # nothing to compare with: not flagged
    assert evaluate(rule(BASELINE), usual(hours=5) + spike) == []  # too little history


def test_tel_05_baseline_merges_consecutive_hot_buckets_into_one_alert() -> None:
    spike = [
        ev(9000 + i, seconds=i * 20, action="get_object", outcome="success") for i in range(300)
    ]  # 100 minutes: two buckets

    alerts = evaluate(rule(BASELINE), usual() + spike)

    assert len(alerts) == 1
    assert alerts[0].count == 300


def test_tel_05_report_from_hides_older_alerts_but_keeps_their_events_as_history() -> None:
    spike = [ev(9000 + i, seconds=i, action="get_object", outcome="success") for i in range(120)]
    events = usual() + spike

    assert len(evaluate(rule(BASELINE), events, report_from=T0)) == 1
    assert evaluate(rule(BASELINE), events, report_from=T0 + timedelta(hours=1)) == []


# conditions ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("condition", "action", "expected"),
    [
        ("login", "login", True),
        ("login", "logout", False),
        ("[login, sign_in]", "sign_in", True),
        ("{not: login}", "logout", True),
        ("{not: login}", "login", False),
        ("{not_in: [login, sign_in]}", "logout", True),
        ("{prefix: user_}", "user_create", True),
        ("{prefix: user_}", "admin_create", False),
        ("{contains: policy}", "attach_role_policy", True),
        ("{exists: true}", "login", True),
    ],
)
def test_tel_05_conditions(condition: str, action: str, expected: bool) -> None:
    text = f"""
id: T-C
name: c
severity: low
type: threshold
match: {{action: {condition}}}
threshold: 1
window: 1m
"""

    assert bool(evaluate(rule(text), [ev(1, action=action)])) is expected


def test_tel_05_an_unknown_value_never_matches_a_negative_condition() -> None:
    text = """
id: T-C
name: c
severity: low
type: threshold
match: {geo.country: {not: US}}
threshold: 1
window: 1m
"""

    assert evaluate(rule(text), [ev(1, country=None)]) == []  # we do not know: not "not US"
    assert len(evaluate(rule(text), [ev(2, country="NG")])) == 1


def test_tel_05_attribute_fields_and_booleans_match_as_text() -> None:
    text = """
id: T-A
name: a
severity: low
type: threshold
match: {attributes.mfa_authenticated: false}
threshold: 1
window: 1m
"""

    assert len(evaluate(rule(text), [ev(1, attributes={"mfa_authenticated": False})])) == 1
    assert evaluate(rule(text), [ev(2, attributes={"mfa_authenticated": True})]) == []
    assert evaluate(rule(text), [ev(3)]) == []
    assert value_of(ev(4, attributes={"n": 7}), "attributes.n") == "7"


@given(
    st.lists(
        st.tuples(
            st.integers(0, 3000),
            st.sampled_from(["login", "password_reset", "x"]),
            st.integers(0, 3),
        ),
        max_size=60,
    )
)
@settings(max_examples=60, deadline=None)
def test_tel_05_the_engine_never_raises_and_alerts_name_real_events(
    items: list[tuple[int, str, int]],
) -> None:
    events = [
        ev(i, s, action=a, outcome="success", actor_id=f"u{k}") for i, (s, a, k) in enumerate(items)
    ]
    ids = {e.id for e in events}

    for text in (BRUTE, SEQUENCE, TRAVEL, BASELINE):
        for alert in evaluate(rule(text), events):
            assert set(alert.event_ids) <= ids
            assert (
                alert.first_seen <= alert.fired_at <= alert.last_seen
                or alert.fired_at >= alert.first_seen
            )


def test_tel_05_the_result_does_not_depend_on_the_order_events_arrive_in() -> None:
    events = [ev(n, seconds=n * 20) for n in range(12)]

    forward = evaluate(rule(BRUTE), events)
    backward = evaluate(rule(BRUTE), list(reversed(events)))

    assert forward == backward
