"""RSP-05: time to detect and time to contain. Pure logic."""

from datetime import UTC, datetime, timedelta

from hypothesis import given
from hypothesis import strategies as st

from trustgrid.incidents.metrics import Times, speed, week_start, weekly

DAY = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)  # a Friday


def minutes(n: float) -> timedelta:
    return timedelta(minutes=n)


def incident(when: datetime, detect: float, contain: float | None) -> Times:
    alert = when + minutes(detect)
    return Times(when, alert, None if contain is None else alert + minutes(contain))


def test_rsp_05_t01_mttd() -> None:
    assert speed([Times(DAY, DAY + minutes(4))]).mttd_minutes == 4


def test_rsp_05_t02_mttr() -> None:
    found = speed([Times(DAY, DAY + minutes(4), DAY + minutes(30))])
    assert (found.mttr_minutes, found.contained) == (26, 1)


def test_rsp_05_t03_weekly_trend() -> None:
    incidents = [
        incident(DAY - timedelta(weeks=week), 10 * (week + 1) + extra, 60 * (week + 1))
        for week in range(4)
        for extra in (0, 2)
    ]
    weeks = weekly(incidents, DAY, 4)
    assert [w.start for w in weeks] == [datetime(2026, 11, 30, tzinfo=UTC) + timedelta(weeks=n)
                                        for n in range(4)]  # fmt: skip
    assert [w.speed.mttd_minutes for w in weeks] == [41, 31, 21, 11]
    assert [w.speed.mttr_minutes for w in weeks] == [240, 180, 120, 60]
    assert [w.speed.incidents for w in weeks] == [2, 2, 2, 2]


def test_rsp_05_no_data_is_none_and_never_zero() -> None:
    nothing = speed([])
    assert (nothing.incidents, nothing.mttd_minutes, nothing.mttr_minutes) == (0, None, None)
    open_one = speed([incident(DAY, 0, None)])
    assert (open_one.mttd_minutes, open_one.mttr_minutes, open_one.contained) == (0, None, 0)
    weeks = weekly([], DAY, 3)
    assert [(w.speed.incidents, w.speed.mttd_minutes) for w in weeks] == [(0, None)] * 3


def test_rsp_05_one_never_contained_does_not_drag_the_average() -> None:
    found = speed([incident(DAY, 2, 30), incident(DAY, 4, None)])
    assert (found.mttd_minutes, found.mttr_minutes, found.contained) == (3, 30, 1)


def test_rsp_05_a_week_starts_on_monday_utc_and_older_incidents_are_left_out() -> None:
    monday = datetime(2026, 12, 21, tzinfo=UTC)
    assert week_start(monday) == week_start(monday + timedelta(days=6, hours=23)) == monday
    weeks = weekly([incident(monday - minutes(1), 0, 5), incident(monday, 0, 7)], DAY, 1)
    assert [(w.start, w.speed.incidents, w.speed.mttr_minutes) for w in weeks] == [(monday, 1, 7)]


@given(st.lists(st.tuples(st.floats(0, 1e5), st.none() | st.floats(0, 1e5)), max_size=20))
def test_rsp_05_an_average_lies_between_its_extremes(
    spans: list[tuple[float, float | None]],
) -> None:
    found = speed([incident(DAY, d, c) for d, c in spans])
    assert (found.mttd_minutes is None) == (not spans)
    if found.mttd_minutes is not None:
        assert min(d for d, _ in spans) - 0.1 <= found.mttd_minutes
        assert found.mttd_minutes <= max(d for d, _ in spans) + 0.1
