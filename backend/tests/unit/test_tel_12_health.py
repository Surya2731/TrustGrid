"""TEL-12: is each log source still sending?"""

from datetime import UTC, datetime, timedelta

import pytest

from trustgrid.collect.health import SourceFacts, SourceStatus, assess
from trustgrid.schemas.collector import RunStatus

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)


def daily(last_event: datetime, days: int = 7) -> tuple:  # type: ignore[type-arg]
    return tuple((last_event - timedelta(days=n)).date() for n in range(days))


def seen(hours_ago: float, days: int = 7, **more: object) -> SourceFacts:
    last = NOW - timedelta(hours=hours_ago)
    return SourceFacts(last_event_at=last, days=daily(last, days), **more)  # type: ignore[arg-type]


def test_tel_12_t01_a_busy_source_that_goes_quiet_for_a_day_is_silent() -> None:
    found = assess(seen(24), NOW)
    assert (found.status, found.needs_attention) == (SourceStatus.SILENT, True)
    assert "24 hours" in found.reason
    assert assess(seen(23.9), NOW).status is SourceStatus.OK
    assert "3 days" in assess(seen(72), NOW).reason


def test_tel_12_t01_a_source_with_little_history_is_unknown_not_silent_and_not_ok() -> None:
    found = assess(seen(30, days=2), NOW)
    assert (found.status, found.needs_attention) == (SourceStatus.UNKNOWN, False)
    assert assess(seen(30, days=4), NOW).status is SourceStatus.UNKNOWN
    assert assess(seen(30, days=5), NOW).status is SourceStatus.SILENT


def test_tel_12_t01_a_pack_can_expect_longer_silences() -> None:
    assert assess(seen(30), NOW, silent_after_hours=48).status is SourceStatus.OK


def test_tel_12_t02_events_that_arrive_late_are_a_warning() -> None:
    found = assess(seen(5, lag_minutes=300), NOW)
    assert (found.status, found.needs_attention) == (SourceStatus.LAGGING, True)
    assert "5 hours" in found.reason
    assert assess(seen(5, lag_minutes=240), NOW).status is SourceStatus.OK
    assert assess(seen(5, lag_minutes=300), NOW, max_lag_minutes=600).status is SourceStatus.OK


def test_tel_12_t03_a_source_in_its_normal_flow_is_ok() -> None:
    found = assess(seen(0.5, lag_minutes=3), NOW)
    assert (found.status, found.needs_attention) == (SourceStatus.OK, False)
    assert found.reason == "Last event 30 minutes ago"


@pytest.mark.parametrize(
    ("facts", "status", "words"),
    [
        (
            SourceFacts(None, collected=True, failures=1, last_error="The vendor refused"),
            SourceStatus.FAILING,
            "Failed once: The vendor refused",
        ),
        (seen(1, collected=True, failures=4), SourceStatus.FAILING, "4 times in a row"),
        (
            SourceFacts(None, collected=True, failures=2, last_status=RunStatus.BLOCKED),
            SourceStatus.BLOCKED,
            "Outbound calls",
        ),
        (
            seen(99, collected=True, enabled=False, failures=3),
            SourceStatus.PAUSED,
            "Paused",
        ),
        (SourceFacts(None, collected=True), SourceStatus.WAITING, "Nothing has arrived"),
    ],
)
def test_tel_12_what_the_collector_says_comes_first(
    facts: SourceFacts, status: SourceStatus, words: str
) -> None:
    found = assess(facts, NOW)
    assert found.status is status
    assert words in found.reason
