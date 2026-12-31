"""Is each log source still telling us things? (TEL-12). Pure code, worked out on request.

A quiet source is not always a broken one, so silence is only called silence for a source that
used to send events most days. One with too little history is "unknown", not "ok".
"""

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from enum import StrEnum

from trustgrid.schemas.collector import RunStatus

BUSY_DAYS = 5  # events on at least this many of the
BUSY_WINDOW_DAYS = 7  # last days before it went quiet: a source that normally speaks daily
SILENT_AFTER_HOURS = 24
MAX_LAG_MINUTES = 240


class SourceStatus(StrEnum):
    OK = "ok"
    SILENT = "silent"
    LAGGING = "lagging"
    FAILING = "failing"
    BLOCKED = "blocked"
    PAUSED = "paused"
    WAITING = "waiting"  # connected, and nothing has arrived yet
    UNKNOWN = "unknown"


NEEDS_ATTENTION = frozenset(
    {SourceStatus.SILENT, SourceStatus.LAGGING, SourceStatus.FAILING, SourceStatus.BLOCKED}
)


@dataclass(frozen=True)
class SourceFacts:
    last_event_at: datetime | None
    days: tuple[date, ...] = ()  # recent days with events
    collected: bool = False  # a collector feeds it
    enabled: bool = True
    failures: int = 0
    last_status: RunStatus | None = None
    last_error: str | None = None
    lag_minutes: int | None = None


@dataclass(frozen=True)
class SourceHealth:
    status: SourceStatus
    reason: str

    @property
    def needs_attention(self) -> bool:
        return self.status in NEEDS_ATTENTION


def _span(delta: timedelta) -> str:
    hours = int(delta.total_seconds() // 3600)
    if hours < 1:
        minutes = int(delta.total_seconds() // 60)
        if minutes < 1:
            return "less than a minute"
        return f"{minutes} minute{'s' if minutes > 1 else ''}"
    if hours < 48:
        return f"{hours} hour{'s' if hours > 1 else ''}"
    return f"{hours // 24} days"


def assess(
    facts: SourceFacts,
    now: datetime,
    *,
    silent_after_hours: int = SILENT_AFTER_HOURS,
    max_lag_minutes: int = MAX_LAG_MINUTES,
) -> SourceHealth:
    if facts.collected and not facts.enabled:
        return SourceHealth(SourceStatus.PAUSED, "Paused: nothing is collected until it is resumed")
    if facts.last_status is RunStatus.BLOCKED:
        return SourceHealth(
            SourceStatus.BLOCKED, facts.last_error or "Outbound calls are switched off"
        )
    if facts.failures:
        times = "once" if facts.failures == 1 else f"{facts.failures} times in a row"
        return SourceHealth(
            SourceStatus.FAILING, f"Failed {times}: {facts.last_error or 'no reason recorded'}"
        )
    if facts.last_event_at is None:
        return SourceHealth(SourceStatus.WAITING, "Nothing has arrived yet")
    quiet = now - facts.last_event_at
    last_day = facts.last_event_at.date()
    first_day = last_day - timedelta(days=BUSY_WINDOW_DAYS - 1)
    busy = sum(1 for d in facts.days if first_day <= d <= last_day) >= BUSY_DAYS
    if quiet >= timedelta(hours=silent_after_hours):
        if busy:
            return SourceHealth(
                SourceStatus.SILENT, f"Usually sends events every day; none for {_span(quiet)}"
            )
        return SourceHealth(
            SourceStatus.UNKNOWN,
            f"Nothing for {_span(quiet)}, and too little history to say if that is normal",
        )
    if facts.lag_minutes is not None and facts.lag_minutes > max_lag_minutes:
        late = _span(timedelta(minutes=facts.lag_minutes))
        return SourceHealth(SourceStatus.LAGGING, f"Events arrive {late} after they happen")
    return SourceHealth(SourceStatus.OK, f"Last event {_span(quiet)} ago")
