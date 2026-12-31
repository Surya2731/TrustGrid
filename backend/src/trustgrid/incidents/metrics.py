"""How fast incidents are detected and contained (RSP-05). Pure code.

MTTD: from the first compromise of an incident to its first alert. An alert can begin with what
was still normal, such as the owner's own sign-in, which nobody could detect. The alert is taken
as the moment the rule's condition was met, not when the batch happened to run. MTTR: from that
first alert to contained.
An incident that was never contained says nothing about MTTR, and no data is None, never zero.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Times:
    compromised: datetime
    first_alert: datetime
    contained: datetime | None = None


@dataclass(frozen=True)
class Speed:
    incidents: int
    mttd_minutes: float | None
    mttr_minutes: float | None
    contained: int


@dataclass(frozen=True)
class Week:
    start: datetime
    speed: Speed


def _mean(spans: Sequence[timedelta]) -> float | None:
    if not spans:
        return None
    minutes = sum(max(s.total_seconds(), 0) for s in spans) / 60 / len(spans)
    return round(minutes, 1)


def speed(incidents: Iterable[Times]) -> Speed:
    found = list(incidents)
    contained = [i.contained - i.first_alert for i in found if i.contained is not None]
    return Speed(
        len(found),
        _mean([i.first_alert - i.compromised for i in found]),
        _mean(contained),
        len(contained),
    )


def week_start(moment: datetime) -> datetime:
    """Monday 00:00 UTC of that week."""
    day = moment.replace(hour=0, minute=0, second=0, microsecond=0)
    return day - timedelta(days=day.weekday())


def first_week(now: datetime, weeks: int) -> datetime:
    return week_start(now) - timedelta(weeks=weeks - 1)


def weekly(incidents: Iterable[Times], now: datetime, weeks: int) -> list[Week]:
    """The last `weeks` weeks, this one included, by the week of the first alert. Oldest first;
    a week with no incidents is there with none."""
    start = first_week(now, weeks)
    buckets: dict[datetime, list[Times]] = {start + timedelta(weeks=n): [] for n in range(weeks)}
    for incident in incidents:
        week = week_start(incident.first_alert)
        if week in buckets:
            buckets[week].append(incident)
    return [Week(week, speed(found)) for week, found in buckets.items()]
