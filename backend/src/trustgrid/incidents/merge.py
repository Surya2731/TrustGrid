"""One alert per thing that happened, however often detection looks (TEL-09). Pure code.

What an alert holds is worked out from the events, never by adding to what is stored, so the same
events give the same alerts whether they arrive together, in parts or in any order:

* findings and stored alerts of one rule and entity that are at most the merge gap apart are one
  *stretch* of activity, and one alert. An alert has every event the rule counts between its first
  and its last;
* an event belongs to the alert that had it already: an alert remembers the newest event it was
  given (by order of arrival), so of the events in its period it had exactly those up to that one;
* an alert that is *settled* (dismissed, or in a closed incident) is never changed again. Events of
  its stretch that it did not have are new, whenever they happened: they become a new alert that
  names it. A decision covers what was known when it was made and cannot hide anything else;
* two alerts that turn out to be one stretch, because logs came late, become one, unless people are
  working on them as different cases.

When a run reads less than the whole of an alert, the events it did not have are added to it.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from trustgrid.detect.engine import EVIDENCE_EVENTS, Alert, DetectEvent
from trustgrid.detect.rule import AnyRule, BaselineRule, ThresholdRule, lookback_of

Key = tuple[str, str, bool]  # rule, entity, and whether the events are generated ones


@dataclass(frozen=True)
class Known:
    """A stored alert."""

    id: str
    key: Key
    first_seen: datetime
    last_seen: datetime
    fired_at: datetime
    count: int
    event_ids: tuple[str, ...]
    occurrences: int = 1
    newest: int | None = None  # arrival number of the newest event it was given
    status: str = "open"
    settled_at: datetime | None = None
    incident_id: str | None = None
    onset_at: datetime | None = None

    def has(self, ts: datetime, arrival: int) -> bool:
        return self.first_seen <= ts <= self.last_seen and (
            self.newest is None or arrival <= self.newest
        )


@dataclass(frozen=True)
class Look:
    """What a run read: the events of a period, up to the newest that had arrived."""

    since: datetime  # activity from here on is asked about
    start: datetime  # events are read from here on: rules need some history
    until: datetime
    newest: int
    gap: timedelta


@dataclass(frozen=True)
class Change:
    """An alert as it should be stored."""

    id: str
    key: Key
    new: bool
    first_seen: datetime
    last_seen: datetime
    fired_at: datetime
    count: int
    event_ids: tuple[str, ...]
    occurrences: int
    events: tuple[DetectEvent, ...]  # all of its events; if not `whole`, those being added
    whole: bool
    finding: Alert | None  # what the rule says about it
    absorbed: tuple[str, ...] = ()  # stored alerts that are part of this one from now on
    after: str | None = None  # the settled alert whose activity this is
    onset_at: datetime | None = None  # the first moment that was not normal, if the rule says


@dataclass
class _Stretch:
    first: datetime
    last: datetime
    known: list[Known] = field(default_factory=list)
    findings: list[Alert] = field(default_factory=list)


def _goes_on(rule: AnyRule, last: datetime, finding: Alert) -> bool:
    """Whether the engine would have counted the finding to the episode that ended at `last`. It
    matters only when the run read too little to see that itself."""
    if finding.first_seen <= last:
        return True
    if isinstance(rule, BaselineRule):
        size = rule.bucket_span.total_seconds()
        return finding.first_seen.timestamp() // size - last.timestamp() // size <= 1
    return finding.fired_at - last <= rule.window_span  # its history is not part of an episode


def _stretches(
    rule: AnyRule,
    known: Iterable[Known],
    findings: Iterable[Alert],
    times: Sequence[datetime],
    gap: timedelta,
) -> list[_Stretch]:
    pieces = [_Stretch(f.first_seen, f.last_seen, findings=[f]) for f in findings]
    for alert in known:
        last = alert.last_seen
        if isinstance(rule, ThresholdRule):  # an open episode takes every event within its window
            for n in range(bisect_right(times, last), len(times)):
                if times[n] > last + rule.window_span:
                    break
                last = times[n]
        pieces.append(_Stretch(alert.first_seen, last, known=[alert]))
    pieces.sort(key=lambda p: (p.first, p.last))
    found: list[_Stretch] = []
    for piece in pieces:
        before = found[-1] if found else None
        if before is not None and (
            piece.first - before.last <= gap
            or any(
                _goes_on(rule, k.last_seen, f)
                for k in before.known
                if k.last_seen == before.last
                for f in piece.findings
            )
        ):
            before.last = max(before.last, piece.last)
            before.known += piece.known
            before.findings += piece.findings
        else:
            found.append(piece)
    return found


def _age(alert: Known) -> tuple[int, datetime, str]:
    return (-1 if alert.newest is None else alert.newest), alert.first_seen, alert.id


def _together(alive: Sequence[Known]) -> list[list[Known]]:
    """Which of these alerts become one: all of them, but never across two incidents, and never
    when a person judged them differently."""
    groups: list[list[Known]] = []
    for alert in sorted(alive, key=lambda k: (k.incident_id is None, k.first_seen, k.id)):
        for group in groups:
            if alert.status == group[0].status and alert.incident_id in (
                None,
                group[0].incident_id,
            ):
                group.append(alert)
                break
        else:
            groups.append([alert])
    return groups


def _fired(
    mine: Sequence[DetectEvent], findings: Iterable[Alert], taken: Sequence[DetectEvent]
) -> datetime | None:
    """When the rule first fired on these events. For an episode that another alert has a part of,
    the rule had fired already: the first event that alert did not have counts."""
    moments = []
    for f in findings:
        inside = [e.ts for e in mine if f.first_seen <= e.ts <= f.last_seen]
        if not inside:
            continue
        shared = any(f.first_seen <= e.ts <= f.last_seen for e in taken)
        moments.append(inside[0] if shared else f.fired_at)
    return min(moments, default=None)


def _first_ids(
    known: Sequence[Known], events: Sequence[DetectEvent], look: Look, when: dict[str, datetime]
) -> tuple[str, ...]:
    """The first events by time. Those this run did not read keep the order they are stored in,
    before or after everything it did read."""
    order: dict[str, tuple[datetime, int, str]] = {}
    for alert in known:
        away = alert.first_seen if alert.first_seen < look.start else alert.last_seen
        for n, event_id in enumerate(alert.event_ids):
            ts = when.get(event_id)
            order[event_id] = (away, n, "") if ts is None else (ts, EVIDENCE_EVENTS, event_id)
    order.update((e.id, (e.ts, EVIDENCE_EVENTS, e.id)) for e in events)
    return tuple(sorted(order, key=lambda i: order[i])[:EVIDENCE_EVENTS])


def merge_one(
    key: Key,
    rule: AnyRule,
    known: Sequence[Known],
    findings: Sequence[Alert],
    events: Sequence[DetectEvent],
    arrival: Callable[[str], int],
    look: Look,
    new_id: Callable[[], str],
) -> list[Change]:
    """The alerts of one rule and entity that are new or changed. `events` are all those the rule
    counts for the entity in the period read, oldest first."""
    changes = []
    when = {e.id: e.ts for e in events}
    times = [e.ts for e in events]
    for stretch in _stretches(rule, known, findings, times, look.gap):
        if stretch.last < look.since:
            continue
        by_age = sorted(stretch.known, key=_age)
        settled = [k for k in by_age if k.settled_at is not None]
        groups = _together([k for k in by_age if k.settled_at is None])
        owned: dict[str, list[DetectEvent]] = defaultdict(list)
        loose: list[DetectEvent] = []  # events no alert has yet
        for event in events[bisect_left(times, stretch.first) : bisect_right(times, stretch.last)]:
            number = arrival(event.id)
            owner = next((k for k in by_age if k.has(event.ts, number)), None)
            (loose if owner is None else owned[owner.id]).append(event)
        if not groups:
            if not any(_unknown(e, arrival(e.id), settled) for e in loose):
                continue  # what a person settled, seen again
            groups = [[]]
        target = max(groups, key=lambda g: max((_age(k) for k in g), default=(0, look.since, "")))
        for group in groups:
            extra = loose if group is target else []
            had = [e for k in group for e in owned[k.id]]
            taken = [e for k in by_age if k not in group for e in owned[k.id]]
            change = _change(key, rule, group, had, extra, taken, stretch, look, when, new_id)
            if change is not None:
                after = settled[-1].id if settled else None
                changes.append(replace(change, after=after))
    return changes


def _unknown(event: DetectEvent, number: int, settled: Sequence[Known]) -> bool:
    return all(
        event.ts > k.settled_at if k.newest is None and k.settled_at else number > (k.newest or 0)
        for k in settled
    )


def _change(
    key: Key,
    rule: AnyRule,
    group: Sequence[Known],
    had: Sequence[DetectEvent],
    extra: Sequence[DetectEvent],
    taken: Sequence[DetectEvent],
    stretch: _Stretch,
    look: Look,
    when: dict[str, datetime],
    new_id: Callable[[], str],
) -> Change | None:
    """What one alert (the first of the group, or a new one) should hold now."""
    mine = sorted([*had, *extra], key=lambda e: (e.ts, e.id))
    whole = all(
        k.first_seen - lookback_of(rule) >= look.start
        and k.last_seen <= look.until
        and (k.newest or 0) <= look.newest
        for k in group
    )
    if not mine or (group and not extra and len(group) == 1 and not whole):
        return None
    parts = [f for f in stretch.findings if any(f.first_seen <= e.ts <= f.last_seen for e in mine)]
    said = max(parts, key=lambda f: (f.count, -f.first_seen.timestamp()), default=None)
    fired = _fired(mine, parts, taken)
    before = group[0] if group else None
    onsets = [f.onset_at for f in parts]
    if not whole or not onsets:
        onsets += [k.onset_at for k in group if k.onset_at is not None]
    if whole:
        first, last, count = mine[0].ts, mine[-1].ts, len(mine)
        ids = tuple(e.id for e in mine[:EVIDENCE_EVENTS])
        times = len(parts) or (before.occurrences if before else 1)
        fired = fired or (before.fired_at if before else first)
    else:
        first = min([k.first_seen for k in group] + [e.ts for e in extra])
        ended = max(k.last_seen for k in group)
        last = max([ended] + [e.ts for e in extra])
        count = sum(k.count for k in group) + len(extra)
        ids = _first_ids(group, extra, look, when)
        times = sum(k.occurrences for k in group) + sum(
            1 for f in parts if not _goes_on(rule, ended, f)
        )
        fired = min([k.fired_at for k in group] + ([fired] if fired else []))
    # The finding may be shared with another alert, so not before this one's own first event.
    onset = min(max(min(onsets), first), fired) if onsets else None
    if before is not None and len(group) == 1:
        same = (before.first_seen, before.last_seen, before.fired_at, before.count, before.onset_at)
        if same == (first, last, fired, count, onset) and (
            before.occurrences,
            before.event_ids,
        ) == (
            times,
            ids,
        ):
            return None
    return Change(
        id=before.id if before else new_id(),
        key=key,
        new=before is None,
        first_seen=first,
        last_seen=last,
        fired_at=fired,
        count=count,
        event_ids=ids,
        occurrences=times,
        events=tuple(mine if whole else extra),
        whole=whole,
        finding=said,
        absorbed=tuple(k.id for k in group[1:]),
        onset_at=onset,
    )
