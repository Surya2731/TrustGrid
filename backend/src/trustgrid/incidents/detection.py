"""A detection run: rules over events, alerts stored, alerts joined into incidents (TEL-04, TEL-09).

One organization at a time, and safe to repeat: merge.py decides what is new, and incidents are
only looked at when an alert is new or has changed.

A run has two halves. *Find* reads the events, runs the rules and loads the identities: seconds on
a large estate, so it holds no lock and leaves no transaction open, and people can sign in and
import meanwhile. *Store* takes the write lock for the moment it needs, reads the alerts again and
saves. If a purge took an event in between, it finds again first, now under the lock, so no alert
is ever stored about an event that is gone. When nothing would change there is no second half.
"""

import hashlib
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.db.incident_repository import IncidentRepository, StoredAlert, reference
from trustgrid.db.models import AlertRecord, IncidentRecord
from trustgrid.db.repositories import EventRepository
from trustgrid.db.tenancy import current_organization, scope_session
from trustgrid.detect.engine import Alert, DetectEvent, Timeline, evaluate
from trustgrid.detect.needs import EventsRead, needs_of
from trustgrid.detect.reference import reference_lists
from trustgrid.detect.rule import AnyRule, ThresholdRule, lookback_of
from trustgrid.detect.service import views
from trustgrid.detect.store import RuleStore
from trustgrid.identity.privilege import privileged_bases
from trustgrid.incidents.cases import (
    join_incidents,
    moment_after,
    open_incidents,
    reopen_if_it_goes_on,
)
from trustgrid.incidents.correlate import Item, correlate, opens_incident
from trustgrid.incidents.describe import facts, message, name_of
from trustgrid.incidents.exfil import find_chain
from trustgrid.incidents.hook import tell_response
from trustgrid.incidents.merge import Change, Key, Known, Look, merge_one
from trustgrid.incidents.people import Directory, Keys
from trustgrid.incidents.priority import score, severity_of, total
from trustgrid.incidents.privacy import PEOPLE, rests_on_people
from trustgrid.ingest.normalize import FUTURE_TOLERANCE

Rules = Sequence[tuple[AnyRule, str]]
log = get_logger("trustgrid.detect")
NEWEST = "_newest"  # in an alert's evidence, not shown: the id of the event it was given last


@dataclass(frozen=True)
class RunCounts:
    scanned: int = 0
    truncated: bool = False
    new_alerts: int = 0
    updated_alerts: int = 0
    new_incidents: int = 0
    updated_incidents: int = 0

    def __add__(self, other: "RunCounts") -> "RunCounts":
        return RunCounts(
            self.scanned + other.scanned,
            self.truncated or other.truncated,
            self.new_alerts + other.new_alerts,
            self.updated_alerts + other.updated_alerts,
            self.new_incidents + other.new_incidents,
            self.updated_incidents + other.updated_incidents,
        )


def rules_in_force(session: Session, store: RuleStore) -> Rules:
    entries, _ = store.current()
    return [(v.state.rule, v.entry.version) for v in views(session, entries) if v.state.enabled]


@contextmanager
def scoped(session: Session, organization_id: str) -> Iterator[None]:
    before = current_organization(session)
    scope_session(session, organization_id)
    try:
        yield
    finally:
        scope_session(session, before)


def short(entity: str) -> str:
    """A rule may group on an attribute of any length; at most 255 characters are stored. A long
    one ends in a hash of the whole, so two of them are never taken for each other."""
    if len(entity) <= 255:
        return entity
    return f"{entity[:190]}~{hashlib.sha256(entity.encode()).hexdigest()}"


def fingerprint(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


class _Events:
    """The events of a run: by order of arrival, and by what each rule counts them for."""

    def __init__(
        self, events: list[DetectEvent], arrivals: Mapping[str, tuple[int, bool]], rules: Rules
    ) -> None:
        self.all = events
        self._arrivals = arrivals
        self.rules = {rule.id: (rule, version) for rule, version in rules}
        self._of: dict[Key, list[DetectEvent]] = {}

    def generated(self, event: DetectEvent) -> bool:
        return self._arrivals[event.id][1]

    def arrival(self, event_id: str) -> int:
        return self._arrivals[event_id][0]

    def load(
        self,
        keys: Iterable[Key],
        findings: Mapping[Key, Sequence[Alert]],
        run: Callable[[AnyRule, bool], list[Alert]],
    ) -> None:
        """Pick out the events that count for these. They are those of the findings; but when only
        the end of a long episode was read, a threshold is not reached again and there is none.
        With a threshold of 0 the engine names every event it would count."""
        wanted: dict[tuple[str, bool], set[Key]] = defaultdict(set)
        counted: dict[Key, set[str]] = {}
        for key in keys:
            if key not in self._of:
                counted[key] = {i for f in findings.get(key, ()) for i in f.all_event_ids}
                wanted[key[0], key[2]].add(key)
        for (rule_id, generated), mine in wanted.items():
            rule = self.rules[rule_id][0]
            if isinstance(rule, ThresholdRule):
                for alert in run(rule.model_copy(update={"threshold": 0}), generated):
                    key = (rule_id, short(alert.entity), generated)
                    if key in mine:
                        counted[key].update(alert.all_event_ids)
        by_id = {event.id: n for n, event in enumerate(self.all)} if counted else {}
        for key, ids in counted.items():
            self._of[key] = [self.all[n] for n in sorted(by_id[i] for i in ids)]

    def of(self, key: Key) -> list[DetectEvent]:
        return self._of[key]


@dataclass
class Found:
    """What the first half of a run leaves for the second."""

    look: Look
    events: _Events
    read: EventsRead
    findings: dict[Key, list[Alert]]
    changed: set[Key] = field(default_factory=set)
    used: set[str] = field(default_factory=set)  # the events the changes can rest on
    directory: Directory | None = None
    keys: Keys | None = None

    @property
    def truncated(self) -> bool:
        """A rule missed something it needed, or not all of the period was read."""
        return self.read.period_cut or bool(self.read.cut)

    def look_of(self, rule_id: str) -> Look:
        """What was read for this rule: when not everything was, that differs."""
        start = self.read.starts.get(rule_id)
        return self.look if start is None else replace(self.look, start=start)


class Detection:
    """`seen_at` says when TRUSTGRID noticed something that fired at a given moment. It is now,
    except in the demo, which plays earlier weeks."""

    def __init__(
        self,
        session: Session,
        settings: Settings,
        organization_id: str,
        now: datetime,
        *,
        seen_at: Callable[[datetime], datetime] | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._organization_id = organization_id
        self._now = now
        self._seen_at = seen_at or (lambda _fired: now)
        self._repository = IncidentRepository(session)
        self._gap = timedelta(minutes=settings.alert_merge_minutes)

    def run(self, rules: Rules, since: datetime) -> RunCounts:
        """Both halves in the session's own transaction, for a caller that has the database to
        itself, as the demo loader does. `detect_and_store` is for everybody else."""
        counts = RunCounts()
        for start, end in self.slices(since):
            found = self.find(rules, start, end)
            counts += self.store(found) if found.changed else RunCounts()
            counts += _read(found, start == since)
        return counts

    # Find ---------------------------------------------------------------------------------------
    def slices(self, since: datetime) -> list[tuple[datetime, datetime]]:
        """The period in parts small enough to read whole: at most half of `detect_max_events`,
        so that there is room for the history before them. Usually it is one part."""
        end = self._now + FUTURE_TOLERANCE  # clocks drift; ingest accepts that much
        step = max(1, self._settings.detect_max_events // 2)
        found = []
        with scoped(self._session, self._organization_id):
            start = since
            while (part := self._repository.time_of_event(start, end, step)) is not None:
                found.append((start, part))
                start = part
        return [*found, (start, end)]

    def find(self, rules: Rules, since: datetime, until: datetime) -> Found:
        """What the rules say about the events of the period, and which alerts that changes."""
        with scoped(self._session, self._organization_id):
            newest = self._repository.newest_event(self._organization_id)
            read = EventRepository(self._session).for_rules(
                since,
                until,
                self._settings.detect_max_events,
                needs_of(rule for rule, _ in rules),
                whole_period=True,
            )
            rows = [event for _, event in read.rows]
            events = _Events(rows, read.arrivals, rules)
            lists = reference_lists(self._session, self._settings, self._organization_id, self._now)
            parts = {
                generated: Timeline(
                    (e for e in rows if events.generated(e) == generated),
                    first=read.first_times(self._organization_id, generated),
                )
                for generated in (False, True)
            }

            def run(rule: AnyRule, generated: bool) -> list[Alert]:
                return evaluate(rule, parts[generated], lists=lists, start=read.starts.get(rule.id))

            look = Look(
                since=since,
                start=since - max((lookback_of(rule) for rule, _ in rules), default=timedelta()),
                until=until,
                newest=newest[0] if newest else 0,
                gap=self._gap,
            )
            found = Found(look, events, read, defaultdict(list))
            for generated, part in parts.items():
                for rule, _ in rules if len(part) else ():
                    for alert in run(rule, generated):
                        entity = short(alert.entity)
                        found.findings[rule.id, entity, generated].append(
                            replace(alert, entity=entity)
                        )
            changes, _ = self._changes(found, None, run)
            found.changed = {c.key for c in changes}
            if changes:
                # `store` works the changes out again, from any event of these.
                found.used = {e.id for key in found.changed for e in events.of(key)}
                found.directory = Directory.load(self._session, self._settings)
                found.keys = Keys(found.directory, rows)
            return found

    def _changes(
        self,
        found: Found,
        only: Collection[Key] | None,
        run: Callable[[AnyRule, bool], list[Alert]] | None = None,
    ) -> tuple[list[Change], dict[str, StoredAlert]]:
        """The alerts to store, oldest first, and the stored ones they were compared with."""
        look = found.look
        margin = max([look.gap] + [lookback_of(rule) for rule, _ in found.events.rules.values()])
        stored: dict[str, StoredAlert] = {}
        known: dict[Key, list[Known]] = defaultdict(list)
        for row in self._repository.stored_alerts(
            self._organization_id,
            look.since - margin,
            look.until + look.gap,
            None if only is None else {key[1] for key in only},
        ):
            key = (row.alert.rule_id, row.alert.entity, row.alert.synthetic)
            if key[0] in found.events.rules and (only is None or key in only):
                stored[row.alert.id] = row
        newest = self._repository.arrival_numbers(
            {n for row in stored.values() if (n := row.alert.evidence.get(NEWEST))}
        )
        for row in stored.values():
            a = row.alert
            known[a.rule_id, a.entity, a.synthetic].append(
                Known(
                    id=a.id,
                    key=(a.rule_id, a.entity, a.synthetic),
                    first_seen=a.first_seen,
                    last_seen=a.last_seen,
                    fired_at=a.fired_at,
                    count=a.event_count,
                    event_ids=tuple(a.event_ids),
                    occurrences=a.occurrences,
                    newest=newest.get(a.evidence.get(NEWEST, "")),
                    status=a.status,
                    settled_at=row.settled_at,
                    incident_id=a.incident_id,
                    onset_at=a.onset_at,
                )
            )
        wanted = {*found.findings, *known} if only is None else set(only)
        if run is not None:  # the second half has them already
            found.events.load(wanted, found.findings, run)
        changes = [
            change
            for key in wanted
            for change in merge_one(
                key,
                found.events.rules[key[0]][0],
                known[key],
                found.findings.get(key, ()),
                found.events.of(key),
                found.events.arrival,
                found.look_of(key[0]),
                lambda: str(uuid4()),
            )
        ]
        return sorted(changes, key=lambda c: (c.first_seen, c.key)), stored

    # Store --------------------------------------------------------------------------------------
    def hold(self) -> None:
        self._repository.hold(self._organization_id)

    def still_true(self, found: Found) -> bool:
        """Whether every event the changes rest on is still there. Ask it with the lock held."""
        return self._repository.stored_events(found.used) == len(found.used)

    def store(self, found: Found) -> RunCounts:
        """Save the changes. The caller holds the lock, has asked `still_true`, and commits."""
        with scoped(self._session, self._organization_id):
            self.hold()
            changes, stored = self._changes(found, found.changed)  # an alert may have moved on
            if not changes:
                return RunCounts()
            # The open incidents of the alerts that grew (a closed one is never changed), and
            # whether a person named them: judged before the alerts change under them.
            before = [stored[i].alert for c in changes for i in (c.id, *c.absorbed) if i in stored]
            grown = {a.incident_id for a in before if a.incident_id is not None}
            named = self._repository.named_by_people(grown)
            self._save(found, changes, stored)
            opened, joined, chained = self._correlate(changes, grown, named)
            return RunCounts(
                new_alerts=sum(1 for c in changes if c.new) + chained,
                updated_alerts=sum(1 for c in changes if not c.new),
                new_incidents=opened,
                updated_incidents=joined,
            )

    def _save(self, found: Found, changes: list[Change], stored: dict[str, StoredAlert]) -> None:
        directory, keys = found.directory, found.keys
        if directory is None or keys is None:
            raise RuntimeError("nothing was found to change")
        about = {c.id: _identity(directory, c.events) for c in changes}
        for change in changes:
            if not change.whole and about[change.id] != stored[change.id].alert.identity_id:
                about[change.id] = None  # several people by now
        there = self._repository.stored_identities({i for i in about.values() if i})
        known = {i: directory.rows[i] for i in there if i in directory.rows}
        privileged = privileged_bases(self._session, self._settings, known, self._now)
        rows = []
        grown: dict[str, dict[str, Any]] = {}
        for change in changes:
            rule, version = found.events.rules[change.key[0]]
            row = stored.get(change.id)
            old = None if row is None else row.alert
            parts = [stored[i].alert for i in change.absorbed]
            if old is not None and not change.whole:
                parts.append(old)  # what it said still holds: this run read only the rest
            evidence = facts(
                {} if change.finding is None else change.finding.evidence,
                change.events,
                {} if old is None or change.whole else old.evidence,
            )
            evidence["who"] = (
                name_of(rule, change.key[1], change.events)[:255]
                if old is None or change.whole
                else old.evidence.get("who", change.key[1])
            )
            if change.after is not None:
                evidence["relates_to"] = _settled(stored[change.after])
            newest = max(change.events, key=lambda e: found.events.arrival(e.id), default=None)
            if newest is not None:
                evidence[NEWEST] = newest.id
            if rests_on_people((e.action for e in change.events), (p.evidence for p in parts)):
                evidence[PEOPLE] = True
            surfaces = sorted(
                {e.surface for e in change.events}.union(*(p.surfaces for p in parts))
            )
            sources = sorted(
                {e.source_id for e in change.events}.union(*(p.sources for p in parts))
            )
            identity_id = about[change.id] if about[change.id] in known else None
            severity = severity_of(rule.severity.value) if old is None else old.severity
            reasons = score(
                severity,
                privileged=None if identity_id is None else privileged.get(identity_id),
                known_account=identity_id is not None,
                actions=evidence.get("actions", ()),
                count=change.count,
                surfaces=surfaces,
            )
            noticed = self._seen_at(change.fired_at)
            values: dict[str, Any] = {
                "surfaces": surfaces,
                "sources": sources,
                "correlation_keys": sorted(
                    keys.of(change.events).union(*(p.correlation_keys for p in parts))
                ),
                "first_seen": change.first_seen,
                "last_seen": change.last_seen,
                "fired_at": change.fired_at,
                "onset_at": change.onset_at,
                "event_count": change.count,
                "occurrences": change.occurrences,
                "event_ids": list(change.event_ids),
                "evidence": evidence,
                "message": message(
                    rule, evidence["who"], evidence, change.count, change.first_seen,
                    change.last_seen,
                ),
                "identity_id": identity_id,
                "priority": total(reasons),
                "priority_reasons": [r.stored() for r in reasons],
                "updated_at": noticed,
            }  # fmt: skip
            if old is not None:
                grown[change.id] = values
                continue
            rows.append(
                {
                    **values,
                    "id": change.id,
                    "organization_id": self._organization_id,
                    "fingerprint": fingerprint(
                        rule.id, change.key[1], change.event_ids[0], change.after or ""
                    ),
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "rule_version": version,
                    "severity": severity,
                    "technique": rule.technique,
                    "tactic": rule.tactic or None,
                    "entity": change.key[1],
                    "entity_key": change.key[1].lower()[:255],
                    "detected_at": noticed,
                    "status": "open",
                    "status_reason": None,
                    "status_at": None,
                    "incident_id": None,
                    "synthetic": change.key[2],
                }
            )
        self._repository.add_alerts(rows)
        self._repository.change_each(AlertRecord, self._organization_id, grown)
        self._repository.delete_alerts([i for c in changes for i in c.absorbed])

    def _correlate(
        self, changed: list[Change], updated: set[str], named: set[str]
    ) -> tuple[int, int, int]:
        """Join the alerts that are in no incident, and work out again the open incidents that
        changed: `updated` has those whose alerts grew, `named` those of them a person named.
        Returns how many were opened, how many changed, and in how many DR-029 was raised."""
        window = timedelta(minutes=self._settings.incident_window_minutes)
        nearby = self._repository.alerts_between(
            self._organization_id,
            min(e.first_seen for e in changed) - window,
            max(e.last_seen for e in changed) + window,
        )
        alerts = {a.id: a for a, _ in nearby}
        cases = {i.id: i for _, i in nearby if i is not None}
        groups = correlate(
            [
                Item(
                    id=a.id,
                    keys=frozenset(a.correlation_keys),
                    first_seen=a.first_seen,
                    last_seen=a.last_seen,
                    severity=a.severity,
                    surfaces=tuple(a.surfaces),
                    synthetic=a.synthetic,
                    incident_id=None if incident is None else incident.id,
                    incident_number=0 if incident is None else incident.number,
                )
                for a, incident in nearby
                if (incident is None and a.status != "dismissed")
                or (incident is not None and incident.status != "closed")
            ],
            window,
        )
        # The latest activity that is new to each incident, for those thought to be contained.
        recent: dict[str, datetime] = {}
        for change in changed:
            grown = None if change.new else alerts.get(change.id)
            mine = None if grown is None else grown.incident_id
            if grown is not None and mine is not None:
                moments = [e.ts for e in change.events]
                recent[mine] = max([*moments, recent.get(mine, grown.first_seen)])
        opening: list[tuple[list[AlertRecord], datetime]] = []
        joining: list[tuple[IncidentRecord, list[AlertRecord], datetime]] = []
        for group in groups:
            members = [alerts[item.id] for item in group.items]
            at = max(self._seen_at(a.fired_at) for a in members)
            if (joined := group.incident_id) is not None:
                joining.append((cases[joined], members, at))
                latest = max(a.last_seen for a in members)
                recent[joined] = max(latest, recent.get(joined, latest))
            elif opens_incident(group.items):
                opening.append((members, at))
        new = open_incidents(self._repository, self._organization_id, opening)
        others = {case.id for case, _, _ in joining} - updated
        named = named | self._repository.named_by_people(others)
        updated = updated | others
        join_incidents(self._repository, self._organization_id, joining)
        done = self._repository.recount(updated, named, noticed=self._seen_at, updated_at=self._now)
        # A new incident has its facts already; only DR-029 has to be added where it applies.
        fast = {i.id for i, (mine, _) in zip(new, opening, strict=True) if find_chain(mine)}
        chained = done.chained | self._repository.recount(fast, (), noticed=self._seen_at).chained
        for incident_id in sorted(updated & recent.keys() & cases.keys()):
            case = cases[incident_id]
            reopen_if_it_goes_on(
                self._repository, case, recent[incident_id], moment_after(case, self._now)
            )
        for incident_id in sorted({i.id for i in new} | done.worse):
            tell_response(self._session, incident_id, self._settings, self._now)
        return len(opening), len(updated), len(chained)


def _identity(directory: Directory, events: Sequence[DetectEvent]) -> str | None:
    """The identity the alert is about, when all its events are by one person we know."""
    found = {directory.who(*actor) for actor in {(e.actor_id, e.actor_name) for e in events}}
    if len({who.token for who in found}) != 1:
        return None
    return min((w.identity_id for w in found if w.identity_id is not None), default=None)


def _settled(row: StoredAlert) -> str:
    """Said in the message of an alert about what a decision did not cover."""
    if row.closed_number is not None:
        return f"{reference(row.closed_number)} was closed"
    return "an earlier alert was dismissed"


def _read(found: Found, first: bool) -> RunCounts:
    """What was read, without counting again the history that two slices share."""
    n = sum(1 for e in found.events.all if first or e.ts > found.look.since)
    return RunCounts(scanned=n, truncated=found.truncated)


def detect_and_store(
    sessions: Callable[[], Session],
    settings: Settings,
    organization_id: str,
    now: datetime,
    rules: Rules,
    since: datetime,
) -> RunCounts:
    """Look at everything from `since` to now, and store what is new, a slice at a time. Each half
    has a session of its own, and only the second one holds the lock."""

    def detection(session: Session) -> Detection:
        return Detection(session, settings, organization_id, now)

    if not rules:
        return RunCounts()
    with sessions() as session:
        slices = detection(session).slices(since)
    counts = RunCounts()
    for start, end in slices:
        with sessions() as session:
            found = detection(session).find(rules, start, end)
        counts += _read(found, start == since)
        if found.truncated:  # `rules` missed something; the others had all they need
            log.warning(
                "detection_truncated",
                organization_id=organization_id,
                limit=settings.detect_max_events,
                rules=list(found.read.cut),
            )
        if not found.changed:
            continue
        with bulk_write_lock, sessions() as session:
            run = detection(session)
            run.hold()
            if not run.still_true(found):
                found = run.find(rules, start, end)
            if found.changed:
                counts += run.store(found)
            session.commit()
    return counts
