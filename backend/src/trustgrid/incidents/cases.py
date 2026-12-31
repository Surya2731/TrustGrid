"""Working an incident (RSP-06): open it, move it, give it to someone, note and keep evidence.

Every change takes the organization's lock before it reads the state it judges, so two people
acting at the same moment are handled one after the other and the second is refused or applied on
top of the first, never mixed with it. The caller commits.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from trustgrid.auth.permissions import ROLE_PERMISSIONS, Permission
from trustgrid.core.errors import ConflictError, InvalidRequestError, NotFoundError
from trustgrid.db.incident_repository import (
    ActivityKind,
    AlertRow,
    IncidentRepository,
    IncidentRow,
    reference,
)
from trustgrid.db.models import (
    AlertRecord,
    IncidentActivityRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
)
from trustgrid.incidents.exfil import find_chain
from trustgrid.incidents.notes import without_secrets
from trustgrid.incidents.summary import facts_of
from trustgrid.incidents.workflow import check_move
from trustgrid.schemas.user import ORGANIZATION_ROLES

_MANAGERS = frozenset(
    role for role, may in ROLE_PERMISSIONS.items() if Permission.INCIDENTS_MANAGE in may
)
GIVEN_TO, NOBODY = "Given to ", "nobody"
_RENAMED, _RESOLVED = "Renamed to", "Resolution changed"
_MOST_CHANGES = 20  # named in one refusal
STAFF_ROLES = tuple(sorted(r.value for r in _MANAGERS - ORGANIZATION_ROLES))
OWN_ROLES = tuple(sorted(r.value for r in _MANAGERS & ORGANIZATION_ROLES))


@dataclass
class Change:
    """What an update did, for the audit log. Titles and texts are said to have changed but not
    copied: they may name people, and an audit entry can never be deleted."""

    organization_id: str
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)
    worse: set[str] = field(default_factory=set)  # incidents, for automatic response


@dataclass
class Triaged:
    """What became of each of many alerts, in the order they were asked for."""

    changed: dict[str, Change] = field(default_factory=dict)
    unchanged: dict[str, str] = field(default_factory=dict)  # and why, for people to read
    worse: set[str] = field(default_factory=set)


class IncidentChangedError(ConflictError):
    """Somebody was there first. `changes` are the entries that say so, each with the field it
    changed; how the people in them are named depends on the reader, so the route says that."""

    code = "incident_changed"

    def __init__(
        self, changes: Sequence[tuple[str, IncidentActivityRecord]], updated_at: datetime
    ) -> None:
        super().__init__(
            "This incident was changed after you opened it. Nothing was saved. "
            "Look at it again and decide then"
        )
        self.changes = changes
        self.updated_at = updated_at


def _field_of(entry: IncidentActivityRecord) -> str | None:
    """The field of an incident that this entry says was changed."""
    if entry.kind == "edited":
        for start, name in ((_RENAMED, "title"), (_RESOLVED, "resolution")):
            if entry.text.startswith(start):
                return name
    return {"status": "status", "assigned": "assignee_id"}.get(entry.kind)


def moment_after(incident: IncidentRecord, at: datetime) -> datetime:
    """That moment, or one just after the incident last changed. Who comes second may have read the
    clock first, and a change that seems older than what somebody saw would go unnoticed."""
    return max(at, incident.updated_at + timedelta(microseconds=1))


def _rules(alerts: Sequence[AlertRecord]) -> str:
    names = sorted({f"{a.rule_id} {a.rule_name}" for a in alerts})
    return ", ".join(names[:10]) + (f" and {len(names) - 10} more" if len(names) > 10 else "")


def open_incidents(
    repository: IncidentRepository,
    organization_id: str,
    groups: Sequence[tuple[Sequence[AlertRecord], datetime]],
    *,
    title: str | None = None,
    author: str | None = None,
) -> list[IncidentRecord]:
    """Store an incident over each group of alerts, opened at that moment. `hold` must have been
    called. No author: detection."""
    values = [
        {**facts_of(alerts), "status": "open", "opened_at": at, "updated_at": at,
         "created_by": author, **({"title": title} if title else {})}
        for alerts, at in groups
    ]  # fmt: skip
    incidents = repository.add(organization_id, values)
    repository.change_each(
        AlertRecord,
        organization_id,
        {
            a.id: {"incident_id": incident.id, "updated_at": at}
            for incident, (alerts, at) in zip(incidents, groups, strict=True)
            for a in alerts
        },
    )
    entries: list[tuple[IncidentRecord, ActivityKind, str, datetime, str | None]] = []
    for incident, (alerts, at) in zip(incidents, groups, strict=True):
        if author is not None:
            why = f"Opened by hand from {len(alerts)} alert{'' if len(alerts) == 1 else 's'}"
        elif len(alerts) == 1:
            why = f"Opened because one alert is {alerts[0].severity}"
        else:
            why = (
                f"Opened from {len(alerts)} alerts that share a person, device, address or session"
            )
        entries.append((incident, "created", f"{why}: {_rules(alerts)}", at, author))
    repository.log_each(entries)
    return incidents


def join_incidents(
    repository: IncidentRepository,
    organization_id: str,
    groups: Sequence[tuple[IncidentRecord, Sequence[AlertRecord], datetime]],
) -> None:
    """Put each group of alerts in its incident, at that moment."""
    repository.change_each(
        AlertRecord,
        organization_id,
        {
            a.id: {"incident_id": incident.id, "updated_at": at}
            for incident, alerts, at in groups
            for a in alerts
        },
    )
    entries: list[tuple[IncidentRecord, ActivityKind, str, datetime, str | None]] = []
    for incident, alerts, at in groups:
        many = "An alert" if len(alerts) == 1 else f"{len(alerts)} alerts"
        entries.append((incident, "alert", f"{many} joined: {_rules(alerts)}", at, None))
    repository.log_each(entries)


def reopen_if_it_goes_on(
    repository: IncidentRepository, incident: IncidentRecord, latest: datetime, at: datetime
) -> None:
    """Activity after an incident was contained shows that it was not: work on it goes on, and it
    counts as contained when somebody says so again."""
    if incident.status != "contained" or incident.contained_at is None:
        return
    if latest <= incident.contained_at:
        return
    contained = f"{incident.contained_at:%d %b %H:%M} UTC"
    repository.change(
        incident.id, {"status": "investigating", "contained_at": None, "updated_at": at}
    )
    text = f"Activity at {latest:%d %b %H:%M} UTC, after it was contained at {contained}"
    repository.log(incident, "status", text, at, None)


def _set(row: AlertRecord | IncidentRecord, values: dict[str, Any]) -> None:
    for name, value in values.items():
        setattr(row, name, value)


class CaseService:
    """`own_people_only`: for an organization's own administrator, who may give an incident to
    people of the organization and does not see who works for the platform.

    `alone`: nobody else can be writing, as while the demo is loaded in one transaction. Then
    no lock is taken, nothing is read twice, and changes go out with the ORM's next flush."""

    def __init__(
        self,
        session: Session,
        author: str | None,
        *,
        alone: bool = False,
        own_people_only: bool = False,
    ) -> None:
        self._repository = IncidentRepository(session)
        self._author = author
        self._alone = alone
        self._staff_roles = () if own_people_only else STAFF_ROLES
        self._read: dict[str, IncidentRecord] = {}  # used only when alone
        self._people: dict[str, list[tuple[str, str]]] = {}

    def get(self, incident_id: str) -> IncidentRow:
        found = self._repository.get(incident_id)
        if found is None:
            raise NotFoundError("Incident not found")
        return found

    def _incident(self, incident_id: str) -> IncidentRecord:
        found = self._repository.incident(incident_id)
        if found is None:
            raise NotFoundError("Incident not found")
        return found

    def _held(self, incident_id: str) -> IncidentRecord:
        """The incident as it is once nobody else can change it."""
        if self._alone:
            if incident_id not in self._read:
                self._read[incident_id] = self._incident(incident_id)
            return self._read[incident_id]  # the ORM keeps it equal to what is written
        self._repository.hold(self._incident(incident_id).organization_id)
        return self._incident(incident_id)

    def _change(self, incident: IncidentRecord, values: dict[str, Any]) -> None:
        if self._alone:
            _set(incident, values)
        else:
            self._repository.change(incident.id, values)

    def _change_alerts(self, alerts: Sequence[AlertRecord], values: dict[str, Any]) -> None:
        if self._alone:
            for alert in alerts:
                _set(alert, values)
        else:
            self._repository.change_alerts([a.id for a in alerts], values)

    # Alerts -------------------------------------------------------------------------------------
    def alert(self, alert_id: str) -> AlertRow:
        found = self._repository.alerts([alert_id])
        if not found:
            raise NotFoundError("Alert not found")
        return found[0]

    def triage(self, alert_id: str, status: str, reason: str | None, now: datetime) -> Change:
        """Acknowledge, dismiss or reopen an alert."""
        why = self._why(status, reason)
        self._repository.hold(self.alert(alert_id).alert.organization_id)
        alert = self.alert(alert_id).alert
        change = Change(alert.organization_id)
        if (alert.status, alert.status_reason) == (status, why):
            return change
        change.before = {"status": alert.status}
        change.after = {"status": status, "reason_given": why is not None}
        change.worse = self._judge([alert], status, why, now)
        return change

    def triage_many(
        self, alert_ids: Sequence[str], status: str, reason: str | None, now: datetime
    ) -> Triaged:
        """Acknowledge or dismiss many alerts, each as `triage` does. One that has the status
        already keeps the reason somebody gave: here nobody looked at it on its own."""
        why = self._why(status, reason)
        wanted = list(dict.fromkeys(alert_ids))
        mine = {row.alert.organization_id for row in self._repository.alerts(wanted)}
        for organization_id in sorted(mine):  # always in this order, so two cannot block each other
            self._repository.hold(organization_id)
        alerts = {row.alert.id: row.alert for row in self._repository.alerts(wanted)}
        out, moving = Triaged(), []
        for alert_id in wanted:
            alert = alerts.get(alert_id)
            if alert is None:
                out.unchanged[alert_id] = "No such alert was found"
            elif alert.status == status:
                out.unchanged[alert_id] = f"This alert is {status} already"
            else:
                moving.append(alert)
                out.changed[alert_id] = Change(
                    alert.organization_id,
                    before={"status": alert.status},
                    after={"status": status, "reason_given": why is not None},
                )
        if moving:
            out.worse = self._judge(moving, status, why, now)
        return out

    @staticmethod
    def _why(status: str, reason: str | None) -> str | None:
        why = (reason or "").strip() or None
        if why is not None:
            return without_secrets(why, "The reason")
        if status == "dismissed":
            raise InvalidRequestError("Say why the alert is dismissed")
        return None

    def _judge(
        self, alerts: Sequence[AlertRecord], status: str, why: str | None, now: datetime
    ) -> set[str]:
        """Give them this status and reason. Each incident gets one entry for all of its alerts
        whose status moved, and is worked out again when that counts. Returns the worse ones."""
        cases: dict[str, list[AlertRecord]] = {}
        again: set[str] = set()
        for alert in alerts:
            if alert.incident_id is not None and alert.status != status:
                cases.setdefault(alert.incident_id, []).append(alert)
                if "dismissed" in (status, alert.status):
                    # It says nothing about the attack then. The status is no part of a title.
                    again.add(alert.incident_id)
        named = self._repository.named_by_people(again) if again else set()
        self._change_alerts(
            alerts, {"status": status, "status_reason": why, "status_at": now, "updated_at": now}
        )
        word = "reopened" if status == "open" else status
        entries: list[tuple[IncidentRecord, ActivityKind, str, datetime, str | None]] = []
        for incident_id, mine in cases.items():
            if len(mine) == 1:
                text = f"Alert {mine[0].rule_id} {mine[0].rule_name} {word}"
                text += f": {why}" if why else ""
            else:
                text = f"{len(mine)} alerts {word}: {_rules(mine)}"
                text += f". Reason: {why}" if why else ""
            entries.append((self._incident(incident_id), "alert", text, now, self._author))
        self._repository.log_each(entries)
        if not again:
            return set()
        return self._repository.recount(again, named, noticed=lambda _: now, updated_at=now).worse

    # Incidents ----------------------------------------------------------------------------------
    def create(self, alert_ids: Sequence[str], title: str | None, now: datetime) -> IncidentRecord:
        wanted = list(dict.fromkeys(alert_ids))
        name = None if title is None else title.strip()
        if name == "":
            raise InvalidRequestError("The title is empty")
        self._check(wanted, self._repository.alerts(wanted))
        self._repository.hold(self.alert(wanted[0]).alert.organization_id)
        rows = self._repository.alerts(wanted)  # again, now that nobody else can take them
        self._check(wanted, rows)
        alerts = [row.alert for row in rows]
        mine = alerts[0].organization_id
        [incident] = open_incidents(
            self._repository, mine, [(alerts, now)], title=name, author=self._author
        )
        if find_chain(alerts):
            named = () if name is None else [incident.id]
            self._repository.recount([incident.id], named, noticed=lambda _: now)
        return incident

    @staticmethod
    def _check(wanted: Sequence[str], rows: Sequence[AlertRow]) -> None:
        if len(rows) != len(wanted):
            raise NotFoundError("Alert not found")
        if len({row.alert.organization_id for row in rows}) > 1:
            raise InvalidRequestError("The alerts of an incident must be of one organization")
        if len({row.alert.synthetic for row in rows}) > 1:
            raise InvalidRequestError("Generated and real alerts cannot share an incident")
        for row in rows:
            if row.alert.incident_id is not None:
                raise ConflictError(
                    f"An alert is already in {row.incident_reference}",
                    details={"alert_id": row.alert.id, "incident_id": row.alert.incident_id},
                )
            if row.alert.status == "dismissed":
                raise ConflictError(
                    "A dismissed alert cannot open an incident: reopen it first",
                    details={"alert_id": row.alert.id},
                )

    def update(
        self,
        incident_id: str,
        now: datetime,
        *,
        status: str | None = None,
        resolution: str | None = None,
        assignee_id: str | None = None,
        title: str | None = None,
        seen: datetime | None = None,
    ) -> Change:
        """`seen`: the `updated_at` of the incident as the person had it open. When a field they
        send was changed after that, nothing is saved."""
        if resolution is not None:
            without_secrets(resolution, "The resolution")
        incident = self._held(incident_id)
        if seen is not None and seen < incident.updated_at:
            sent = {
                "status": (status, incident.status),
                "resolution": ((resolution or "").strip() or None, incident.resolution),
                "assignee_id": (
                    None if assignee_id is None else assignee_id.strip(),
                    incident.assignee_id or "",
                ),
                "title": (None if title is None else title.strip(), incident.title),
            }
            differs = {name for name, (new, old) in sent.items() if new is not None and new != old}
            self._check_seen(incident, differs, seen)
        now = self._moment(incident, now)
        change = Change(incident.organization_id)
        values: dict[str, Any] = {}
        if title is not None:
            self._rename(incident, title.strip(), values, change, now)
        if assignee_id is not None:
            self._assign(incident, assignee_id.strip() or None, values, change, now)
        moving = status is not None and status != incident.status
        why = (resolution or "").strip() or None
        if moving and status is not None:
            self._move(incident, status, why, values, change, now)
        elif resolution is not None:
            if incident.status != "closed" or why is None:
                raise InvalidRequestError("A resolution goes with closing the incident")
            if why != incident.resolution:
                values["resolution"] = why
                change.after["resolution_changed"] = True
                self._repository.log(incident, "edited", f"{_RESOLVED}: {why}", now, self._author)
        if values:
            self._change(incident, {**values, "updated_at": now})
        return change

    def _moment(self, incident: IncidentRecord, now: datetime) -> datetime:
        return now if self._alone else moment_after(incident, now)

    def _check_seen(self, incident: IncidentRecord, fields: set[str], seen: datetime) -> None:
        """Only these fields count: that an alert joined, or somebody wrote a note, is no reason to
        refuse an assignment."""
        if "resolution" in fields:
            fields = fields | {"status"}  # closing it and reopening it change the resolution too
        changes = [
            (name, entry)
            for entry in self._repository.activity(incident.id)
            if entry.at > seen and (name := _field_of(entry)) is not None and name in fields
        ]
        if changes:
            raise IncidentChangedError(changes[-_MOST_CHANGES:], incident.updated_at)

    def _rename(
        self,
        incident: IncidentRecord,
        name: str,
        values: dict[str, Any],
        change: Change,
        now: datetime,
    ) -> None:
        if not name:
            raise InvalidRequestError("The title is empty")
        if name != incident.title:
            values["title"] = name
            change.after["title_changed"] = True
            self._repository.log(incident, "edited", f"{_RENAMED}: {name}", now, self._author)

    def _assign(
        self,
        incident: IncidentRecord,
        user_id: str | None,
        values: dict[str, Any],
        change: Change,
        now: datetime,
    ) -> None:
        if user_id == incident.assignee_id:
            return
        text = f"{GIVEN_TO}{NOBODY}"
        if user_id is not None:
            people = dict(self._may_have(incident.organization_id))
            if user_id not in people:  # one answer for unknown, inactive and not allowed
                raise InvalidRequestError("This incident cannot be given to this person")
            text = f"{GIVEN_TO}{people[user_id]}"
        change.before["assignee_id"] = incident.assignee_id
        change.after["assignee_id"] = user_id
        values["assignee_id"] = user_id
        self._repository.log(incident, "assigned", text, now, self._author)

    def _may_have(self, organization_id: str) -> list[tuple[str, str]]:
        if not self._alone:
            return self.assignees(organization_id)
        if organization_id not in self._people:
            self._people[organization_id] = self.assignees(organization_id)
        return self._people[organization_id]

    def _move(
        self,
        incident: IncidentRecord,
        status: str,
        why: str | None,
        values: dict[str, Any],
        change: Change,
        now: datetime,
    ) -> None:
        before = incident.status
        check_move(before, status)
        if status == "closed":
            if why is None:
                raise InvalidRequestError("Closing an incident needs a resolution")
            values.update(closed_at=now, resolution=why)
            text = f"Closed: {why}"
            # Its alerts are dealt with too. Ones somebody judged already keep that.
            self._repository.acknowledge_open(
                incident.id,
                {
                    "status": "acknowledged",
                    "status_reason": f"Closed with {reference(incident.number)}",
                    "status_at": now,
                    "updated_at": now,
                },
            )
        elif why is not None:
            raise InvalidRequestError("A resolution goes with closing the incident")
        elif status == "contained":
            values["contained_at"] = now
            text = "Contained"
        elif before in ("contained", "closed"):
            # It was not over: it counts as contained when it is contained again.
            values.update(contained_at=None, closed_at=None, resolution=None)
            text = "Reopened" if before == "closed" else "Not contained after all"
        else:
            text = "Investigation started"
        values["status"] = status
        change.before["status"], change.after["status"] = before, status
        self._repository.log(incident, "status", text, now, self._author)

    def note(self, incident_id: str, text: str, now: datetime) -> Change:
        words = text.strip()
        if not words:
            raise InvalidRequestError("The note is empty")
        without_secrets(words, "The note")
        incident = self._held(incident_id)
        now = self._moment(incident, now)
        self._repository.log(incident, "note", words, now, self._author)
        self._change(incident, {"updated_at": now})
        return Change(incident.organization_id, after={"characters": len(words)})

    def keep_evidence(
        self, incident_id: str, event_ids: Sequence[str], note: str | None, now: datetime
    ) -> Change:
        """Copy events to the incident. One that is there already stays as it was."""
        words = (note or "").strip() or None
        if words is not None:
            without_secrets(words, "The note")
        incident = self._held(incident_id)
        now = self._moment(incident, now)
        wanted = list(dict.fromkeys(event_ids))
        events = self._repository.events(wanted, incident.organization_id)
        if len(events) != len(wanted):
            raise NotFoundError("Event not found")
        if not incident.synthetic and any(e.synthetic for e in events):
            raise InvalidRequestError("A generated event cannot be evidence in a real incident")
        held = {e.event_id for e in self._repository.evidence(incident_id)}
        fresh = sorted((e for e in events if e.id not in held), key=lambda e: (e.ts, e.id))
        if fresh:
            self._repository.add_evidence(
                IncidentEvidenceRecord(
                    id=str(uuid4()),
                    organization_id=incident.organization_id,
                    incident_id=incident_id,
                    event_id=e.id,
                    ts=e.ts,
                    source_type=e.source_type,
                    source_id=e.source_id,
                    surface=e.surface,
                    action=e.action,
                    outcome=e.outcome,
                    actor=e.actor_name or e.actor_id,
                    target=e.target_id,
                    note=words,
                    added_by=self._author,
                    added_at=now,
                )
                for e in fresh
            )
            many = "1 event" if len(fresh) == 1 else f"{len(fresh)} events"
            text = f"{many} kept as evidence" + (f": {words}" if words else "")
            self._repository.log(incident, "evidence", text, now, self._author)
            self._change(incident, {"updated_at": now})
        return Change(incident.organization_id, after={"events_added": len(fresh)})

    def assignees(self, organization_id: str) -> list[tuple[str, str]]:
        return self._repository.assignable(organization_id, self._staff_roles, OWN_ROLES)
