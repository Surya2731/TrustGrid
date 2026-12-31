"""Persistence for alerts, incidents, their activity and evidence. It never commits.

A change to an incident reads its state, judges it and writes. `hold` makes that safe: it takes the
database's write lock first, so whoever comes second reads what the first one wrote.
"""

import re
from bisect import bisect_left
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Literal, NamedTuple, cast
from uuid import uuid4

from sqlalchemy import (
    Column,
    ColumnElement,
    Table,
    and_,
    bindparam,
    case,
    delete,
    false,
    func,
    insert,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.orm import Session
from sqlalchemy.orm.util import identity_key

from trustgrid.db.dialect import (
    contains_folded,
    event_arrival_column,
    evidence_has_people,
    json_array_contains_folded,
)
from trustgrid.db.exposure_repository import PERSON_REGISTERED
from trustgrid.db.models import (
    AlertRecord,
    EventRecord,
    IdentityRecord,
    IncidentActivityRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
    OrganizationRecord,
    UserRecord,
)
from trustgrid.db.rule_setting_repository import RuleSettingRepository
from trustgrid.db.tenancy import current_organization
from trustgrid.detect.engine import Alert
from trustgrid.incidents import again
from trustgrid.incidents.chain import chain_row, chain_values
from trustgrid.incidents.describe import entities, title
from trustgrid.incidents.exfil import COMPOSITE, find_chain
from trustgrid.incidents.priority import RANK
from trustgrid.incidents.privacy import (
    LABEL,
    PEOPLE,
    WORDS,
    hidden_reason,
    hidden_text,
    hidden_values,
    hides_people,
    without_people,
)
from trustgrid.incidents.summary import facts_of

ActivityKind = Literal["created", "status", "assigned", "note", "evidence", "alert", "edited"]
_ERASED = "Erased: this held data of a source that was purged"
_CHUNK = 500  # ids in one IN list
_DISMISSED = case((AlertRecord.status == "dismissed", 1), else_=0)  # they come last
_REFERENCE = re.compile(r"^(?:inc-?)?0*(\d{1,9})$", re.IGNORECASE)


def reference(number: int) -> str:
    return f"INC-{number:04d}"


def _folded(value: object) -> str | None:
    return value.casefold() if isinstance(value, str) else None


def _instead[T: (AlertRecord, IncidentRecord, IncidentActivityRecord, IncidentEvidenceRecord)](
    row: T, values: dict[str, Any]
) -> T:
    """A copy that says this instead. It is never stored: the session does not know it."""
    columns = cast(Table, type(row).__table__).columns
    return type(row)(**{**{c.key: getattr(row, c.key) for c in columns}, **values})


def _of(table: Table, organization_id: str) -> ColumnElement[bool]:
    """Rows of this organization, asked in a way no index answers. For a query that names its rows
    by id: SQLite takes the index on the organization instead of the ids when it can, and then
    reads everything the organization has for each few hundred ids."""
    mine: ColumnElement[bool] = func.coalesce(table.c.organization_id, "") == organization_id
    return mine


def _chunks(ids: Iterable[str]) -> Iterable[list[str]]:
    found = list(ids)
    for start in range(0, len(found), _CHUNK):
        yield found[start : start + _CHUNK]


@dataclass(frozen=True)
class AlertRow:
    alert: AlertRecord
    incident_number: int | None

    @property
    def incident_reference(self) -> str | None:
        return None if self.incident_number is None else reference(self.incident_number)


@dataclass(frozen=True)
class StoredAlert:
    """An alert as detection compares with it."""

    alert: AlertRecord
    settled_at: datetime | None  # when it was dismissed or its incident closed; None: still open
    closed_number: int | None  # the number of its incident, when that is closed


@dataclass(frozen=True)
class IncidentRow:
    incident: IncidentRecord
    alert_count: int
    assignee_email: str | None


@dataclass
class Recounted:
    left: set[str] = field(default_factory=set)
    empty: set[str] = field(default_factory=set)  # no alert left; the incident is unchanged
    chained: set[str] = field(default_factory=set)  # DR-029 was raised in it
    worse: set[str] = field(default_factory=set)  # more severe, a new label, or DR-029


class EventTime(NamedTuple):
    source_id: str
    ts: datetime


@dataclass(frozen=True)
class LogKind:
    surface: str
    source_type: str
    source_id: str
    events: int
    last_at: datetime


@dataclass(frozen=True)
class Page[T]:
    items: list[T]
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]


class IncidentRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def _letters(self) -> None:
        """Teach the connection to compare text without regard to case (see `_contains`)."""
        connection = self._session.connection().connection.driver_connection
        if connection is not None and hasattr(connection, "create_function"):
            connection.create_function("trustgrid_fold", 1, _folded, deterministic=True)

    def hold(self, organization_id: str) -> None:
        """Be the only one changing this organization's alerts and incidents until the commit. A
        write that changes nothing: it takes the lock before anything is read."""
        self._session.execute(
            update(OrganizationRecord)
            .where(OrganizationRecord.id == organization_id)
            .values(updated_at=OrganizationRecord.updated_at)
            .execution_options(synchronize_session=False)
        )

    # Organizations and events -------------------------------------------------------------------
    def active_organizations(self) -> list[str]:
        return list(
            self._session.scalars(
                select(OrganizationRecord.id)
                .where(OrganizationRecord.active.is_(True))
                .order_by(OrganizationRecord.id)
            )
        )

    def newest_event(self, organization_id: str) -> tuple[int, str] | None:
        """The arrival number and id of the event stored last (SQLite's rowid or PostgreSQL's
        events.seq). One index look-up. The id matters because a purge frees SQLite row numbers."""
        row = event_arrival_column(self._session, EventRecord.seq)
        found = self._session.execute(
            select(row, EventRecord.id)
            .where(EventRecord.organization_id == organization_id)
            .order_by(row.desc())
            .limit(1)
        ).first()
        return None if found is None else (found[0], found[1])

    def stored_events(self, event_ids: Collection[str]) -> int:
        """How many of these events there are."""
        return sum(1 for _ in self._events_by_id(event_ids, current_organization(self._session)))

    def _events_by_id(
        self, event_ids: Collection[str], organization_id: str | None, *columns: Column[Any]
    ) -> Iterator[Any]:
        """These columns of these events (their id without any), each found by its id. From the
        table, so that the organization is asked for as in `_of`; None: a session that is limited
        to none."""
        table = cast(Table, EventRecord.__table__)
        self._session.flush()
        for ids in _chunks(event_ids):
            wanted = select(*(columns or (table.c.id,))).where(table.c.id.in_(ids))
            if organization_id is not None:
                wanted = wanted.where(_of(table, organization_id))
            yield from self._session.execute(wanted)

    def arrival_numbers(self, event_ids: Collection[str]) -> dict[str, int]:
        row = event_arrival_column(self._session, EventRecord.seq)
        key = cast(Table, EventRecord.__table__).c.id
        mine = current_organization(self._session)
        return dict(self._events_by_id(event_ids, mine, key, cast(Any, row)))

    def arrivals(
        self, organization_id: str, since: datetime, until: datetime
    ) -> dict[str, tuple[int, bool]]:
        """For each event of the period, its place in the order of arrival and whether it is a
        generated one."""
        row = event_arrival_column(self._session, EventRecord.seq)
        return {
            event_id: (number, synthetic)
            for event_id, number, synthetic in self._session.execute(
                select(EventRecord.id, row, EventRecord.synthetic).where(
                    EventRecord.organization_id == organization_id,
                    EventRecord.ts >= since,
                    EventRecord.ts <= until,
                )
            )
        }

    def time_of_event(self, after: datetime, until: datetime, n: int) -> datetime | None:
        """When the n-th event after that moment happened; None if there are not so many."""
        return self._session.scalar(
            select(EventRecord.ts)
            .where(EventRecord.ts > after, EventRecord.ts <= until)
            .order_by(EventRecord.ts)
            .offset(n - 1)
            .limit(1)
        )

    def oldest_time_after(self, organization_id: str, row_number: int) -> datetime | None:
        """The earliest event time among the events stored after that one."""
        row = event_arrival_column(self._session, EventRecord.seq)
        return self._session.scalar(
            select(func.min(EventRecord.ts)).where(
                EventRecord.organization_id == organization_id,
                row > row_number,
            )
        )

    def events(self, event_ids: Collection[str], organization_id: str) -> list[EventRecord]:
        there = {row.id for row in self._events_by_id(event_ids, organization_id)}
        return [e for i in sorted(there) if (e := self._session.get(EventRecord, i)) is not None]

    # Alerts -------------------------------------------------------------------------------------
    def alerts_between(
        self, organization_id: str, since: datetime, until: datetime
    ) -> list[tuple[AlertRecord, IncidentRecord | None]]:
        """The alerts active in the period, each with its incident."""
        rows = self._session.execute(
            select(AlertRecord, IncidentRecord)
            .outerjoin(IncidentRecord, IncidentRecord.id == AlertRecord.incident_id)
            .where(
                AlertRecord.organization_id == organization_id,
                AlertRecord.last_seen >= since,
                AlertRecord.first_seen <= until,
            )
            .execution_options(populate_existing=True)
        )
        return [(row[0], row[1]) for row in rows]

    def stored_alerts(
        self,
        organization_id: str,
        since: datetime,
        until: datetime,
        entities: Collection[str] | None,
    ) -> list[StoredAlert]:
        """The alerts active in the period, of these entities only when they are given."""
        wanted = [
            AlertRecord.organization_id == organization_id,
            AlertRecord.last_seen >= since,
            AlertRecord.first_seen <= until,
        ]
        parts = (
            [wanted]
            if entities is None
            else [[*wanted, AlertRecord.entity.in_(some)] for some in _chunks(entities)]
        )
        found = []
        for part in parts:
            for row in self._session.execute(
                select(
                    AlertRecord, IncidentRecord.status, IncidentRecord.closed_at,
                    IncidentRecord.number,
                )
                .outerjoin(IncidentRecord, IncidentRecord.id == AlertRecord.incident_id)
                .where(*part)
                .execution_options(populate_existing=True)
            ):  # fmt: skip
                alert, status, closed_at, number = row
                closed = status == "closed"
                settled = (closed_at or alert.updated_at) if closed else None
                if settled is None and alert.status == "dismissed":
                    settled = alert.status_at or alert.updated_at
                found.append(StoredAlert(alert, settled, number if closed else None))
        return found

    def delete_alerts(self, alert_ids: Iterable[str]) -> None:
        self._delete_by_id(AlertRecord, alert_ids)

    def _delete_by_id(
        self,
        kind: type[AlertRecord] | type[IncidentRecord] | type[IncidentEvidenceRecord],
        row_ids: Iterable[str],
    ) -> None:
        """Found by their ids (see `_of`). The session forgets the ones it had read."""
        table = cast(Table, kind.__table__)
        mine = current_organization(self._session)
        self._session.flush()
        for ids in _chunks(row_ids):
            these = delete(table).where(table.c.id.in_(ids))
            self._session.execute(these if mine is None else these.where(_of(table, mine)))
            for row_id in ids:
                held = self._session.identity_map.get(identity_key(kind, row_id))
                if held is not None:
                    self._session.expunge(held)

    def acknowledge_open(self, incident_id: str, values: dict[str, Any]) -> None:
        """Change the alerts of an incident that nobody has judged yet."""
        self._session.execute(
            update(AlertRecord)
            .where(AlertRecord.incident_id == incident_id, AlertRecord.status == "open")
            .values(**values)
        )

    def stored_identities(self, identity_ids: Collection[str]) -> set[str]:
        found: set[str] = set()
        for ids in _chunks(identity_ids):
            found.update(
                self._session.scalars(select(IdentityRecord.id).where(IdentityRecord.id.in_(ids)))
            )
        return found

    def add_alerts(self, rows: list[dict[str, Any]]) -> None:
        if rows:  # the table, not the ORM class: every row names its organization itself
            self._session.execute(insert(cast(Table, AlertRecord.__table__)), rows)

    def change_alerts(self, alert_ids: Iterable[str], values: dict[str, Any]) -> None:
        """Alerts read earlier do not show the change: read them again. Comparing every one the
        session holds with every change is what made a first look with many alerts slow."""
        table = cast(Table, AlertRecord.__table__)
        mine = current_organization(self._session)
        self._session.flush()
        for ids in _chunks(alert_ids):
            these = update(table).where(table.c.id.in_(ids)).values(**values)
            self._session.execute(these if mine is None else these.where(_of(table, mine)))

    def change_each(
        self,
        kind: type[AlertRecord] | type[IncidentRecord],
        organization_id: str | None,
        changes: dict[str, dict[str, Any]],
    ) -> None:
        """A change of its own for every row, all of the same columns, in one statement: a run can
        have thousands, and it holds the lock. Read them again afterwards, as above. The tenancy
        filter does not reach a table, so the organization is named here; None: a session that is
        limited to none."""
        if not changes:
            return
        table = cast(Table, kind.__table__)
        columns = next(iter(changes.values()))
        statement = (
            update(table)
            .where(table.c.id == bindparam("_id"))
            .values({name: bindparam(f"_{name}", type_=table.c[name].type) for name in columns})
        )
        if organization_id is not None:
            statement = statement.where(table.c.organization_id == organization_id)
        self._session.flush()
        self._session.execute(
            statement,
            [
                {"_id": row_id, **{f"_{name}": value for name, value in values.items()}}
                for row_id, values in changes.items()
            ],
        )

    def alerts(self, alert_ids: Collection[str]) -> list[AlertRow]:
        found: list[AlertRow] = []
        for ids in _chunks(alert_ids):
            found += self._alert_rows(AlertRecord.id.in_(ids))
        return self._for_reader(found)

    def alerts_of(self, incident_id: str, most: int | None = None) -> list[AlertRow]:
        """Its alerts, oldest first; when there are more than `most`, the most urgent ones."""
        mine = AlertRecord.incident_id == incident_id
        if most is not None:
            urgent = (
                select(AlertRecord.id)
                .where(mine)
                .order_by(_DISMISSED, AlertRecord.priority.desc(), AlertRecord.last_seen.desc(),
                          AlertRecord.id)
                .limit(most)
            )  # fmt: skip
            mine = AlertRecord.id.in_(urgent)
        return self._for_reader(self._alert_rows(mine))

    def _alert_rows(self, condition: ColumnElement[bool]) -> list[AlertRow]:
        rows = self._session.execute(
            select(AlertRecord, IncidentRecord.number)
            .outerjoin(IncidentRecord, IncidentRecord.id == AlertRecord.incident_id)
            .where(condition)
            .order_by(AlertRecord.first_seen, AlertRecord.fired_at, AlertRecord.id)
            .execution_options(populate_existing=True)
        )
        return [AlertRow(row[0], row[1]) for row in rows]

    def search_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        entity: str | None = None,
        incident_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        newest_first: bool = False,
        offset: int = 0,
        limit: int = 25,
    ) -> Page[AlertRow]:
        """One page, with the counts over everything that matches. Dismissed ones come last when
        the most urgent are asked for. `entity` also finds the login shown for an opaque id."""
        wanted: list[ColumnElement[bool]] = []
        if status is not None:
            wanted.append(AlertRecord.status == status)
        if severity is not None:
            wanted.append(AlertRecord.severity == severity)
        if rule_id is not None:
            wanted.append(AlertRecord.rule_id == rule_id)
        if incident_id is not None:
            wanted.append(AlertRecord.incident_id == incident_id)
        if entity:
            text = entity.strip()
            shown = AlertRecord.evidence["who"].as_string()
            self._letters()
            found = or_(
                contains_folded(self._session, AlertRecord.entity, text),
                contains_folded(self._session, shown, text),
            )
            if self._hides:
                people = self._about_people()
                named = people if text.casefold() in LABEL.casefold() else false()
                found = or_(and_(~people, found), named)
            wanted.append(found)
        if since is not None:
            wanted.append(AlertRecord.last_seen >= since)
        if until is not None:
            wanted.append(AlertRecord.first_seen <= until)
        by_status, by_severity, total = self._counts(AlertRecord, wanted)
        order: list[Any] = [] if newest_first else [_DISMISSED, AlertRecord.priority.desc()]
        rows = self._session.execute(
            select(AlertRecord, IncidentRecord.number)
            .outerjoin(IncidentRecord, IncidentRecord.id == AlertRecord.incident_id)
            .where(*wanted)
            .order_by(*order, AlertRecord.last_seen.desc(), AlertRecord.id)
            .offset(offset)
            .limit(limit)
        )
        items = self._for_reader([AlertRow(r[0], r[1]) for r in rows])
        return Page(items, total, by_status, by_severity)

    def _counts(
        self, model: Any, wanted: list[ColumnElement[bool]]
    ) -> tuple[dict[str, int], dict[str, int], int]:
        by_status: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for status, severity, n in self._session.execute(
            select(model.status, model.severity, func.count())
            .where(*wanted)
            .group_by(model.status, model.severity)
        ):
            by_status[status] = by_status.get(status, 0) + n
            by_severity[severity] = by_severity.get(severity, 0) + n
        return by_status, by_severity, sum(by_status.values())

    # Incidents ----------------------------------------------------------------------------------
    def get(self, incident_id: str) -> IncidentRow | None:
        found = self._incident_rows([IncidentRecord.id == incident_id], [], 0, 1)
        return found[0] if found else None

    def incident(self, incident_id: str) -> IncidentRecord | None:
        """The incident alone, as it is stored now."""
        return self._session.scalars(
            select(IncidentRecord)
            .where(IncidentRecord.id == incident_id)
            .execution_options(populate_existing=True)
        ).first()

    def _incident_rows(
        self, wanted: list[ColumnElement[bool]], order: list[Any], offset: int, limit: int
    ) -> list[IncidentRow]:
        rows = self._session.execute(
            select(IncidentRecord, UserRecord.email)
            .outerjoin(UserRecord, UserRecord.id == IncidentRecord.assignee_id)
            .where(*wanted)
            .order_by(*order)
            .offset(offset)
            .limit(limit)
            .execution_options(populate_existing=True)
        ).all()
        counts: dict[str | None, int] = {}
        for ids in _chunks(row[0].id for row in rows):
            for incident_id, n in self._session.execute(
                select(AlertRecord.incident_id, func.count())
                .where(AlertRecord.incident_id.in_(ids))
                .group_by(AlertRecord.incident_id)
            ):
                counts[incident_id] = n
        return self._cases_for_reader(
            [IncidentRow(row[0], counts.get(row[0].id, 0), row[1]) for row in rows]
        )

    def search(
        self,
        *,
        status: str | None = None,
        active: bool | None = None,
        severity: str | None = None,
        assignee: str | None = None,
        q: str | None = None,
        newest_first: bool = False,
        offset: int = 0,
        limit: int = 25,
    ) -> Page[IncidentRow]:
        """One page, closed ones last when the most urgent are asked for."""
        wanted: list[ColumnElement[bool]] = []
        if status is not None:
            wanted.append(IncidentRecord.status == status)
        if active is not None:
            closed = IncidentRecord.status == "closed"
            wanted.append(~closed if active else closed)
        if severity is not None:
            wanted.append(IncidentRecord.severity == severity)
        if assignee == "none":
            wanted.append(IncidentRecord.assignee_id.is_(None))
        elif assignee:
            wanted.append(IncidentRecord.assignee_id == assignee)
        if q and (text := q.strip()):
            self._letters()
            found = [
                contains_folded(self._session, IncidentRecord.title, text),
                json_array_contains_folded(self._session, IncidentRecord.entities, text),
            ]
            if self._hides:
                found = [and_(~self._with_people(), or_(*found)), self._still_named(text)]
            if number := _REFERENCE.match(text):
                found.append(IncidentRecord.number == int(number[1]))
            wanted.append(or_(*found))
        by_status, by_severity, total = self._counts(IncidentRecord, wanted)
        closed_last = case((IncidentRecord.status == "closed", 1), else_=0)
        order: list[Any] = (
            [IncidentRecord.opened_at.desc()]
            if newest_first
            else [closed_last, IncidentRecord.priority.desc()]
        )
        order += [IncidentRecord.last_seen.desc(), IncidentRecord.id]
        items = self._incident_rows(wanted, order, offset, limit)
        return Page(items, total, by_status, by_severity)

    def add(self, organization_id: str, incidents: list[dict[str, Any]]) -> list[IncidentRecord]:
        """Give them the organization's next numbers and store them. Call `hold` first."""
        highest = self._session.scalar(
            select(func.max(IncidentRecord.number)).where(
                IncidentRecord.organization_id == organization_id
            )
        )
        rows = [
            IncidentRecord(
                id=str(uuid4()), organization_id=organization_id, number=number, **values
            )
            for number, values in enumerate(incidents, start=(highest or 0) + 1)
        ]
        self._session.add_all(rows)
        self._session.flush()
        return rows

    def change(self, incident_id: str, values: dict[str, Any]) -> None:
        self._session.execute(
            update(IncidentRecord).where(IncidentRecord.id == incident_id).values(**values)
        )

    # Activity and evidence ----------------------------------------------------------------------
    def log(
        self,
        incident: IncidentRecord,
        kind: ActivityKind,
        text: str,
        at: datetime,
        author: str | None,
    ) -> None:
        self.log_each([(incident, kind, text, at, author)])

    def log_each(
        self, entries: Iterable[tuple[IncidentRecord, ActivityKind, str, datetime, str | None]]
    ) -> None:
        """The order of writing is the order shown. Into the table: the ORM would send one
        statement for each, to learn their numbers."""
        rows = [
            {
                "id": str(uuid4()),
                "organization_id": incident.organization_id,
                "incident_id": incident.id,
                "at": at,
                "kind": kind,
                "text": text[:5000],
                "author_email": author,
            }
            for incident, kind, text, at, author in entries
        ]
        if rows:
            self._session.flush()  # the incidents they belong to
            self._session.execute(insert(cast(Table, IncidentActivityRecord.__table__)), rows)

    def activity(self, incident_id: str) -> list[IncidentActivityRecord]:
        rows = list(
            self._session.scalars(
                select(IncidentActivityRecord)
                .where(IncidentActivityRecord.incident_id == incident_id)
                .order_by(IncidentActivityRecord.at, IncidentActivityRecord.seq)
            )
        )
        if not self.told_less([incident_id]):
            return rows
        return [_instead(r, {"text": hidden_text(r.kind, r.text, r.author_email)}) for r in rows]

    def add_evidence(self, rows: Iterable[IncidentEvidenceRecord]) -> None:
        self._session.add_all(rows)
        self._session.flush()

    def evidence(self, incident_id: str) -> list[IncidentEvidenceRecord]:
        rows = list(
            self._session.scalars(
                select(IncidentEvidenceRecord)
                .where(IncidentEvidenceRecord.incident_id == incident_id)
                .order_by(IncidentEvidenceRecord.ts, IncidentEvidenceRecord.id)
            )
        )
        if not self.told_less([incident_id]):
            return rows
        person = {"event_id": "", "actor": LABEL, "target": None}
        return [
            _instead(r, {**(person if r.action == PERSON_REGISTERED else {}), "note": None})
            for r in rows
        ]

    # Readers who may not see registered people (incidents/privacy.py) ----------------------------
    @property
    def _hides(self) -> bool:
        return hides_people(self._session)

    def _marked(self) -> ColumnElement[bool]:
        """Alerts that rest on an event that registered somebody. One stored before they were
        marked has the action among its first ten."""
        return evidence_has_people(self._session, AlertRecord.evidence, PEOPLE, PERSON_REGISTERED)

    def _about_people(self) -> ColumnElement[bool]:
        """Those, and DR-029 in their incidents: it repeats what the others say."""
        return or_(
            self._marked(),
            and_(
                AlertRecord.rule_id == COMPOSITE.id,
                func.coalesce(AlertRecord.incident_id, "").in_(self._marked_cases()),
            ),
        )

    def _marked_cases(self) -> Any:
        other = select(AlertRecord.incident_id).where(
            AlertRecord.incident_id.is_not(None), self._marked()
        )
        return other.correlate(None)

    def _with_people(self) -> ColumnElement[bool]:
        """Incidents that hold such an alert, or a copy of such an event."""
        return or_(
            IncidentRecord.id.in_(self._marked_cases()),
            IncidentRecord.id.in_(
                select(IncidentEvidenceRecord.incident_id).where(
                    IncidentEvidenceRecord.action == PERSON_REGISTERED
                )
            ),
        )

    def _still_named(self, text: str) -> ColumnElement[bool]:
        """The incidents about registered people that a search finds by what is still shown."""
        if text.casefold() in LABEL.casefold():
            return self._with_people()
        shown = AlertRecord.evidence["who"].as_string()
        found = select(AlertRecord.incident_id).where(
            AlertRecord.incident_id.is_not(None),
            or_(
                contains_folded(self._session, AlertRecord.rule_name, text),
                and_(
                    ~self._about_people(),
                    or_(
                        contains_folded(self._session, AlertRecord.entity, text),
                        contains_folded(self._session, shown, text),
                    ),
                ),
            ),
        )
        return and_(self._with_people(), IncidentRecord.id.in_(found))

    def known_accounts(self, subjects: Iterable[tuple[str, str]]) -> set[tuple[str, str]] | None:
        """Which of these (organization, login or name) are identities, for a reader who may not
        see registered people; None: this reader sees everything (see `hidden_check`)."""
        if not self._hides:
            return None
        wanted = set(subjects)
        found: set[tuple[str, str]] = set()
        for names in _chunks({subject.lower() for _, subject in wanted}):
            for organization_id, login, name in self._session.execute(
                select(
                    IdentityRecord.organization_id, IdentityRecord.external_id, IdentityRecord.name
                ).where(
                    or_(
                        func.lower(IdentityRecord.external_id).in_(names),
                        func.lower(IdentityRecord.name).in_(names),
                    )
                )
            ):
                found |= {(organization_id, n.lower()) for n in (login, name) if n}
        return {(o, s) for o, s in wanted if (o, s.lower()) in found}

    def told_less(self, incident_ids: Iterable[str | None]) -> set[str]:
        """Which of these incidents this reader is to be told less about."""
        if not self._hides:
            return set()
        found: set[str] = set()
        for ids in _chunks({i for i in incident_ids if i is not None}):
            found.update(
                self._session.scalars(
                    select(IncidentRecord.id).where(IncidentRecord.id.in_(ids), self._with_people())
                )
            )
        return found

    def _for_reader(self, rows: list[AlertRow]) -> list[AlertRow]:
        if not self._hides:
            return rows
        people: set[str] = set()
        for ids in _chunks(row.alert.id for row in rows):
            people.update(
                self._session.scalars(
                    select(AlertRecord.id).where(AlertRecord.id.in_(ids), self._about_people())
                )
            )
        cases = self.told_less(row.alert.incident_id for row in rows)
        found = []
        for row in rows:
            values = hidden_values(row.alert) if row.alert.id in people else {}
            if values or row.alert.incident_id in cases:
                values["status_reason"] = hidden_reason(row.alert.status_reason)
                row = AlertRow(_instead(row.alert, values), row.incident_number)
            found.append(row)
        return found

    def _cases_for_reader(self, rows: list[IncidentRow]) -> list[IncidentRow]:
        """Their titles and names worked out again from what the alerts still say. A title that
        somebody gave may name a person, so it is not shown."""
        cases = self.told_less(row.incident.id for row in rows)
        if not cases:
            return rows
        alerts = self._named_less(cases)
        found = []
        for row in rows:
            if row.incident.id in cases:
                mine = alerts.get(row.incident.id, [])
                values = {
                    "title": title(mine) if mine else LABEL,
                    "entities": entities(mine),
                    "resolution": None if row.incident.resolution is None else WORDS,
                }
                incident = _instead(row.incident, values)
                row = IncidentRow(incident, row.alert_count, row.assignee_email)
            found.append(row)
        return found

    def _named_less(self, incident_ids: Collection[str]) -> dict[str, list[Any]]:
        """Of each alert only what a title needs: an incident can hold thousands."""
        who = func.coalesce(AlertRecord.evidence["who"].as_string(), AlertRecord.entity)
        found: dict[str, list[Any]] = {}
        for ids in _chunks(incident_ids):
            for row in self._session.execute(
                select(
                    AlertRecord.incident_id, AlertRecord.rule_id, AlertRecord.rule_name,
                    AlertRecord.severity, AlertRecord.first_seen, AlertRecord.fired_at,
                    case((self._about_people(), LABEL), else_=who).label("who"),
                )
                .where(AlertRecord.incident_id.in_(ids))
                .order_by(AlertRecord.first_seen, AlertRecord.fired_at, AlertRecord.id)
            ):  # fmt: skip
                said = {**row._mapping, "entity": row.who, "evidence": {"who": row.who}}
                found.setdefault(str(row.incident_id), []).append(SimpleNamespace(**said))
        return found

    def for_reader(self, alerts: Iterable[Alert]) -> list[Alert]:
        """The same for alerts that were only worked out from the stored events."""
        if not self._hides:
            return list(alerts)
        rows = self._session.execute(
            select(EventRecord.id, EventRecord.target_id).where(
                EventRecord.action == PERSON_REGISTERED
            )
        )
        return without_people(alerts, {row[0]: row[1] for row in rows})

    # People and numbers -------------------------------------------------------------------------
    def assignable(
        self, organization_id: str, staff_roles: Collection[str], own_roles: Collection[str]
    ) -> list[tuple[str, str]]:
        """(id, email) of the active users who may be given an incident of this organization:
        platform staff with one of `staff_roles`, or its own people with one of `own_roles`."""
        rows = self._session.execute(
            select(UserRecord.id, UserRecord.email)
            .where(
                UserRecord.is_active.is_(True),
                or_(
                    and_(UserRecord.organization_id.is_(None), UserRecord.role.in_(staff_roles)),
                    and_(
                        UserRecord.organization_id == organization_id,
                        UserRecord.role.in_(own_roles),
                    ),
                ),
            )
            .order_by(UserRecord.email)
        )
        return [(row[0], row[1]) for row in rows]

    def people_of(self, organization_id: str) -> set[str]:
        """The emails of the organization's own users, active or not."""
        return set(
            self._session.scalars(
                select(UserRecord.email).where(UserRecord.organization_id == organization_id)
            )
        )

    def open_work(self) -> tuple[int, int, int, int]:
        """(open incidents, critical ones, ones nobody has, open alerts)."""

        def how_many(condition: ColumnElement[bool]) -> ColumnElement[int]:
            return func.coalesce(func.sum(case((condition, 1), else_=0)), 0)

        row = self._session.execute(
            select(
                func.count(),
                how_many(IncidentRecord.severity == "critical"),
                how_many(IncidentRecord.assignee_id.is_(None)),
            ).where(IncidentRecord.status != "closed")
        ).one()
        alerts = self._session.scalar(
            select(func.count()).select_from(AlertRecord).where(AlertRecord.status == "open")
        )
        return row[0], row[1], row[2], alerts or 0

    def times(self, since: datetime) -> list[tuple[datetime, datetime, datetime | None]]:
        """(first compromise, first alert, contained) of the incidents detected since then. Where
        no compromise is known, as when all alerts were dismissed, it is the first event."""
        rows = self._session.execute(
            select(
                func.coalesce(IncidentRecord.compromised_at, IncidentRecord.first_seen),
                IncidentRecord.detected_at,
                IncidentRecord.contained_at,
            ).where(IncidentRecord.detected_at >= since)
        )
        return [(row[0], row[1], row[2]) for row in rows]

    # Purge --------------------------------------------------------------------------------------
    def purge(self, *, synthetic: bool, source: str | None) -> None:
        """Remove what was derived from a dataset that is being deleted (FND-11): every generated
        alert and incident, or, for a real source, the alerts with an event of it and the evidence
        copied from it. An incident with no alert left goes too; one that keeps some is worked out
        again from them. Detection then looks again: what is left may be worth an alert.

        People's own words in an incident that held data of a real source may name the people in
        that data, and nothing can tell which do. So they are erased there: that a note was
        written, an incident closed or an alert dismissed stays, with who and when, without the
        text. Words in incidents the source had no part in stay as they are."""
        gone: dict[str, str | None] = {}
        oldest: datetime | None = None
        for row in self._session.execute(
            select(
                AlertRecord.id, AlertRecord.incident_id, AlertRecord.sources,
                AlertRecord.synthetic, AlertRecord.first_seen,
            )
        ):  # fmt: skip
            if row.synthetic if synthetic else source in row.sources:
                gone[row.id] = row.incident_id
                oldest = min(oldest or row.first_seen, row.first_seen)
        if synthetic:
            self._session.execute(delete(IncidentRecord).where(IncidentRecord.synthetic.is_(True)))
            self._take_away(gone, oldest, set(), words=False)
        else:
            self._take_away(
                gone,
                oldest,
                self._drop_evidence(IncidentEvidenceRecord.source_id == source),
                words=True,
            )

    def event_times(self, organization_id: str, event_ids: Collection[str]) -> dict[str, EventTime]:
        """What `remove_alerts` needs to know of these events. Needs no lock."""
        table = cast(Table, EventRecord.__table__)
        return {
            row.id: EventTime(row.source_id, row.ts)
            for row in self._events_by_id(
                event_ids, organization_id, table.c.id, table.c.source_id, table.c.ts
            )
        }

    def remove_alerts(
        self,
        organization_id: str,
        *,
        rule_ids: Collection[str] = (),
        event_ids: Collection[str] = (),
        seen: Mapping[str, EventTime] | None = None,
    ) -> int:
        """Remove the alerts of these rules and those that rest on these events, because data they
        hold was deleted, and tidy up as a purge does (see `purge`). Returns how many went. Call
        `hold` first, and call this while the events are still stored: an alert names only the
        first 25 of its events, and a longer one goes when an event is of its time and source.

        `seen`: what `event_times` said before the lock was taken, so that this need not read it
        while others wait. `event_ids` must be read with the lock held: an event that came since
        is looked up here, and one that is gone from them no longer counts. An event never
        changes, so nothing else of it can be out of date."""
        rules, wanted = set(rule_ids), set(event_ids)
        known = {} if seen is None else {i: seen[i] for i in wanted if i in seen}
        known |= self.event_times(organization_id, wanted - known.keys())
        moments: dict[str, list[datetime]] = {}
        for source_id, ts in sorted(known.values()):
            moments.setdefault(source_id, []).append(ts)

        def one_between(source_id: str, first: datetime, last: datetime) -> bool:
            times = moments.get(source_id, [])
            place = bisect_left(times, first)
            return place < len(times) and times[place] <= last

        gone: dict[str, str | None] = {}
        oldest: datetime | None = None
        for a in self._session.execute(
            select(
                AlertRecord.id, AlertRecord.incident_id, AlertRecord.rule_id, AlertRecord.sources,
                AlertRecord.first_seen, AlertRecord.last_seen, AlertRecord.event_ids,
                AlertRecord.event_count,
            ).where(AlertRecord.organization_id == organization_id)
        ):  # fmt: skip
            if a.rule_id == COMPOSITE.id:
                continue  # settled by what is left
            if (
                a.rule_id in rules
                or not wanted.isdisjoint(a.event_ids)
                or (
                    a.event_count > len(a.event_ids)
                    and any(one_between(s, a.first_seen, a.last_seen) for s in a.sources)
                )
            ):
                gone[a.id] = a.incident_id
                oldest = min(oldest or a.first_seen, a.first_seen)
        copies = [
            row
            for row in self._session.execute(
                select(
                    IncidentEvidenceRecord.id,
                    IncidentEvidenceRecord.incident_id,
                    IncidentEvidenceRecord.event_id,
                ).where(IncidentEvidenceRecord.organization_id == organization_id)
            )
            if row.event_id in wanted
        ]
        self._delete_by_id(IncidentEvidenceRecord, (row.id for row in copies))
        self._take_away(gone, oldest, {row.incident_id for row in copies}, words=True)
        return len(gone)

    def _drop_evidence(self, which: ColumnElement[bool]) -> set[str]:
        """Copies of events; returns the incidents that had them."""
        found = set(self._session.scalars(select(IncidentEvidenceRecord.incident_id).where(which)))
        self._session.execute(delete(IncidentEvidenceRecord).where(which))
        return found

    def _take_away(
        self,
        gone: dict[str, str | None],
        oldest: datetime | None,
        touched: set[str],
        *,
        words: bool,
    ) -> None:
        """Delete these alerts (each with its incident) and put the incidents in order. `words`:
        what people wrote there goes too, and so does a title somebody gave."""
        touched = touched | {i for i in gone.values() if i is not None}
        named = set() if words else self.named_by_people(touched)
        self.delete_alerts(gone)
        now = datetime.now(UTC)
        empty = self.recount(touched, named, noticed=lambda _: now, purged=True).empty
        self._delete_by_id(IncidentRecord, empty)
        if words:
            for incident_id in sorted(touched - empty):
                self._erase_words(incident_id)
        if oldest is not None:
            engine = self._session.get_bind().engine
            mine = current_organization(self._session)
            for organization_id in [mine] if mine else self.active_organizations():
                again.ask(engine, organization_id, oldest)

    def _erase_words(self, incident_id: str) -> None:
        self._session.execute(
            update(IncidentRecord)
            .where(IncidentRecord.id == incident_id, IncidentRecord.resolution.is_not(None))
            .values(resolution=_ERASED)
        )
        self._session.execute(
            update(IncidentEvidenceRecord)
            .where(IncidentEvidenceRecord.incident_id == incident_id)
            .values(note=None)
        )
        self._session.execute(
            update(AlertRecord)
            .where(
                AlertRecord.incident_id == incident_id,
                AlertRecord.status_reason.is_not(None),
                AlertRecord.status_reason.not_like("Closed with INC-%"),  # our own words
            )
            .values(status_reason=_ERASED)
        )
        for entry in self.activity(incident_id):
            if entry.author_email is None or entry.kind in ("created", "assigned"):
                continue  # our own words too
            entry.text = _ERASED if entry.kind == "note" else f"{entry.text.split(': ')[0]}"
        self._session.flush()

    def _by_incident(self, incident_ids: Collection[str]) -> dict[str, list[AlertRecord]]:
        found: dict[str, list[AlertRecord]] = {}
        for ids in _chunks(incident_ids):
            for row in self._alert_rows(AlertRecord.incident_id.in_(ids)):
                found.setdefault(str(row.alert.incident_id), []).append(row.alert)
        return found

    def named_by_people(self, incident_ids: Collection[str]) -> set[str]:
        """The incidents whose title is not the one their alerts give."""
        alerts = self._by_incident(incident_ids)
        named: set[str] = set()
        for ids in _chunks(incident_ids):
            for incident_id, now in self._session.execute(
                select(IncidentRecord.id, IncidentRecord.title).where(IncidentRecord.id.in_(ids))
            ):
                mine = alerts.get(incident_id)
                shown = [a for a in mine if a.status != "dismissed"] or mine if mine else None
                if not shown or now != title(shown):
                    named.add(incident_id)
        return named

    def recount(
        self,
        incident_ids: Collection[str],
        named: Collection[str],
        *,
        noticed: Callable[[datetime], datetime],
        purged: bool = False,
        **also: Any,
    ) -> Recounted:
        """Work out the incidents' own facts from the alerts they have now, but keep the titles of
        those `named` by people. DR-029 is one of these facts, though an alert: it is raised,
        brought up to date or taken back here, so it is right whatever changed and in any order.
        `noticed`: when something that happened at this moment was noticed. `purged`: data was
        deleted, so nothing that rested on it stays, whatever people made of it."""
        alerts = self._by_incident(incident_ids)
        before: dict[str, IncidentRecord] = {}
        for ids in _chunks(alerts):
            before.update(
                (i.id, i)
                for i in self._session.scalars(
                    select(IncidentRecord)
                    .where(IncidentRecord.id.in_(ids))
                    .execution_options(populate_existing=True)
                )
            )
        out = Recounted()
        chains = _Chains(self._composite_is_on(), noticed, purged)
        kept: dict[str, dict[str, Any]] = {}
        titled: dict[str, dict[str, Any]] = {}
        for incident_id, all_alerts in alerts.items():
            incident = before[incident_id]
            mine = chains.settle(incident, all_alerts)
            if not mine:
                continue
            values = {**facts_of(mine), **also}
            if "updated_at" in values:  # detection may have read the clock before somebody's change
                values["updated_at"] = max(values["updated_at"], incident.updated_at)
            if RANK[values["severity"]] > RANK[incident.severity] or (
                set(values["labels"]) - set(incident.labels)
            ):
                out.worse.add(incident_id)
            if incident_id in named:
                del values["title"]
                kept[incident_id] = values
            else:
                titled[incident_id] = values
            out.left.add(incident_id)
        organization_id = current_organization(self._session)
        self.add_alerts(chains.raised)
        self.change_each(AlertRecord, organization_id, chains.changed)
        self.delete_alerts(chains.gone)
        self.log_each(chains.entries)
        for changes in (kept, titled):
            self.change_each(IncidentRecord, organization_id, changes)
        out.empty = set(incident_ids) - out.left
        out.chained = {row["incident_id"] for row in chains.raised}
        out.worse |= out.chained
        return out

    def _composite_is_on(self) -> bool:
        enabled, _ = RuleSettingRepository(self._session).all().get(COMPOSITE.id, (None, None))
        return enabled is not False

    # Coverage -----------------------------------------------------------------------------------
    def _countable(self) -> ColumnElement[bool]:
        """How many people were registered, and when, is for those who may see them."""
        return EventRecord.action != PERSON_REGISTERED if self._hides else true()

    def surfaces_with_logs(
        self, organization_id: str, since: datetime, until: datetime
    ) -> set[str]:
        return set(
            self._session.scalars(
                select(EventRecord.surface)
                .where(
                    EventRecord.organization_id == organization_id,
                    EventRecord.ts >= since,
                    EventRecord.ts <= until,
                    self._countable(),
                )
                .distinct()
            )
        )

    def logs_since(self, since: datetime, until: datetime) -> list[LogKind]:
        """What arrived, by surface, kind of log and source."""
        rows = self._session.execute(
            select(
                EventRecord.surface,
                EventRecord.source_type,
                EventRecord.source_id,
                func.count(),
                func.max(EventRecord.ts, type_=EventRecord.ts.type),
            )
            .where(EventRecord.ts >= since, EventRecord.ts <= until, self._countable())
            .group_by(EventRecord.surface, EventRecord.source_type, EventRecord.source_id)
        )
        return [LogKind(*row) for row in rows]

    def alerts_by_technique(self, since: datetime) -> list[tuple[str, str, int]]:
        """(rule, its techniques, how many alerts with activity since then)"""
        rows = self._session.execute(
            select(AlertRecord.rule_id, AlertRecord.technique, func.count())
            .where(AlertRecord.last_seen >= since)
            .group_by(AlertRecord.rule_id, AlertRecord.technique)
        )
        return [(row[0], row[1], row[2]) for row in rows]

    def incident_surfaces(self, since: datetime) -> list[list[str]]:
        return list(
            self._session.scalars(
                select(IncidentRecord.surfaces).where(IncidentRecord.last_seen >= since)
            )
        )


class _Chains:
    """What becomes of DR-029 in the incidents of one recount."""

    def __init__(self, on: bool, noticed: Callable[[datetime], datetime], purged: bool) -> None:
        self._on, self._noticed, self._purged = on, noticed, purged
        self.raised: list[dict[str, Any]] = []
        self.changed: dict[str, dict[str, Any]] = {}
        self.gone: list[str] = []
        self.entries: list[tuple[IncidentRecord, ActivityKind, str, datetime, str | None]] = []

    def settle(self, incident: IncidentRecord, alerts: list[AlertRecord]) -> list[AlertRecord]:
        """The alerts the incident has afterwards."""
        old = next((a for a in alerts if a.rule_id == COMPOSITE.id), None)
        others = [a for a in alerts if a.rule_id != COMPOSITE.id]
        chain = find_chain(others)
        if old is None:
            if chain is None or not self._on or incident.status == "closed":
                return others
            row = chain_row(str(uuid4()), incident.id, others, chain, self._noticed(chain.fired_at))
            self.raised.append(row)
            minutes = f"data left {chain.minutes} min after the first compromise"  # and no names
            self._say(incident, f"{COMPOSITE.id} {COMPOSITE.name} raised: {minutes}", row)
            return [*others, AlertRecord(**row)]
        if chain is None:
            # People who acknowledged or dismissed it have judged it: what they did stays.
            if others and old.status != "open" and not self._purged:
                return alerts
            self.gone.append(old.id)
            if others:
                text = f"{COMPOSITE.id} {COMPOSITE.name} taken back: what is known now does not fit"
                self._say(incident, text, {"detected_at": self._noticed(old.fired_at)})
            return others
        if old.status == "dismissed" and not self._purged:
            return alerts
        values = chain_values(others, chain)
        if any(getattr(old, name) != value for name, value in values.items()):
            self.changed[old.id] = {**values, "updated_at": self._noticed(chain.fired_at)}
        stored = {c.key: getattr(old, c.key) for c in cast(Table, AlertRecord.__table__).columns}
        return [*others, AlertRecord(**{**stored, **values})]

    def _say(self, incident: IncidentRecord, text: str, row: dict[str, Any]) -> None:
        self.entries.append((incident, "alert", text, row["detected_at"], None))
