"""Persistence for infrastructure, people risk and remote tools (TRM-11, TRM-12, IDN-13). It never
commits. The session decides which organizations are visible (db/tenancy.py)."""

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Sequence
from datetime import UTC, datetime
from typing import Any, NamedTuple, cast
from uuid import uuid4

from sqlalchemy import (
    ColumnElement,
    Table,
    and_,
    bindparam,
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from trustgrid.db.models import EventRecord, InfraAssetRecord, PersonRecord, VerificationRecord
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.exposure.words import same_key

PEOPLE_SOURCE = "people-import"  # what the events written by the people import are filed under
PERSON_REGISTERED = "person_registered"
_HIRING = "remote_hire"  # the kind of second-channel check that is about candidates
_CHUNK = 500  # values in one statement; SQLite limits how many it may hold

Model = type[InfraAssetRecord] | type[PersonRecord]


def _rowcount(session: Session, statement: Any) -> int:
    result = session.execute(statement, execution_options={"synchronize_session": False})
    return int(getattr(result, "rowcount", 0) or 0)


class _Keyed:
    """A table filled by imports, where one column names the row within its organization."""

    model: Model
    key: str
    defaults: dict[str, Any]

    def __init__(self, session: Session) -> None:
        self._session = session

    @property
    def session(self) -> Session:
        return self._session

    def existing(self) -> dict[str, Any]:
        """The rows of the organization an import goes to, by their key in any capitals. Plain
        rows: a session that had to watch fifty thousand objects would be slow."""
        mine = self.model.organization_id == organization_for_insert(self._session)
        rows = self._session.execute(select(*self.model.__table__.columns).where(mine))
        return {same_key(getattr(r, self.key)): r for r in rows}

    def add_many(
        self, items: Sequence[dict[str, Any]], *, synthetic: bool = False, now: datetime | None
    ) -> None:
        if not items:
            return
        moment = now or datetime.now(UTC)
        organization = organization_for_insert(self._session)
        self._session.execute(
            insert(cast(Table, self.model.__table__)),  # the table: no object for each row
            [
                {
                    **self.defaults,
                    **item,
                    "id": str(uuid4()),
                    "organization_id": organization,
                    "synthetic": synthetic,
                    "created_at": moment,
                    "updated_at": moment,
                }
                for item in items
            ],
        )

    def update_many(self, changes: Iterable[tuple[str, dict[str, Any]]], now: datetime) -> None:
        """Each change is (record id, the fields that changed). Rows with the same fields go in
        one statement. It names the table and not the class, so the organization is added here."""
        groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
        organization = organization_for_insert(self._session)
        for record_id, fields in changes:
            groups[tuple(sorted(fields))].append(
                {
                    **{f"new_{name}": value for name, value in fields.items()},
                    "new_updated_at": now,
                    "row_id": record_id,
                    "row_organization": organization,
                }
            )
        table = cast(Table, self.model.__table__)
        for names, rows in groups.items():
            values: dict[str, Any] = {
                name: bindparam(f"new_{name}") for name in (*names, "updated_at")
            }
            self._session.execute(
                update(table)
                .where(
                    table.c.id == bindparam("row_id"),
                    table.c.organization_id == bindparam("row_organization"),
                )
                .values(**values),
                rows,
            )
        self._session.expire_all()  # what was read before is out of date


class InfrastructureRepository(_Keyed):
    model = InfraAssetRecord
    key = "name"
    defaults = {
        "vendor": None, "product": None, "version": None, "address": None, "owner": None,
        "environment": None, "log_source_id": None, "known_exploited": [], "controls": [],
    }  # fmt: skip

    def all(self) -> list[InfraAssetRecord]:
        order = (func.lower(InfraAssetRecord.name), InfraAssetRecord.id)
        return list(self._session.execute(select(InfraAssetRecord).order_by(*order)).scalars())

    def last_events(
        self, sources: Collection[str]
    ) -> dict[tuple[str, str], dict[str | None, datetime]]:
        """(organization, source) -> each device it names, in lower case, and its newest event.
        None stands for the events that do not name a device."""
        found: dict[tuple[str, str], dict[str | None, datetime]] = defaultdict(dict)
        device = func.nullif(func.lower(EventRecord.device_id), "").label("device")
        for some in _chunks(sources):
            rows = self._session.execute(
                select(
                    EventRecord.organization_id,
                    EventRecord.source_id,
                    device,
                    func.max(EventRecord.ts),
                )
                .where(EventRecord.source_id.in_(some))
                .group_by(EventRecord.organization_id, EventRecord.source_id, "device")
            )
            for organization, source, name, newest in rows:
                found[(organization, source)][name] = newest
        return found

    def delete_all(self) -> int:
        return _rowcount(self._session, delete(InfraAssetRecord))

    def purge(self, *, synthetic: bool, source: str | None) -> None:
        """Only the generated ones: a real list has no source to name it by (like the roster), and
        is removed with DELETE /infrastructure."""
        if synthetic:
            _rowcount(
                self._session, delete(InfraAssetRecord).where(InfraAssetRecord.synthetic.is_(True))
            )


_JUDGED = (
    PersonRecord.id, PersonRecord.organization_id, PersonRecord.reference,
    PersonRecord.claimed_country, PersonRecord.seen_country, PersonRecord.timezone,
    PersonRecord.uses_vpn, PersonRecord.device_fingerprint, PersonRecord.phone_fingerprint,
    PersonRecord.payment_fingerprint, PersonRecord.resume_fingerprint, PersonRecord.review,
)  # fmt: skip


_PRINTS = (
    PersonRecord.device_fingerprint, PersonRecord.phone_fingerprint,
    PersonRecord.payment_fingerprint, PersonRecord.resume_fingerprint,
)  # fmt: skip


class PeopleRepository(_Keyed):
    model = PersonRecord
    key = "reference"
    defaults = {
        "kind": "candidate", "claimed_country": None, "seen_country": None, "timezone": None,
        "uses_vpn": None, "device_fingerprint": None, "phone_fingerprint": None,
        "payment_fingerprint": None, "resume_fingerprint": None, "review": "none",
        "review_note": None, "reviewed_by": None, "reviewed_at": None,
    }  # fmt: skip

    def for_judgement(self, organization_id: str | None = None) -> list[Any]:
        """Everybody, with only what the judgement looks at (so without names)."""
        statement = select(*_JUDGED).order_by(PersonRecord.reference, PersonRecord.id)
        if organization_id is not None:
            statement = statement.where(PersonRecord.organization_id == organization_id)
        return list(self._session.execute(statement))

    def like(self, person: PersonRecord) -> list[Any]:
        """This person, and whoever shares something with them: enough to judge one."""
        shared = [
            column == value
            for column in _PRINTS
            if (value := getattr(person, column.key)) is not None
        ]
        return list(
            self._session.execute(
                select(*_JUDGED).where(
                    PersonRecord.organization_id == person.organization_id,
                    or_(PersonRecord.id == person.id, *shared),
                )
            )
        )

    def countries(self) -> dict[str, str]:
        """Where the real people already on record say to be, by their reference in any capitals."""
        rows = self._session.execute(
            select(PersonRecord.reference, PersonRecord.claimed_country).where(
                PersonRecord.organization_id == organization_for_insert(self._session),
                PersonRecord.synthetic.is_(False),
                PersonRecord.claimed_country.is_not(None),
            )
        )
        return {same_key(reference): country for reference, country in rows if country}

    def by_ids(self, ids: Sequence[str]) -> list[PersonRecord]:
        rows = self._session.execute(select(PersonRecord).where(PersonRecord.id.in_(ids)))
        found = {r.id: r for r in rows.scalars()}
        return [found[i] for i in ids if i in found]

    def get(self, person_id: str) -> PersonRecord | None:
        return self._session.execute(
            select(PersonRecord).where(PersonRecord.id == person_id)
        ).scalar_one_or_none()

    def decide(self, person: PersonRecord, review: dict[str, Any]) -> bool:
        """Write down a review. False when the person that was read is not there any more: deleted,
        or a real person has taken the place of a generated one."""
        done = _rowcount(
            self._session,
            update(PersonRecord)
            .where(PersonRecord.id == person.id, PersonRecord.synthetic.is_(person.synthetic))
            .values(**review),
        )
        for name, value in review.items() if done else ():
            set_committed_value(person, name, value)
        return bool(done)

    def event_ids(self) -> list[str]:
        """The events that say they were registered."""
        return list(
            self._session.scalars(
                select(EventRecord.id).where(
                    EventRecord.action == PERSON_REGISTERED, EventRecord.source_id == PEOPLE_SOURCE
                )
            )
        )

    def delete_everybody(self) -> tuple[int, int]:
        """Everybody, the events that say they were registered (those hold the reference and the
        fingerprints too), and the checks about them. Returns how many people and checks."""
        checks = self._forget_checks()
        self._delete_events(EventRecord.source_id == PEOPLE_SOURCE)
        return _rowcount(self._session, delete(PersonRecord)), checks

    def purge(self, *, synthetic: bool, source: str | None) -> int:
        """The generated people, or the real ones when the dataset that is purged is the one their
        events are filed under. The events themselves are removed by the purge. Returns how many
        checks went with them."""
        if not synthetic and source != PEOPLE_SOURCE:
            return 0
        mine = PersonRecord.synthetic.is_(synthetic)
        checks = self._forget_checks(mine)
        _rowcount(self._session, delete(PersonRecord).where(mine))
        return checks

    def _forget_checks(self, *where: Any) -> int:
        """Delete the second-channel checks (RSP-08) about people who are about to be deleted. The
        subject is what somebody typed, in any capitals: a reference, or a name. A name only counts
        for a hiring check. The others are mostly about employees, who can have the same name."""
        checks = self._session.execute(
            select(
                VerificationRecord.id,
                VerificationRecord.organization_id,
                VerificationRecord.subject,
                VerificationRecord.request_type,
            )
        ).all()
        if not checks:
            return 0
        people = self._session.execute(
            select(PersonRecord.organization_id, PersonRecord.reference, PersonRecord.name).where(
                *where
            )
        )
        references, names = set(), set()
        for organization, reference, name in people:
            references.add((organization, same_key(reference)))
            names.add((organization, same_key(name)))
        about = [
            i
            for i, organization, subject, kind in checks
            if (key := (organization, same_key(subject))) in references
            or (kind == _HIRING and key in names)
        ]
        return sum(
            _rowcount(
                self._session, delete(VerificationRecord).where(VerificationRecord.id.in_(some))
            )
            for some in _chunks(about)
        )

    def _delete_events(self, *where: Any) -> None:
        _rowcount(
            self._session,
            delete(EventRecord).where(EventRecord.action == PERSON_REGISTERED, *where),
        )


class ToolEvent(NamedTuple):
    organization_id: str
    ts: datetime
    action: str
    actor_name: str
    device_id: str
    target_id: str | None
    image: str | None


_INSTALLED = "software_installed"
_RAN = ("process_create", "network_connection")


class EndpointRepository:
    """What endpoint logs say about programs (TRM-11)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def programs(self, since: datetime) -> tuple[Iterator[str], Iterator[str]]:
        """Every program that ran and every product that was installed, once each. There are far
        fewer of them than events, so they are matched first."""
        image = EventRecord.attributes["image"].as_string()
        ran = select(image).where(*_endpoint(since), EventRecord.action.in_(_RAN)).distinct()
        installed = (
            select(EventRecord.target_id)
            .where(*_endpoint(since), EventRecord.action == _INSTALLED)
            .distinct()
        )
        return (
            (str(i) for i in self._session.scalars(ran) if i),
            (str(t) for t in self._session.scalars(installed) if t),
        )

    def uses(
        self, images: Collection[str], products: Collection[str], since: datetime, limit: int
    ) -> tuple[list[ToolEvent], bool]:
        """The newest events about these programs and products, and whether older ones were left
        out. An event that does not say which device it was on cannot be judged and is not read."""
        image = EventRecord.attributes["image"].as_string()
        found: list[ToolEvent] = []
        parts = [
            and_(EventRecord.action.in_(_RAN), image.in_(some)) for some in _chunks(images)
        ] + [
            and_(EventRecord.action == _INSTALLED, EventRecord.target_id.in_(some))
            for some in _chunks(products)
        ]
        for part in parts:
            rows = self._session.execute(
                select(
                    EventRecord.organization_id,
                    EventRecord.ts,
                    EventRecord.action,
                    EventRecord.actor_name,
                    EventRecord.device_id,
                    EventRecord.target_id,
                    image,
                )
                .where(*_endpoint(since), EventRecord.device_id.is_not(None), part)
                .order_by(EventRecord.ts.desc(), EventRecord.id.desc())
                .limit(limit + 1)
            )
            found.extend(ToolEvent(*row) for row in rows)
        found.sort(key=lambda e: e.ts, reverse=True)
        return found[:limit], len(found) > limit

    def hosts(self, since: datetime) -> int:
        """How many devices sent any endpoint log."""
        devices = (
            select(EventRecord.organization_id, func.lower(EventRecord.device_id))
            .where(*_endpoint(since), EventRecord.device_id.is_not(None))
            .distinct()
        )
        return self._session.scalar(select(func.count()).select_from(devices.subquery())) or 0


def _endpoint(since: datetime) -> tuple[ColumnElement[bool], ...]:
    return EventRecord.ts >= since, EventRecord.source_type == "endpoint"


def _chunks(values: Collection[str]) -> list[list[str]]:
    every = sorted(set(values))
    return [every[n : n + _CHUNK] for n in range(0, len(every), _CHUNK)]
