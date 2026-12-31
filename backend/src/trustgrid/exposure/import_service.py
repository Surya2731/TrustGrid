"""Import a list of infrastructure (TRM-12) or of candidates and contractors (IDN-13).

Same rules as the other imports: a row problem is skipped and reported, a file problem rejects the
file before anything is stored, strict mode rejects on any bad row, and importing the same file
again changes nothing. A changed row updates; one missing from a later file is kept, because a
file adds and updates, it does not remove.

A people import never touches what a person decided about somebody. It also writes one
`person_registered` event for each new person, and again when a fingerprint changed, so that
DR-027 can see two people who share one.
"""

import hashlib
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from typing import Any, Literal

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidFileError
from trustgrid.core.logging import get_logger
from trustgrid.db.exposure_repository import (
    PEOPLE_SOURCE,
    PERSON_REGISTERED,
    InfrastructureRepository,
    PeopleRepository,
)
from trustgrid.db.repositories import EventRepository, ImportRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.exposure.people import FingerprintKey, fingerprint_key
from trustgrid.exposure.rows import (
    ASSET_COLUMNS,
    ASSET_REQUIRED,
    PERSON_COLUMNS,
    PERSON_REQUIRED,
    SECRET_COLUMNS,
    ParsedRow,
    parse_asset,
    parse_person,
)
from trustgrid.exposure.words import same_key
from trustgrid.ingest.files import FileLimits, decode_upload, read_csv, read_json
from trustgrid.ingest.report import keep_report, make_report
from trustgrid.ingest.service import safe_filename
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface, Target
from trustgrid.schemas.imports import ImportFormat, ImportReport, ImportStatus, RowError

log = get_logger("trustgrid.imports")
PART = 4000  # rows in one transaction: well under a second of nobody else writing
PAUSE_SECONDS = 0.15  # between two parts; whoever waits for SQLite looks every tenth of a second
_FINGERPRINTS = tuple(stored for _, stored, _ in SECRET_COLUMNS.values())


@dataclass(frozen=True)
class Saved:
    created: int
    updated: int
    unchanged: int


def person_key(settings: Settings, session: Session) -> FingerprintKey:
    """The key of the organization that the import goes to."""
    return fingerprint_key(settings.jwt_secret.get_secret_value(), organization_for_insert(session))


def _changed(current: Any, fields: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in fields.items() if getattr(current, name) != value}


@dataclass(frozen=True)
class Part:
    """Rows that are written in one transaction."""

    created: int
    updated: int
    write: Callable[[], None]  # holds the lock only to write


@dataclass(frozen=True)
class Plan:
    """What an import will do, worked out in full before the first write: SQLite has one writer,
    and from a write until the commit nobody else can so much as sign in."""

    saved: Saved
    parts: Sequence[Part]


def _plan(
    repository: InfrastructureRepository | PeopleRepository,
    rows: Iterable[dict[str, Any]],
    now: datetime,
    synthetic: bool,
    event_of: Callable[[Any, dict[str, Any]], Event | None],
) -> Plan:
    """`event_of`: the event for a row; its first argument is the stored row, None for a new one."""
    new, changes, unchanged = _sorted_out(repository, rows, synthetic)
    work = [(None, fields, event_of(None, fields)) for fields in new]
    work += [(current, fields, event_of(current, fields)) for current, fields in changes]

    def write(some: list[tuple[Any, dict[str, Any], Event | None]]) -> None:
        # The events first: that looks up their ids, and nothing is written until it has.
        events = [event for _, _, event in some if event is not None]
        EventRepository(repository.session).insert_new(events)
        repository.add_many(
            [fields for current, fields, _ in some if current is None], synthetic=synthetic, now=now
        )
        repository.update_many(
            [(current.id, fields) for current, fields, _ in some if current is not None], now
        )

    parts = []
    for start in range(0, len(work), PART):
        some = work[start : start + PART]
        created = sum(current is None for current, _, _ in some)
        parts.append(Part(created, len(some) - created, partial(write, some)))
    return Plan(Saved(len(new), len(changes), unchanged), parts)


def plan_assets(
    session: Session, rows: Iterable[dict[str, Any]], now: datetime, *, synthetic: bool = False
) -> Plan:
    """Add and update assets by name."""
    return _plan(InfrastructureRepository(session), rows, now, synthetic, lambda _c, _f: None)


def plan_people(
    session: Session, rows: Iterable[dict[str, Any]], now: datetime, *, synthetic: bool = False
) -> Plan:
    """Add and update people by reference. A person and the event about them go together."""

    def event_of(current: Any, fields: dict[str, Any]) -> Event | None:
        if current is None:
            prints = {f: fields.get(f) for f in _FINGERPRINTS}
            return _registered(fields["reference"], prints, now, synthetic)
        if "synthetic" not in fields and not any(f in fields for f in _FINGERPRINTS):
            return None
        prints = {f: fields.get(f, getattr(current, f)) for f in _FINGERPRINTS}
        return _registered(current.reference, prints, now, synthetic)

    return _plan(PeopleRepository(session), rows, now, synthetic, event_of)


def save_assets(
    session: Session, rows: Iterable[dict[str, Any]], now: datetime, *, synthetic: bool = False
) -> Saved:
    """All of it in the caller's transaction, for the demo."""
    return _at_once(plan_assets(session, rows, now, synthetic=synthetic))


def save_people(
    session: Session, rows: Iterable[dict[str, Any]], now: datetime, *, synthetic: bool = False
) -> Saved:
    return _at_once(plan_people(session, rows, now, synthetic=synthetic))


def _at_once(plan: Plan) -> Saved:
    for part in plan.parts:
        part.write()
    return plan.saved


def _sorted_out(
    repository: InfrastructureRepository | PeopleRepository,
    rows: Iterable[dict[str, Any]],
    synthetic: bool,
) -> tuple[list[dict[str, Any]], list[tuple[Any, dict[str, Any]]], int]:
    """What is new, what changed and what did not. Generated and real data never mix: a real row
    takes the whole place of a generated one, with nothing invented left in it (not even what the
    demo decided about them), and a generated row never touches a real one."""
    existing = repository.existing()
    new, changes, unchanged = [], [], 0
    for row in rows:
        current = existing.get(same_key(row[repository.key]))
        if current is None:
            new.append(row)
            continue
        if current.synthetic and not synthetic:
            # All of it, also what looks the same now: somebody may review the generated person
            # before this is written, and that must not stay with the real one.
            changes.append((current, {**repository.defaults, **row, "synthetic": False}))
            continue
        if synthetic and not current.synthetic:
            unchanged += 1
            continue
        # Written CAND-9 once and cand-9 now: the first way stays.
        fields = {name: v for name, v in row.items() if name != repository.key}
        if changed := _changed(current, fields):
            changes.append((current, changed))
        else:
            unchanged += 1
    return new, changes, unchanged


def _registered(
    reference: str, fingerprints: dict[str, str | None], now: datetime, synthetic: bool
) -> Event:
    return Event(
        ts=now,
        source_type=SourceType.HR,
        source_id=PEOPLE_SOURCE,
        surface=Surface.HUMAN,
        actor=Actor(id=PEOPLE_SOURCE, type=ActorType.MACHINE, name="People import"),
        action=PERSON_REGISTERED,
        target=Target(type="person", id=reference),
        outcome=Outcome.SUCCESS,
        attributes={name: value for name, value in fingerprints.items() if value is not None},
        synthetic=synthetic,
    )


@dataclass(frozen=True)
class ReadFile:
    """A file that was checked and not stored yet."""

    started: datetime
    file_format: ImportFormat
    data: bytes
    file_hash: str | None
    total: int
    rows: list[dict[str, Any]]
    errors: list[RowError]
    neutralized: int


class ExposureImportService:
    def __init__(
        self, session: Session, settings: Settings, import_type: Literal["infrastructure", "people"]
    ) -> None:
        self._session = session
        self._settings = settings
        self._type = import_type

    def read(self, *, user_id: str, file_format: ImportFormat, data: bytes) -> ReadFile:
        """Check the file and turn it into rows. This is the slow part and changes nothing, so do
        it before taking a lock."""
        started = datetime.now(UTC)
        settings = self._settings
        limits = FileLimits(
            max_rows=settings.import_max_rows,
            max_columns=settings.import_max_columns,
            max_cell_chars=settings.import_max_cell_chars,
        )
        try:
            total, rows, errors, neutralized = self._read(data, file_format, limits)
        except InvalidFileError as error:
            log.warning("import_rejected", reason=error.details["reason"], user_id=user_id)  # type: ignore[index]
            raise
        return ReadFile(
            started, file_format, data, self._file_hash(data), total, rows, errors, neutralized
        )

    def store(
        self,
        file: ReadFile,
        *,
        user_id: str,
        filename: str | None,
        strict: bool,
        audit: Callable[[ImportReport, str, Saved | None], None],
    ) -> ImportReport:
        """Write what was read, and commit. A large file is committed in parts, so that others can
        write in between. `audit` then says with the first part that it started, so no change is
        ever unrecorded, and with the last how it ended; if it breaks off, what is really stored.
        The report comes with the last part too. The same file sent again finishes it."""
        errors = file.errors
        plan = Plan(Saved(0, 0, 0), [])
        status: ImportStatus
        if strict and errors:
            status = "rejected"
        else:
            make = plan_people if self._type == "people" else plan_assets
            plan = make(self._session, file.rows, file.started)
            status = "completed_with_errors" if errors else "completed"
        report = make_report(
            user_id=user_id,
            import_type=self._type,
            file_format=file.file_format,
            source_format="generic",
            source=None,
            data=file.data,
            filename=filename,
            strict=strict,
            started=file.started,
            status=status,
            total=file.total,
            errors=errors,
            failed_rows=len({e.row for e in errors}),
            created=plan.saved.created,
            updated=plan.saved.updated,
            unchanged=plan.saved.unchanged,
            neutralized=file.neutralized,
            max_errors_kept=self._settings.import_max_errors_kept,
            safe_name=safe_filename(filename),
            file_hash=file.file_hash,
        )
        stored = Saved(0, 0, plan.saved.unchanged)
        try:
            for number, part in enumerate(plan.parts):
                if number:
                    time.sleep(PAUSE_SECONDS)
                part.write()
                if part is plan.parts[-1]:
                    break  # committed below, together with the report
                if number == 0:
                    audit(report, "started", None)
                self._session.commit()
                stored = Saved(
                    stored.created + part.created, stored.updated + part.updated, stored.unchanged
                )
            report = report.model_copy(update={"finished_at": datetime.now(UTC)})
            keep_report(ImportRepository(self._session), report)
            audit(report, report.status, plan.saved)
            self._session.commit()
        except BaseException:
            self._session.rollback()
            if stored.created or stored.updated:
                self._broke_off(report, stored, audit)
            raise
        return report

    def _broke_off(
        self,
        report: ImportReport,
        stored: Saved,
        audit: Callable[[ImportReport, str, Saved | None], None],
    ) -> None:
        try:
            audit(report, "broken_off", stored)
            self._session.commit()
        except Exception as error:  # noqa: BLE001 - the first error is the one to report
            self._session.rollback()  # the audit log then says "started" and nothing after it
            log.error("import_outcome_not_recorded", kind=type(error).__name__)

    def _file_hash(self, data: bytes) -> str | None:
        """A plain hash of a file with one short row could be used to try out phone numbers, so
        the one that is kept for a people file needs the key as well."""
        if self._type != "people":
            return None
        digest = hashlib.sha256(data).hexdigest()
        return person_key(self._settings, self._session).of(f"file|{digest}")

    def _read(
        self, data: bytes, file_format: ImportFormat, limits: FileLimits
    ) -> tuple[int, list[dict[str, Any]], list[RowError], int]:
        parse: Callable[[int, dict[str, Any], FileLimits], ParsedRow]
        columns: tuple[str, ...]
        required: tuple[str, ...]
        if self._type == "people":
            person = person_key(self._settings, self._session)
            countries = PeopleRepository(self._session).countries()
            columns, required, key = PERSON_COLUMNS, PERSON_REQUIRED, "reference"

            def parse(number: int, raw: dict[str, Any], limits: FileLimits) -> ParsedRow:
                return parse_person(number, raw, limits, person, countries)
        else:
            columns, required, key = ASSET_COLUMNS, ASSET_REQUIRED, "name"
            parse = parse_asset
        text = decode_upload(data)
        records: Iterable[tuple[int, dict[str, Any] | None]]
        if file_format == "csv":
            _, records = read_csv(text, limits, required, known=frozenset(columns))
        else:
            records = read_json(text, limits)
        rows: list[dict[str, Any]] = []
        errors: list[RowError] = []
        seen: set[str] = set()
        total = neutralized = 0
        for number, record in records:
            total += 1
            if record is None:
                json = file_format == "json"
                errors.append(
                    RowError(
                        row=number,
                        field=None,
                        code="not_an_object" if json else "wrong_cell_count",
                        message="The item is not an object"
                        if json
                        else "The row has a different number of cells than the header",
                    )
                )
                continue
            parsed = parse(number, record, limits)
            if parsed.fields is None:
                errors.extend(parsed.errors)
            elif same_key(parsed.fields[key]) in seen:
                errors.append(
                    RowError(
                        row=number,
                        field=key,
                        code="duplicate_in_file",
                        message=f"This {key} appears more than once in the file",
                    )
                )
            else:
                seen.add(same_key(parsed.fields[key]))
                rows.append(parsed.fields)
                neutralized += parsed.neutralized
        return total, rows, errors, neutralized
