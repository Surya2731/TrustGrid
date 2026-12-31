"""Changing the reference lists (TEL-05). The caller commits."""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.core.errors import ConflictError, InvalidRequestError, NotFoundError
from trustgrid.db.models import ReferenceEntryRecord
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.detect.lists import LISTS, clean_value


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    try:
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC)
    except OverflowError:  # year 1 or 9999, moved by its time zone
        raise InvalidRequestError("This is not a usable date") from None


def _line(text: str | None) -> str | None:
    """One line of text with nothing invisible in it, or None when nothing is left."""
    if text is None:
        return None
    return " ".join("".join(c if c.isprintable() else " " for c in text).split()) or None


def _facts(entry: ReferenceEntryRecord) -> dict[str, object]:
    return {
        "list": entry.list_name,
        "value": entry.value,
        "scope": entry.scope,
        "starts_at": entry.starts_at,
        "ends_at": entry.ends_at,
        "note": entry.note,
    }


def add_entry(
    session: Session,
    list_name: str,
    value: str,
    *,
    scope: str | None = None,
    starts_at: datetime | None = None,
    ends_at: datetime | None = None,
    note: str | None = None,
    created_by: str | None = None,
) -> ReferenceEntryRecord:
    try:
        cleaned = clean_value(list_name, value)
    except ValueError as error:
        raise InvalidRequestError(str(error)) from None
    start, end = _utc(starts_at), _utc(ends_at)
    if start is not None and end is not None and end <= start:
        raise InvalidRequestError("The end must be after the start")
    if cleaned == "*" and end is None:
        raise InvalidRequestError("`*` alone matches everything, so it needs an end time")
    device = _line(scope)
    if scope is not None and device is None:
        raise InvalidRequestError("The device is empty")
    device = None if device is None else device.lower()
    if cleaned in LISTS[list_name].built_in:
        raise ConflictError("This value is built in and always on the list")
    repository = ReferenceRepository(session)
    if repository.has(list_name, cleaned, device, start, end):
        raise ConflictError("This value is already on the list")
    entry = repository.add(
        list_name,
        cleaned,
        scope=device,
        starts_at=start,
        ends_at=end,
        note=_line(note),
        created_by=created_by,
    )
    session.flush()
    record(
        session,
        "reference_list.entry_added",
        target_type="reference_entry",
        target_id=entry.id,
        after=_facts(entry),
        organization_id=entry.organization_id,
    )
    return entry


def remove_entry(session: Session, list_name: str, entry_id: str) -> None:
    repository = ReferenceRepository(session)
    entry = repository.one(list_name, entry_id)
    if entry is None:
        raise NotFoundError("No such entry on this list")
    before, organization_id = _facts(entry), entry.organization_id
    repository.remove(entry_id)
    record(
        session,
        "reference_list.entry_removed",
        target_type="reference_entry",
        target_id=entry_id,
        before=before,
        organization_id=organization_id,
    )
