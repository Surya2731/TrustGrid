"""Validate one row of an HR roster file (IDN-12).

A roster says who works here and who left. It is personal data, so only what the checks need is
read: an employee id, a name, a way to match the person to an account (email and/or login), their
status, start and end dates, and a department. Any other column in the file (pay, address, health,
a manager) is ignored and never stored.

Same protections as the other files: text is trimmed, refused if it holds control or
direction-override characters, length-limited and formula-defused, and messages never echo the
submitted value.

Dates: `2026-11-01` is the whole day. An end date without a time means the end of that day, because
the last day of employment is still a working day. A date with a time must have a time zone.
"""

from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.identities import _Row
from trustgrid.schemas.imports import RowError

HR_COLUMNS = (
    "employee_id", "name", "email", "login", "status", "start_date", "end_date", "department",
)  # fmt: skip
HR_REQUIRED = ("employee_id", "name")
HR_STATUSES = ("active", "on_leave", "terminated")
_MAX_LENGTH = {"employee_id": 64, "name": 255, "email": 255, "login": 255, "department": 100}
_LOWER_CASE = ("email", "login")  # matched in lower case


@dataclass
class ParsedHr:
    """Fields the row provided; absent means "leave the stored value alone"."""

    fields: dict[str, Any]
    neutralized: int = 0


@dataclass
class HrRowResult:
    parsed: ParsedHr | None = None
    errors: list[RowError] = field(default_factory=list)


def _date(row: _Row, value: object, name: str, *, end_of_day: bool) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        text = value.strip()
        try:
            if len(text) == 10:
                day = date.fromisoformat(text)
                if end_of_day:
                    return datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=UTC)
                return datetime(day.year, day.month, day.day, tzinfo=UTC)
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = None
        if parsed is not None and parsed.utcoffset() is not None:
            return parsed.astimezone(UTC)
    row.fail(
        name,
        "invalid_date",
        f"{name} must be a date such as 2026-11-01, or a time with a time zone",
    )
    return None


def parse_hr(number: int, raw: dict[str, Any], limits: FileLimits) -> HrRowResult:
    row = _Row(number, limits)
    fields: dict[str, Any] = {}

    for name in HR_REQUIRED:
        value = raw.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            row.fail(name, "missing_field", f"{name} is required")
            continue
        cleaned = row.text(name, value, limit=min(_MAX_LENGTH[name], limits.max_cell_chars))
        if cleaned is not None:
            fields[name] = cleaned

    for name in ("email", "login", "department"):
        if name not in raw:
            continue
        value = raw[name]
        cleaned = (
            ""
            if value is None
            else row.text(name, value, limit=min(_MAX_LENGTH[name], limits.max_cell_chars))
        )
        if cleaned is None:
            continue
        if name in _LOWER_CASE:
            cleaned = cleaned.lower()
        fields[name] = cleaned or None

    if "status" in raw:
        value = raw["status"]
        word = "active" if value is None or value == "" else str(value).strip().lower()
        if isinstance(value, str | type(None)) and word in HR_STATUSES:
            fields["status"] = word
        else:
            row.fail("status", "invalid_value", "status must be active, on_leave or terminated")

    if "start_date" in raw:
        fields["start_date"] = _date(row, raw["start_date"], "start_date", end_of_day=False)
    if "end_date" in raw:
        fields["end_date"] = _date(row, raw["end_date"], "end_date", end_of_day=True)

    if not row.errors and not (fields.get("email") or fields.get("login")):
        row.fail(
            None,
            "no_match_key",
            "An email or a login is needed to match this person to their accounts",
        )

    if row.errors:
        return HrRowResult(errors=row.errors)
    return HrRowResult(ParsedHr(fields, row.neutralized))
