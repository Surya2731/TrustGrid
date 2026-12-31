"""Validate one identity record from an uploaded file (FND-09).

Rules that protect the application: every text value is trimmed, rejected if it holds control or
bidirectional-override characters (which can disguise a name on screen), length-limited, and
formula-defused. Error messages name the field and the reason, never the submitted value.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from trustgrid.ingest.files import KNOWN_COLUMNS, REQUIRED_COLUMNS, FileLimits
from trustgrid.ingest.sanitize import neutralize
from trustgrid.schemas.identity import IdentityClass
from trustgrid.schemas.imports import RowError

_BAD_CHARS = re.compile(
    # control characters, changes of direction, and halves of a character (JSON can carry one, a
    # database cannot store it); raw: escapes, not characters
    r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_TRUE = {"true", "1", "yes", "y"}
_FALSE = {"false", "0", "no", "n"}
_MAX_LENGTH = {"source": 64, "external_id": 255, "name": 255, "owner": 255}
_MAX_DEPTH = 4


@dataclass
class ParsedIdentity:
    """Fields the row provided (absent means "leave the stored value alone") plus extras."""

    fields: dict[str, Any]
    extras: dict[str, Any] | None
    neutralized: int = 0


@dataclass
class RowResult:
    parsed: ParsedIdentity | None = None
    errors: list[RowError] = field(default_factory=list)


class _Row:
    def __init__(self, number: int, limits: FileLimits) -> None:
        self.number = number
        self.limits = limits
        self.errors: list[RowError] = []
        self.neutralized = 0

    def fail(self, name: str | None, code: str, message: str) -> None:
        self.errors.append(RowError(row=self.number, field=name, code=code, message=message))

    def text(self, name: str, value: object, *, limit: int) -> str | None:
        """A cleaned text value, or None after recording an error."""
        if not isinstance(value, str):
            self.fail(name, "invalid_value", f"{name} must be text")
            return None
        cleaned = value.strip()
        if _BAD_CHARS.search(cleaned):
            self.fail(name, "control_character", f"{name} contains control characters")
            return None
        cleaned, changed = neutralize(cleaned)
        self.neutralized += changed
        if len(cleaned) > limit:
            self.fail(name, "too_long", f"{name} is longer than {limit} characters")
            return None
        return cleaned


def _depth(value: object) -> int:
    if isinstance(value, dict):
        return 1 + max((_depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((_depth(v) for v in value), default=0)
    return 0


def _clean_nested(row: _Row, name: str, value: object, depth: int = 0) -> object:
    """Defuse and check strings inside a JSON structure; returns the cleaned structure."""
    if isinstance(value, str):
        cleaned = row.text(name, value, limit=row.limits.max_cell_chars)
        return "" if cleaned is None else cleaned
    if isinstance(value, dict):
        if any(_BAD_CHARS.search(str(k)) for k in value):
            row.fail(name, "control_character", f"{name} contains control characters")
            return {}
        return {str(k): _clean_nested(row, name, v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_nested(row, name, v, depth + 1) for v in value]
    return value


def _extra(row: _Row, name: str, value: object) -> object:
    if isinstance(value, (dict, list)):
        if _depth(value) > _MAX_DEPTH:
            row.fail(name, "invalid_value", f"{name} is nested too deeply")
            return None
        if len(json.dumps(value)) > row.limits.max_cell_chars:
            row.fail(
                name, "too_long", f"{name} is longer than {row.limits.max_cell_chars} characters"
            )
            return None
        return _clean_nested(row, name, value)
    if isinstance(value, str):
        return row.text(name, value, limit=row.limits.max_cell_chars)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    row.fail(name, "invalid_value", f"{name} has an unsupported type")
    return None


def _boolean(row: _Row, value: object) -> bool | None:
    if value is None or value == "":
        return True
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUE or lowered == "":
            return True
        if lowered in _FALSE:
            return False
    row.fail("enabled", "invalid_value", "enabled must be true or false")
    return None


def _timestamp(row: _Row, value: object, field: str = "last_login") -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            parsed = None
        if parsed is not None and parsed.utcoffset() is not None:
            return parsed
    row.fail(
        field,
        "invalid_date",
        f"{field} must be an ISO 8601 time with a timezone, such as 2026-03-02T10:00:00Z",
    )
    return None


def _identity_class(row: _Row, value: object) -> IdentityClass | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            return IdentityClass(value.strip().lower())
        except ValueError:
            pass
    row.fail(
        "identity_class",
        "invalid_value",
        "identity_class must be human, machine, ai_agent or shadow",
    )
    return None


def parse_identity(number: int, raw: dict[str, Any], limits: FileLimits) -> RowResult:
    row = _Row(number, limits)
    fields: dict[str, Any] = {}

    for name in REQUIRED_COLUMNS:
        value = raw.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            row.fail(name, "missing_field", f"{name} is required")
            continue
        cleaned = row.text(name, value, limit=min(_MAX_LENGTH[name], limits.max_cell_chars))
        if cleaned is not None:
            fields[name] = cleaned

    if "owner" in raw:
        owner = raw["owner"]
        fields["owner"] = (
            None
            if owner is None or owner == ""
            else row.text("owner", owner, limit=min(_MAX_LENGTH["owner"], limits.max_cell_chars))
        )
    if "identity_class" in raw:
        fields["identity_class"] = _identity_class(row, raw["identity_class"])
    if "enabled" in raw:
        fields["enabled"] = _boolean(row, raw["enabled"])
    if "last_login" in raw:
        fields["last_login"] = _timestamp(row, raw["last_login"])
    if "account_created" in raw:
        fields["account_created"] = _timestamp(row, raw["account_created"], "account_created")

    extra_names = [name for name in raw if name not in KNOWN_COLUMNS]
    if any(_BAD_CHARS.search(name) for name in extra_names):
        row.fail(None, "control_character", "A column name contains control characters")
        return RowResult(errors=row.errors)
    extras = {name: _extra(row, name, raw[name]) for name in extra_names} if extra_names else None

    if row.errors:
        return RowResult(errors=row.errors)
    return RowResult(parsed=ParsedIdentity(fields, extras, row.neutralized))
