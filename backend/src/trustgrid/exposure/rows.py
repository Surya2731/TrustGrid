"""Validate one row of an infrastructure file (TRM-12) or a people file (IDN-13).

Same protections as the other files: text is trimmed, refused if it holds control or
direction-override characters, length-limited and formula-defused, and a message never repeats
what was submitted. A column that is not listed here is ignored and never stored.

Of a person, device, phone, payment account and resume text leave this module only as
fingerprints. That is the reason nothing here keeps the row, and no error may quote it.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from trustgrid.exposure.infrastructure import CONTROLS
from trustgrid.exposure.infrastructure import KINDS as ASSET_KINDS
from trustgrid.exposure.people import (
    KINDS,
    Field,
    FingerprintKey,
    country_zones,
    fingerprint,
    known_zone,
)
from trustgrid.exposure.words import same_key, says_nothing
from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.identities import _Row
from trustgrid.schemas.imports import RowError

ASSET_TEXT = {
    "vendor": 120, "product": 120, "version": 64, "address": 255, "owner": 255,
    "environment": 64, "log_source_id": 128,
}  # fmt: skip
ASSET_REQUIRED = ("name", "kind", "internet_facing")
ASSET_COLUMNS = (*ASSET_REQUIRED, *ASSET_TEXT, "known_exploited", "controls")

SECRET_COLUMNS: dict[str, tuple[Field, str, int]] = {  # column: (field, stored as, longest)
    "device_id": ("device", "device_fingerprint", 255),
    "phone": ("phone", "phone_fingerprint", 255),
    "payment_account": ("payment", "payment_fingerprint", 255),
    "resume_text": ("resume", "resume_fingerprint", 100_000),
}
PERSON_REQUIRED = ("reference", "name")
PERSON_COLUMNS = (
    *PERSON_REQUIRED, "kind", "claimed_country", "seen_country", "timezone", "uses_vpn",
    *SECRET_COLUMNS,
)  # fmt: skip
_COUNTRY_ALIASES = {"UK": "GB", "EL": "GR"}
_VULNERABILITY = re.compile(r"[A-Za-z][A-Za-z0-9._-]{2,63}", re.ASCII)
_SEPARATORS = re.compile(r"[\s,;]+")
_MOST = 50  # entries in one list
_TRUE = {"true", "1", "yes", "y"}
_FALSE = {"false", "0", "no", "n"}


@dataclass
class ParsedRow:
    """Fields the row provided; absent means "leave the stored value alone"."""

    fields: dict[str, Any] | None = None  # None: refused, see errors
    neutralized: int = 0
    errors: list[RowError] = field(default_factory=list)


def _blank(value: object) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _text(row: _Row, raw: dict[str, Any], name: str, limit: int, *, required: bool = False) -> Any:
    if _blank(raw.get(name)):
        if required:
            row.fail(name, "missing_field", f"{name} is required")
        return None
    return row.text(name, raw[name], limit=min(limit, row.limits.max_cell_chars))


def _flag(row: _Row, raw: dict[str, Any], name: str) -> bool | None:
    value = raw.get(name)
    word = value.strip().lower() if isinstance(value, str) else value
    if isinstance(word, bool):
        return word
    if isinstance(word, str) and word in _TRUE | _FALSE:
        return word in _TRUE
    if word is not None and word != "":
        row.fail(name, "invalid_value", f"{name} must be true or false")
    return None


def _word(row: _Row, raw: dict[str, Any], name: str, known: tuple[str, ...]) -> str | None:
    value = raw.get(name)
    word = value.strip().lower() if isinstance(value, str) else value
    if isinstance(word, str) and word in known:
        return word
    row.fail(name, "invalid_value", f"{name} must be one of: {', '.join(known)}")
    return None


def _list(
    row: _Row, raw: dict[str, Any], name: str, fits: Callable[[str], str | None], says: str
) -> list[str]:
    value = raw.get(name)
    if value is None:
        return []
    pieces = [value] if isinstance(value, str) else value
    if not isinstance(pieces, list) or not all(isinstance(p, str) for p in pieces):
        row.fail(name, "invalid_value", f"{name} must be text or a list of text")
        return []
    words = [w for piece in pieces for w in _SEPARATORS.split(piece) if w]
    if len(words) > _MOST:
        row.fail(name, "too_many", f"{name} lists more than {_MOST} entries")
        return []
    kept = [fits(w) for w in words]
    if None in kept:
        row.fail(name, "invalid_value", says)
        return []
    return list(dict.fromkeys(k for k in kept if k is not None))


def _control(word: str) -> str | None:
    name = word.lower().replace("-", "_")
    return name if name in CONTROLS else None


def _vulnerability(word: str) -> str | None:
    return word.upper() if _VULNERABILITY.fullmatch(word) else None


def _done(row: _Row, fields: dict[str, Any]) -> ParsedRow:
    if row.errors:
        return ParsedRow(None, 0, row.errors)
    return ParsedRow(fields, row.neutralized)


def parse_asset(number: int, raw: dict[str, Any], limits: FileLimits) -> ParsedRow:
    row = _Row(number, limits)
    fields: dict[str, Any] = {"name": _text(row, raw, "name", 255, required=True)}
    if _blank(raw.get("kind")):
        row.fail("kind", "missing_field", "kind is required")
    else:
        fields["kind"] = _word(row, raw, "kind", ASSET_KINDS)
    if _blank(raw.get("internet_facing")):  # never guessed: a wrong "no" would hide a risk
        row.fail("internet_facing", "missing_field", "internet_facing is required: true or false")
    else:
        fields["internet_facing"] = _flag(row, raw, "internet_facing")
    for name, limit in ASSET_TEXT.items():
        if name in raw:
            text = _text(row, raw, name, limit)
            nothing = name in ("owner", "log_source_id") and says_nothing(text or "")
            fields[name] = None if nothing else text  # "N/A" is not an owner
    if "known_exploited" in raw:
        fields["known_exploited"] = _list(
            row, raw, "known_exploited", _vulnerability,
            "known_exploited must be ids such as CVE-2024-0001",
        )  # fmt: skip
    if "controls" in raw:
        fields["controls"] = _list(
            row, raw, "controls", _control, f"controls must be among: {', '.join(CONTROLS)}"
        )
    return _done(row, fields)


def parse_person(
    number: int,
    raw: dict[str, Any],
    limits: FileLimits,
    key: FingerprintKey,
    countries: Mapping[str, str] | None = None,
) -> ParsedRow:
    """`countries`: where the people already on record say to be, by `same_key` of the reference. A
    phone number without a country code needs it when the file leaves that column out."""
    row = _Row(number, limits)
    fields: dict[str, Any] = {
        "reference": _text(row, raw, "reference", 64, required=True),
        "name": _text(row, raw, "name", 255, required=True),
    }
    if not _blank(raw.get("kind")):
        fields["kind"] = _word(row, raw, "kind", KINDS)
    for name in ("claimed_country", "seen_country"):
        if name not in raw:
            continue
        value = raw[name]
        code = value.strip().upper() if isinstance(value, str) else value
        code = _COUNTRY_ALIASES.get(code, code) if isinstance(code, str) else code
        if _blank(value):
            fields[name] = None
        elif isinstance(code, str) and code in country_zones():
            fields[name] = code
        else:
            row.fail(name, "invalid_value", f"{name} must be a two-letter country code, such as US")
    if "timezone" in raw:
        zone = _text(row, raw, "timezone", 64)
        if zone is not None and not known_zone(zone):
            row.fail(
                "timezone", "invalid_value", "timezone must be a name such as America/New_York"
            )
        fields["timezone"] = zone
    if "uses_vpn" in raw:
        fields["uses_vpn"] = _flag(row, raw, "uses_vpn")
    country = fields.get("claimed_country")
    if "claimed_country" not in raw and fields["reference"]:
        country = (countries or {}).get(same_key(fields["reference"]))
    for column, (what, stored, limit) in SECRET_COLUMNS.items():
        if column not in raw:
            continue
        value = raw[column]
        if isinstance(value, int) and not isinstance(value, bool):
            value = str(value)  # a phone number written as a number in JSON
        if _blank(value):
            fields[stored] = None
        elif not isinstance(value, str):
            row.fail(column, "invalid_value", f"{column} must be text")
        elif len(value) > limit:
            row.fail(column, "too_long", f"{column} is longer than {limit:,} characters")
        else:
            fields[stored] = fingerprint(key, what, value, country)
    return _done(row, fields)
