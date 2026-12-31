"""Validate one row of an integrations file (TRM-01): an app, OAuth grant or API key.

One row is one integration, named by the system the list came from (`source`) and its id there
(`external_id`: a client id or key id, never a secret). It says which vendor it belongs to, what it
is called, its kind, who owns it, who granted it and when, when it was last used, whether it is
enabled, and the scopes it holds. Scopes can be separated by spaces, commas, semicolons or lines
in one cell, or be a list in JSON.

Same protections as the other files: text is trimmed, refused if it holds control or
direction-override characters, length-limited and formula-defused, and messages never echo the
submitted value. A value that looks like a secret in place of the key's id is refused. Any column
that is not listed here (a client secret, notes) is ignored and never stored.

last_used has three meanings, as for permissions: a time means used then; a blank cell means the
source reports use and there was none; no such column means use is not reported.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.identities import _Row, _timestamp
from trustgrid.ingest.permissions import looks_like_secret
from trustgrid.schemas.imports import RowError

INTEGRATION_COLUMNS = (
    "source", "external_id", "vendor", "name", "kind", "owner", "granted_by", "granted_at",
    "last_used", "enabled", "scopes", "used_scopes", "users", "can_create",
)  # fmt: skip
INTEGRATION_REQUIRED = ("source", "external_id", "vendor", "name")
INTEGRATION_KINDS = ("oauth_app", "api_key", "service_principal", "connector", "webhook", "other")
MAX_SCOPES = 100
MAX_USERS = 1000
MAX_CREATED = 100
_MAX_LENGTH = {
    "source": 64,
    "external_id": 255,
    "vendor": 255,
    "name": 255,
    "owner": 255,
    "granted_by": 255,
    "scope": 255,
    "user": 255,
    "created": 255,
}
_SEPARATORS = re.compile(r"[\s,;]+")
_TRUE_WORDS = {"true", "1", "yes", "y"}
_FALSE_WORDS = {"false", "0", "no", "n"}


@dataclass
class ParsedIntegration:
    """Fields the row provided; absent means "leave the stored value alone"."""

    fields: dict[str, Any]
    neutralized: int = 0


@dataclass
class IntegrationRowResult:
    parsed: ParsedIntegration | None = None
    errors: list[RowError] = field(default_factory=list)


def _tokens(
    row: _Row, value: object, limits: FileLimits, name: str, limit: int, item: str
) -> list[str] | None:
    """A list in one cell (separated by spaces, commas, semicolons or lines) or a list of text,
    each item checked like any text and repeats dropped. None after recording an error."""
    if value is None:
        return []
    if isinstance(value, str):
        pieces = [value]
    elif isinstance(value, list) and all(isinstance(v, str) for v in value):
        pieces = [str(v) for v in value]
    else:
        row.fail(name, "invalid_value", f"{name} must be text or a list of text")
        return None
    tokens = [t for piece in pieces for t in _SEPARATORS.split(piece.strip()) if t]
    if len(tokens) > limit:
        row.fail(name, "too_many", f"{name} lists more than {limit} entries")
        return None
    cleaned: list[str] = []
    for token in tokens:
        text = row.text(name, token, limit=min(_MAX_LENGTH[item], limits.max_cell_chars))
        if text is None:
            return None
        if text not in cleaned:
            cleaned.append(text)
    return cleaned


def parse_integration(number: int, raw: dict[str, Any], limits: FileLimits) -> IntegrationRowResult:
    row = _Row(number, limits)
    fields: dict[str, Any] = {}

    for name in INTEGRATION_REQUIRED:
        value = raw.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            row.fail(name, "missing_field", f"{name} is required")
            continue
        cleaned = row.text(name, value, limit=min(_MAX_LENGTH[name], limits.max_cell_chars))
        if cleaned is not None:
            fields[name] = cleaned
    identifier = fields.get("external_id")
    if identifier is not None and looks_like_secret(identifier):
        row.fail(
            "external_id",
            "looks_like_secret",
            "external_id looks like a secret: send the app's or key's id, never the secret",
        )
        del fields["external_id"]

    for name in ("owner", "granted_by"):
        if name not in raw:
            continue
        value = raw[name]
        if value is None or (isinstance(value, str) and not value.strip()):
            fields[name] = None
            continue
        cleaned = row.text(name, value, limit=min(_MAX_LENGTH[name], limits.max_cell_chars))
        if cleaned is not None:
            fields[name] = cleaned

    if "kind" in raw:
        value = raw["kind"]
        word = value.strip().lower() if isinstance(value, str) else value
        if word in INTEGRATION_KINDS:
            fields["kind"] = word
        elif value is not None and word != "":
            row.fail(
                "kind", "invalid_value", "kind must be one of: " + ", ".join(INTEGRATION_KINDS)
            )

    for name in ("granted_at", "last_used"):
        if name in raw:
            fields[name] = _timestamp(row, raw[name], name)
    if "last_used" in raw:
        fields["usage_known"] = True

    if "enabled" in raw:
        value = raw["enabled"]
        lowered = value.strip().lower() if isinstance(value, str) else value
        if value is None or lowered == "":
            fields["enabled"] = True
        elif isinstance(value, bool):
            fields["enabled"] = value
        elif lowered in _TRUE_WORDS:
            fields["enabled"] = True
        elif lowered in _FALSE_WORDS:
            fields["enabled"] = False
        else:
            row.fail("enabled", "invalid_value", "enabled must be true or false")

    # used_scopes: a list means those were seen in use, a blank cell that none were, and no
    # column that the source does not report it
    for name, limit, item in (
        ("scopes", MAX_SCOPES, "scope"),
        ("used_scopes", MAX_SCOPES, "scope"),
        ("users", MAX_USERS, "user"),
        ("can_create", MAX_CREATED, "created"),
    ):
        if name in raw:
            values = _tokens(row, raw[name], limits, name, limit, item)
            if values is not None:
                fields[name] = values

    if row.errors:
        return IntegrationRowResult(errors=row.errors)
    return IntegrationRowResult(ParsedIntegration(fields, row.neutralized))
