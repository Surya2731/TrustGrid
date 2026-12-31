"""Validate one row of a permissions file (IDN-04).

Each row says that an identity (named by its source and external id, as imported earlier) holds a
permission, optionally over a scope, since when, and when it was last used. Same protections as
identity rows: text is trimmed, refused if it holds control or direction-override characters,
length-limited and formula-defused, and messages never echo the submitted value.

last_used has three meanings, which matter to the analysis: a time means used then; a blank cell
means the source reports use and there was none; no such column means use is not reported.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from trustgrid.identity.reuse import environment_of
from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.identities import _Row, _timestamp
from trustgrid.schemas.credential import CREDENTIAL_TYPES
from trustgrid.schemas.imports import RowError
from trustgrid.schemas.mfa import MFA_METHODS

PERMISSION_COLUMNS = ("source", "external_id", "permission", "scope", "granted_at", "last_used")
PERMISSION_REQUIRED = ("source", "external_id", "permission")
ROLE_COLUMNS = ("source", "external_id", "role", "scope", "granted_at", "expires_at", "last_used")
ROLE_REQUIRED = ("source", "external_id", "role")
CREDENTIAL_COLUMNS = (
    "source", "external_id", "credential_id", "type", "issued_at", "last_used", "active",
    "fingerprint", "environment",
)  # fmt: skip
CREDENTIAL_REQUIRED = ("source", "external_id", "credential_id")
MFA_COLUMNS = ("source", "external_id", "method", "active")
MFA_REQUIRED = ("source", "external_id", "method")
_MAX_LENGTH = {
    "source": 64,
    "external_id": 255,
    "permission": 255,
    "role": 255,
    "scope": 255,
    "credential_id": 128,
    "method": 32,
    "environment": 32,
}


@dataclass
class ParsedPermission:
    """Fields the row provided; absent means "leave the stored value alone"."""

    fields: dict[str, Any]
    neutralized: int = 0


@dataclass
class PermissionRowResult:
    parsed: ParsedPermission | None = None
    errors: list[RowError] = field(default_factory=list)


def _parse_grant(
    number: int,
    raw: dict[str, Any],
    limits: FileLimits,
    name_field: str,
    date_fields: tuple[str, ...],
    refine: Callable[[_Row, dict[str, Any], dict[str, Any]], None] | None = None,
) -> PermissionRowResult:
    row = _Row(number, limits)
    fields: dict[str, Any] = {}
    max_length = _MAX_LENGTH

    for name in ("source", "external_id", name_field):
        value = raw.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            row.fail(name, "missing_field", f"{name} is required")
            continue
        cleaned = row.text(name, value, limit=min(max_length[name], limits.max_cell_chars))
        if cleaned is not None:
            fields[name] = cleaned

    if "scope" in raw:
        value = raw["scope"]
        cleaned = (
            ""
            if value is None
            else row.text("scope", value, limit=min(max_length["scope"], limits.max_cell_chars))
        )
        if cleaned is not None:
            fields["scope"] = cleaned
    for name in date_fields:
        if name in raw:
            fields[name] = _timestamp(row, raw[name], name)
    if "last_used" in raw:
        fields["usage_known"] = True
    if refine is not None:
        refine(row, raw, fields)

    if row.errors:
        return PermissionRowResult(errors=row.errors)
    return PermissionRowResult(ParsedPermission(fields, row.neutralized))


def parse_permission(number: int, raw: dict[str, Any], limits: FileLimits) -> PermissionRowResult:
    return _parse_grant(number, raw, limits, "permission", ("granted_at", "last_used"))


def parse_role(number: int, raw: dict[str, Any], limits: FileLimits) -> PermissionRowResult:
    """One row of a roles file (IDN-05). expires_at blank means the role never expires."""
    return _parse_grant(number, raw, limits, "role", ("granted_at", "expires_at", "last_used"))


# Credentials (IDN-06) -----------------------------------------------------------------------------
_SECRET_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "sk-", "sk_live_",
    "glpat-", "AIza",
)  # fmt: skip
_AWS_SECRET_SHAPE = re.compile(r"^[A-Za-z0-9/+]{40}$")
_TRUE_WORDS = {"true", "1", "yes", "y"}
_FALSE_WORDS = {"false", "0", "no", "n"}


def looks_like_secret(value: str) -> bool:
    """Best effort: does this look like a secret rather than an identifier? Only identifiers
    (a key's id, a label, a thumbprint) belong in a credentials file; a secret that slips in
    would be stored and shown. Catches common token prefixes, JSON web tokens and the shape of
    an AWS secret access key (40 characters of mixed case, digits and /+). It cannot catch
    everything, so the documentation says never to put secrets in the file."""
    if value.startswith(_SECRET_PREFIXES):
        return True
    if value.startswith("eyJ") and value.count(".") == 2:
        return True
    return bool(
        _AWS_SECRET_SHAPE.match(value)
        and any(c.islower() for c in value)
        and any(c.isupper() for c in value)
        and any(c.isdigit() for c in value)
    )


def _read_active(row: _Row, raw: dict[str, Any], fields: dict[str, Any]) -> None:
    if "active" in raw:
        value = raw["active"]
        lowered = value.strip().lower() if isinstance(value, str) else value
        if value is None or lowered == "":
            fields["active"] = True
        elif isinstance(value, bool):
            fields["active"] = value
        elif lowered in _TRUE_WORDS:
            fields["active"] = True
        elif lowered in _FALSE_WORDS:
            fields["active"] = False
        else:
            row.fail("active", "invalid_value", "active must be true or false")


_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
_HEX = re.compile(r"^[0-9a-f]+$")


def _clean_fingerprint(value: str) -> str | None:
    """A hash of a secret as lower-case hex, or None if it is not one. Accepts md5, sha1, sha256
    or sha512 as hex, with or without a matching `algorithm:` prefix. Anything else (a password,
    a token, text of the wrong length) is refused, so a secret cannot be stored by mistake."""
    text = value.strip().lower()
    algorithm, _, rest = text.partition(":")
    if rest:
        if algorithm not in _HASH_LENGTHS or len(rest) != _HASH_LENGTHS[algorithm]:
            return None
        text = rest
    if not _HEX.match(text) or len(text) not in _HASH_LENGTHS.values():
        return None
    return text


def _fingerprint_fields(row: _Row, raw: dict[str, Any], fields: dict[str, Any]) -> None:
    if "fingerprint" in raw:
        value = raw["fingerprint"]
        if value is None or (isinstance(value, str) and not value.strip()):
            fields["fingerprint"] = None
        elif not isinstance(value, str) or (cleaned := _clean_fingerprint(value)) is None:
            row.fail(
                "fingerprint",
                "not_a_fingerprint",
                "fingerprint must be a hash of the secret (hex md5, sha1, sha256 or sha512), "
                "never the secret itself",
            )
        else:
            fields["fingerprint"] = cleaned
    if "environment" in raw:
        value = raw["environment"]
        if value is None or (isinstance(value, str) and not value.strip()):
            fields["environment"] = None
        else:
            text = row.text(
                "environment",
                value,
                limit=min(_MAX_LENGTH["environment"], row.limits.max_cell_chars),
            )
            if text is not None:
                fields["environment"] = environment_of(text)


def _credential_extras(row: _Row, raw: dict[str, Any], fields: dict[str, Any]) -> None:
    identifier = fields.get("credential_id")
    if identifier is not None:
        if any(ch.isspace() for ch in identifier):
            row.fail("credential_id", "invalid_value", "credential_id must not contain spaces")
            del fields["credential_id"]
        elif looks_like_secret(identifier):
            row.fail(
                "credential_id",
                "looks_like_secret",
                "credential_id looks like a secret: send the key's id or a label, never the secret",
            )
            del fields["credential_id"]
    if "type" in raw:
        kind = raw["type"]
        if isinstance(kind, str) and kind.strip().lower() in CREDENTIAL_TYPES:
            fields["type"] = kind.strip().lower()
        elif kind is not None and kind != "":
            row.fail("type", "invalid_value", "type must be one of: " + ", ".join(CREDENTIAL_TYPES))
    _read_active(row, raw, fields)
    _fingerprint_fields(row, raw, fields)


def parse_credential(number: int, raw: dict[str, Any], limits: FileLimits) -> PermissionRowResult:
    """One row of a credentials file (IDN-06). last_used blank means reported and never used."""
    return _parse_grant(
        number, raw, limits, "credential_id", ("issued_at", "last_used"), _credential_extras
    )


def _mfa_extras(row: _Row, raw: dict[str, Any], fields: dict[str, Any]) -> None:
    method = fields.get("method")
    if method is not None:
        lowered = method.strip().lower()
        if lowered in MFA_METHODS:
            fields["method"] = lowered
        else:
            row.fail("method", "invalid_value", "method must be one of: " + ", ".join(MFA_METHODS))
            del fields["method"]
    _read_active(row, raw, fields)


def parse_mfa(number: int, raw: dict[str, Any], limits: FileLimits) -> PermissionRowResult:
    """One row of an MFA file (IDN-07): a method an identity has enrolled, or "none"."""
    return _parse_grant(number, raw, limits, "method", (), _mfa_extras)
