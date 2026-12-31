"""Source formats: turn a real directory export into the common identity columns (IDN-01).

Each format knows what its own file looks like (Active Directory, Entra ID, AWS IAM) and maps it
to the canonical fields: source, external_id, name, enabled, last_login, owner and, only where
the export states it outright, identity_class. Everything else is kept, unchanged, as extra
attributes, because later checks (stale accounts, MFA, key age) need it.

A transform never raises. Values it cannot read are passed through as they are, so the normal row
validation reports them with a row number instead of dropping them quietly.
"""

import contextlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from trustgrid.core.errors import InvalidRequestError
from trustgrid.ingest.files import KNOWN_COLUMNS, REQUIRED_COLUMNS
from trustgrid.schemas.imports import ImportFormat, SourceFormatName

Transform = Callable[[dict[str, Any], str], dict[str, Any]]

_AD_ACCOUNT_DISABLED = 0x2
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_FILETIME_NEVER = 2**63 - 1
_AWS_NO_VALUE = {"", "n/a", "no_information", "not_supported"}


@dataclass(frozen=True)
class SourceFormat:
    name: SourceFormatName
    default_source: str | None
    file_formats: frozenset[ImportFormat]
    required_columns: tuple[str, ...]
    json_unwrap: str | None
    transform: Transform


def _blank(value: object) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _first(values: dict[str, Any], *names: str) -> Any:
    """The first value among these case-insensitive names that is not blank, else None."""
    for name in names:
        value = values.get(name.lower())
        if not _blank(value):
            return value
    return None


def _extras(record: dict[str, Any], consumed: set[str]) -> dict[str, Any]:
    """Every field the mapping did not use. A name that would clash with a canonical field gets a
    src_ prefix so nothing is lost and nothing is overridden."""
    extras: dict[str, Any] = {}
    for key, value in record.items():
        if key.lower() in consumed:
            continue
        extras[f"src_{key}" if key in KNOWN_COLUMNS else key] = value
    return extras


# Active Directory -----------------------------------------------------------------------------
def _filetime_to_iso(raw: str) -> str:
    """Active Directory FILETIME (100 ns steps since 1601) to an ISO time; "" means never."""
    stripped = raw.strip()
    if not stripped.isdigit():
        return raw  # let the row validation report it
    ticks = int(stripped)
    if ticks == 0 or ticks >= _FILETIME_NEVER:
        return ""
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=ticks // 10)).isoformat()
    except OverflowError:
        return ""


_GENERALIZED_TIME = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$")


def _generalized_time_to_iso(raw: str) -> str:
    """LDAP generalized time (20240301120000.0Z), as Active Directory's whenCreated, to ISO."""
    match = _GENERALIZED_TIME.match(raw.strip())
    if match is None:
        return raw  # perhaps already ISO; otherwise the row validation reports it
    try:
        year, month, day, hour, minute, second = (int(part) for part in match.groups())
        return datetime(year, month, day, hour, minute, second, tzinfo=UTC).isoformat()
    except ValueError:
        return raw


def _active_directory(record: dict[str, Any], source: str) -> dict[str, Any]:
    low = {key.lower(): value for key, value in record.items()}
    out: dict[str, Any] = {"source": source}
    out["external_id"] = low.get("samaccountname")
    out["name"] = _first(low, "displayname", "name", "cn", "samaccountname")

    if "enabled" in low:
        out["enabled"] = low["enabled"]
    elif not _blank(low.get("useraccountcontrol")):
        with contextlib.suppress(ValueError):
            out["enabled"] = not (
                int(str(low["useraccountcontrol"]).strip()) & _AD_ACCOUNT_DISABLED
            )

    if not _blank(low.get("lastlogondate")):
        out["last_login"] = low["lastlogondate"]
    elif not _blank(low.get("lastlogontimestamp")):
        out["last_login"] = _filetime_to_iso(str(low["lastlogontimestamp"]))
    elif "lastlogondate" in low or "lastlogontimestamp" in low:
        out["last_login"] = ""

    if "whencreated" in low:
        out["account_created"] = _generalized_time_to_iso(str(low["whencreated"]))

    if "managedby" in low:
        out["owner"] = low["managedby"]

    consumed = {
        "samaccountname", "displayname", "enabled", "lastlogondate", "managedby", "whencreated",
    }  # fmt: skip
    return {**out, **_extras(record, consumed)}


# Entra ID -------------------------------------------------------------------------------------
def _entra_id(record: dict[str, Any], source: str) -> dict[str, Any]:
    out: dict[str, Any] = {"source": source, "external_id": record.get("id")}
    display_name = record.get("displayName")
    out["name"] = display_name if not _blank(display_name) else record.get("userPrincipalName")
    if not _blank(record.get("userPrincipalName")):
        out["identity_class"] = "human"
    elif "appId" in record or "servicePrincipalType" in record:
        out["identity_class"] = "machine"
    if record.get("accountEnabled") is not None:
        out["enabled"] = record["accountEnabled"]
    activity = record.get("signInActivity")
    if isinstance(activity, dict) and not _blank(activity.get("lastSignInDateTime")):
        out["last_login"] = activity["lastSignInDateTime"]
    if record.get("createdDateTime") is not None:
        out["account_created"] = record["createdDateTime"]
    return {**out, **_extras(record, {"id", "displayname", "accountenabled", "createddatetime"})}


# AWS IAM credential report --------------------------------------------------------------------
def _aws_last_activity(record: dict[str, Any]) -> str | None:
    """Latest sign-in or access key use, as the original text; None if no such column exists."""
    names = ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")
    if not any(name in record for name in names):
        return None
    best: tuple[datetime, str] | None = None
    for name in names:
        raw = record.get(name)
        if raw is None or str(raw).strip().lower() in _AWS_NO_VALUE:
            continue
        try:
            moment = datetime.fromisoformat(str(raw).strip())
        except ValueError:
            return str(raw)  # unreadable: pass it on so the row reports it
        if moment.utcoffset() is None:
            return str(raw)
        if best is None or moment > best[0]:
            best = (moment, str(raw).strip())
    return best[1] if best else ""


def _aws_iam(record: dict[str, Any], source: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "source": source,
        "external_id": record.get("arn"),
        "name": record.get("user"),
    }
    last = _aws_last_activity(record)
    if last is not None:
        out["last_login"] = last
    if "user_creation_time" in record:
        out["account_created"] = record["user_creation_time"]
    return {**out, **_extras(record, {"user", "arn", "user_creation_time"})}


def _generic(record: dict[str, Any], _source: str) -> dict[str, Any]:
    return record


FORMATS: dict[str, SourceFormat] = {
    "generic": SourceFormat(
        "generic", None, frozenset({"csv", "json"}), REQUIRED_COLUMNS, None, _generic
    ),
    "active_directory": SourceFormat(
        "active_directory",
        "ad",
        frozenset({"csv", "json"}),
        ("SamAccountName",),
        None,
        _active_directory,
    ),
    "entra_id": SourceFormat("entra_id", "entra", frozenset({"json"}), (), "value", _entra_id),
    "aws_iam": SourceFormat("aws_iam", "aws", frozenset({"csv"}), ("user", "arn"), None, _aws_iam),
}


def get_format(name: str) -> SourceFormat:
    return FORMATS[name]


def validate_options(
    source_format: SourceFormatName, file_format: ImportFormat, source: str | None
) -> SourceFormat:
    """Check that the format, the file type and the source tag go together."""
    fmt = FORMATS[source_format]
    if file_format not in fmt.file_formats:
        allowed = " or ".join(sorted(fmt.file_formats)).upper()
        raise InvalidRequestError(f"The {source_format} format needs a {allowed} file")
    if source is not None and fmt.default_source is None:
        raise InvalidRequestError("The source option only applies to the directory formats")
    return fmt
