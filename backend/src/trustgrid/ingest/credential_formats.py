"""Turn an AWS IAM credential report row into credentials (IDN-06).

One report row is one user and holds up to three credentials: two access key slots and a console
password. The report never contains a secret, only ids, flags and dates, which is why it is safe
to import. Each credential becomes a row of our own credentials layout, which is then validated
like any other.

AWS writes N/A, no_information or not_supported where there is no date. For a date of issue that
leaves the field empty (the age is unknown). For a last-use date it also leaves it empty, which
means "reported, and never used": the column exists and says so. A column that is missing from
the report says nothing.
"""

from typing import Any

_NO_VALUE = frozenset({"", "n/a", "no_information", "not_supported", "not supported"})


def _date(record: dict[str, Any], column: str) -> str | None:
    """The cell as a date text, "" if AWS says there is none, None if the column is missing."""
    if column not in record:
        return None
    value = record[column]
    if value is None or str(value).strip().lower() in _NO_VALUE:
        return ""
    return str(value).strip()


def _flag(record: dict[str, Any], column: str) -> str:
    return str(record.get(column, "")).strip().lower()


def expand_aws_credential_report(record: dict[str, Any], source: str) -> list[dict[str, Any]]:
    """The credentials of one report row, in our layout. An empty key slot is not one."""
    base: dict[str, Any] = {"source": source}
    if record.get("arn") is not None:
        base["external_id"] = record["arn"]
    found: list[dict[str, Any]] = []

    for slot in (1, 2):
        prefix = f"access_key_{slot}"
        active = _flag(record, f"{prefix}_active")
        rotated = _date(record, f"{prefix}_last_rotated")
        if active != "true" and not rotated:
            continue  # nothing is in this slot
        row: dict[str, Any] = {
            **base,
            "credential_id": prefix,
            "type": "access_key",
            "active": active or "false",
        }
        if rotated is not None:
            row["issued_at"] = rotated
        used = _date(record, f"{prefix}_last_used_date")
        if used is not None:
            row["last_used"] = used
        found.append(row)

    if _flag(record, "password_enabled") == "true":
        row = {**base, "credential_id": "password", "type": "password", "active": "true"}
        changed = _date(record, "password_last_changed")
        if changed is not None:
            row["issued_at"] = changed
        used = _date(record, "password_last_used")
        if used is not None:
            row["last_used"] = used
        found.append(row)
    return found
