"""Stale and dormant account detection (IDN-03).

An enabled account is flagged when it has been unused for `stale_days` or more (60 by default):
  - stale        last sign-in is `stale_days` or more ago.
  - never_used   never signed in, and created `stale_days` or more ago.
Not flagged: active, new (never signed in but created recently), disabled (it cannot be used, so it
is a clean-up item rather than a risk) and unknown (never signed in and no creation date, so its
age cannot be judged; the reason says so instead of guessing).

A flagged account is "high" severity when it looks privileged and "medium" otherwise, so the
privileged ones come first. Until permission data exists (IDN-04), privilege is judged from the
source attributes (adminCount, built-in admin group membership, admin roles) and from an
admin-style login (admin, administrator, root). Reasons give numbers and the kind of evidence,
never the account's name.

The limit is exact: 60 days to the second, not "60 calendar days". All times are UTC.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol

Status = Literal["active", "new", "stale", "never_used", "unknown", "disabled"]
Severity = Literal["high", "medium"]

_ADMIN_GROUPS = ("domain admins", "enterprise admins", "schema admins", "administrators")
_GROUP = re.compile(r"^\s*cn=(" + "|".join(_ADMIN_GROUPS) + r")\s*(?:,|$)", re.IGNORECASE)
_MEMBER_SPLIT = re.compile(r"[;|\n]")
_LOGIN_WORDS = frozenset({"admin", "administrator", "root"})
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORDS = re.compile(r"[^0-9a-z]+")
_ROLE_KEYS = ("roles", "directoryroles", "assignedroles")
_TRUE_TEXT = frozenset({"1", "true", "yes"})


class Named(Protocol):
    """What the privilege rules read of an account. Read-only, so a frozen model satisfies it."""

    @property
    def external_id(self) -> str: ...
    @property
    def name(self) -> str: ...
    @property
    def raw_attributes(self) -> dict[str, Any]: ...


class AccountState(Named, Protocol):
    @property
    def enabled(self) -> bool: ...
    @property
    def last_login(self) -> datetime | None: ...
    @property
    def account_created(self) -> datetime | None: ...


@dataclass(frozen=True, slots=True)
class Hygiene:
    status: Status
    flagged: bool
    severity: Severity | None
    days_inactive: int | None  # since the last sign-in or, if there was none, since creation
    privileged_basis: str | None  # the kind of evidence; only assessed for a flagged account
    reason: str


def _normalised(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw:
        return {}
    found: dict[str, Any] = {}
    for key, value in raw.items():
        if isinstance(key, str):
            found.setdefault(key.lower().replace("_", "").replace("-", ""), value)
    return found


def _truthy(value: Any) -> bool:
    if value is True:
        return True
    if type(value) is int:
        return value == 1
    return isinstance(value, str) and value.strip().lower() in _TRUE_TEXT


def _items(value: Any) -> list[str]:
    """The strings in a value that is a string, or a list that may hold other things."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _login_words(identity: Named) -> set[str]:
    words: set[str] = set()
    for text in (identity.external_id, identity.name):
        if text.startswith("arn:"):
            text = text.rsplit("/", 1)[-1]
        if text and "".join(text.split()) == text:
            # split camelCase (SysAdmin) before lower-casing
            spaced = text if text.islower() else _CAMEL.sub(" ", text).lower()
            words.update(part for part in _WORDS.split(spaced) if part)
    return words


def privilege_basis(identity: Named) -> str | None:
    """The kind of evidence that this account is privileged, or None."""
    attrs = _normalised(identity.raw_attributes)
    if _truthy(attrs.get("admincount")) or _truthy(attrs.get("privileged")):
        return "the source marks it as privileged"
    for chunk in _items(attrs.get("memberof")):
        if any(_GROUP.match(part) for part in _MEMBER_SPLIT.split(chunk)):
            return "member of a built-in administrator group"
    for key in _ROLE_KEYS:
        for role in _items(attrs.get(key)):
            if "admin" in role.lower():
                return "holds an administrator role"
    hit = sorted(_login_words(identity) & _LOGIN_WORDS)
    if hit:
        return f"login contains '{hit[0]}'"
    return None


def _result(
    status: Status,
    reason: str,
    *,
    flagged: bool = False,
    days: int | None = None,
    identity: AccountState | None = None,
) -> Hygiene:
    basis = privilege_basis(identity) if flagged and identity is not None else None
    severity: Severity | None = None
    if flagged:
        severity = "high" if basis else "medium"
    return Hygiene(status, flagged, severity, days, basis, reason)


def evaluate(identity: AccountState, now: datetime, stale_days: int) -> Hygiene:
    """Judge one account against the limit. `now` must have a time zone."""
    if stale_days < 1:
        raise ValueError("stale_days must be at least 1")
    if now.utcoffset() is None:
        raise ValueError("now must have a time zone")
    limit = timedelta(days=stale_days)

    if not identity.enabled:
        return _result("disabled", "Account is disabled")

    if identity.last_login is not None:
        idle = max(now - identity.last_login, timedelta(0))  # a future time counts as just now
        days = idle.days
        if idle >= limit:
            return _result(
                "stale",
                f"No sign-in for {days} days (limit {stale_days})",
                flagged=True,
                days=days,
                identity=identity,
            )
        return _result("active", f"Last sign-in {days} days ago", days=days)

    if identity.account_created is None:
        return _result("unknown", "No sign-in recorded and no creation date, so the age is unknown")
    age = max(now - identity.account_created, timedelta(0))
    if age >= limit:
        return _result(
            "never_used",
            f"Never signed in; created {age.days} days ago (limit {stale_days})",
            flagged=True,
            days=age.days,
            identity=identity,
        )
    return _result(
        "new",
        f"Never signed in; created {age.days} days ago, inside the {stale_days}-day limit",
        days=age.days,
    )
