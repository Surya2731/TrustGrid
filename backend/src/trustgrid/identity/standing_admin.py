"""Standing (permanent) administrator roles (IDN-05).

An administrator role with no end date is a standing privilege: it is there for an attacker to use
at any hour, whether or not its owner needs it. The fix is just-in-time elevation (IDN-14): the
role is held only while the work is done. For each administrator role of an identity:
  standing    no expiry, or an expiry further away than `timebound_max_days` (a year-long "time
              bound" is not just-in-time). Flagged.
  time_bound  expires within the limit. Not flagged.
  expired     the expiry has passed (the moment itself counts as passed). Not in force.
A role with no expiry column in its source is read as having no expiry: most directories have no
such thing, and "standing" is the accurate word for that.

Severity: high; low if the account is disabled (it cannot use the role, but could be switched on);
info, and no more, for an allowlisted break-glass account (kept for emergencies, expected to hold
a standing role). A role's name is shown; the account never is. "Administrator role" means a name
with a word such as admin, administrator, root or superuser, or exactly "owner", or one the owner
configures (TRUSTGRID_ADMIN_ROLES). Whole words only: "Administrative Assistant" is not one.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol

from trustgrid.identity.classifier import Subject, account_keys

RoleState = Literal["standing", "time_bound", "expired", "not_admin"]
RoleSeverity = Literal["high", "low", "info"]

_ADMIN_WORDS = frozenset(
    {"admin", "admins", "administrator", "administrators", "root", "superuser"}
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT = re.compile(r"[^0-9a-z]+")


class RoleLike(Protocol):
    """What the analysis reads of a role. Read-only, so a model or a database row both fit."""

    @property
    def role(self) -> str: ...
    @property
    def scope(self) -> str: ...
    @property
    def granted_at(self) -> datetime | None: ...
    @property
    def expires_at(self) -> datetime | None: ...
    @property
    def last_used(self) -> datetime | None: ...
    @property
    def usage_known(self) -> bool: ...


class Account(Protocol):
    @property
    def source(self) -> str: ...
    @property
    def external_id(self) -> str: ...
    @property
    def name(self) -> str: ...
    @property
    def raw_attributes(self) -> dict[str, Any]: ...


@dataclass(frozen=True, slots=True)
class RoleStatus[T: RoleLike]:
    grant: T
    state: RoleState


@dataclass(frozen=True, slots=True)
class StandingAdminFinding:
    role: str
    scope: str
    severity: RoleSeverity
    reason: str
    recommendation: str


@dataclass(frozen=True, slots=True)
class StandingAdminAnalysis[T: RoleLike]:
    roles: list[RoleStatus[T]]
    findings: list[StandingAdminFinding]
    break_glass: bool

    def _count(self, state: RoleState) -> int:
        return sum(1 for r in self.roles if r.state == state)

    @property
    def standing(self) -> int:
        return self._count("standing")

    @property
    def time_bound(self) -> int:
        return self._count("time_bound")

    @property
    def expired(self) -> int:
        return self._count("expired")

    @property
    def admin_roles(self) -> int:
        return sum(1 for r in self.roles if r.state != "not_admin")


def is_admin_role(name: str, extra: frozenset[str] = frozenset()) -> bool:
    """Whether a role name is an administrator role. `extra` holds lower-case whole names."""
    plain = name.strip().lower()
    if not plain:
        return False
    if plain in extra or plain == "owner":
        return True
    words = [w for w in _SPLIT.split(_CAMEL.sub(" ", name.strip()).lower()) if w]
    if not _ADMIN_WORDS.isdisjoint(words):
        return True
    return any(a == "super" and b == "user" for a, b in zip(words, words[1:], strict=False))


def is_break_glass(identity: Account, accounts: frozenset[str]) -> bool:
    """Whether the identity is on the break-glass allowlist: its login, name or an email address
    must equal an entry (lower case), not just contain one."""
    if not accounts:
        return False
    subject = Subject(
        identity.source, identity.external_id, identity.name, None, identity.raw_attributes
    )
    return not accounts.isdisjoint(account_keys(subject))


def _days(delta: timedelta) -> int:
    return max(delta.days, 0)


def _describe(
    grant: RoleLike, now: datetime, *, long_dated: timedelta | None, limit: int, idle_days: int
) -> tuple[str, str]:
    """(reason, recommendation) for one standing role."""
    if long_dated is None:
        reason = "Administrator role with no expiry"
    else:
        reason = (
            f"Administrator role that expires in {_days(long_dated)} days, longer than the "
            f"{limit}-day limit for time-bound access"
        )
    if grant.granted_at is not None:
        reason += f"; held for {_days(now - grant.granted_at)} days"
    recommendation = (
        "Make this role eligible for just-in-time elevation (IDN-14) instead of permanent"
    )
    if grant.usage_known:
        if grant.last_used is None:
            reason += "; never used"
            recommendation = "Never used: remove it, or make it just-in-time"
        else:
            idle = now - grant.last_used
            reason += f"; last used {_days(idle)} days ago"
            if idle >= timedelta(days=idle_days):
                recommendation = (
                    f"Not used for {_days(idle)} days: remove it, or make it just-in-time"
                )
    return reason, recommendation


def analyze_roles[T: RoleLike](
    grants: Sequence[T],
    now: datetime,
    *,
    enabled: bool,
    break_glass: bool,
    timebound_max_days: int,
    admin_roles: frozenset[str] = frozenset(),
    idle_days: int = 90,
) -> StandingAdminAnalysis[T]:
    """Judge one identity's roles. `now` must have a time zone."""
    if timebound_max_days < 1:
        raise ValueError("timebound_max_days must be at least 1")
    if now.utcoffset() is None:
        raise ValueError("now must have a time zone")
    limit = timedelta(days=timebound_max_days)
    severity: RoleSeverity = "info" if break_glass else ("high" if enabled else "low")

    statuses: list[RoleStatus[T]] = []
    findings: list[StandingAdminFinding] = []
    for grant in grants:
        if not is_admin_role(grant.role, admin_roles):
            statuses.append(RoleStatus(grant, "not_admin"))
            continue
        remaining = None if grant.expires_at is None else grant.expires_at - now
        if remaining is not None and remaining <= timedelta(0):
            statuses.append(RoleStatus(grant, "expired"))
            continue
        if remaining is not None and remaining <= limit:
            statuses.append(RoleStatus(grant, "time_bound"))
            continue
        statuses.append(RoleStatus(grant, "standing"))
        reason, recommendation = _describe(
            grant, now, long_dated=remaining, limit=timebound_max_days, idle_days=idle_days
        )
        if break_glass:
            reason = "Standing administrator role on a break-glass account (allowlisted)"
            recommendation = "Expected for a break-glass account; make sure every use is reviewed"
        elif not enabled:
            reason += "; the account is disabled"
        findings.append(
            StandingAdminFinding(grant.role, grant.scope, severity, reason, recommendation)
        )
    return StandingAdminAnalysis(statuses, findings, break_glass)
