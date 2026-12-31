"""Granted against used permissions, and over-broad grants (IDN-04).

For each permission an identity holds:
  used     used within the last `window_days` days (idle less than the window).
  unused   the source reports use, and it was not used for `window_days` days or more, or never.
  new      the source reports use, it was never used, but it was granted less than the window ago.
  unknown  the source does not report use. Never counted as unused: no data is not "not used".
Same convention as IDN-03: the limit is exact and "N days or more" is flagged.

Findings (each rule at most once per identity, counting the grants behind it):
  permissions.wildcard_all      critical  every action on everything ("*", "*:*").
  permissions.wildcard_service  high for a sensitive service (iam, sts, organizations, kms,
                                secretsmanager, cloudtrail, account), else medium: "iam:*".
  permissions.unbounded_scope   medium    a grant whose scope is everything ("*", "/", "all").
  permissions.unused            medium when half or more of the grants whose use is known are
                                unused, else low.
A partial wildcard such as "s3:Get*" is not judged. Reasons give numbers and kinds, never names.
Judged when asked and never stored, so it follows the window setting.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal, Protocol

GrantState = Literal["used", "unused", "new", "unknown"]
FindingSeverity = Literal["critical", "high", "medium", "low"]

_ALL_ACTIONS = frozenset({"*", "*:*", "*.*"})
_SERVICE_WILDCARD = re.compile(r"^([a-z0-9._-]+):\*$")
_SENSITIVE_SERVICES = frozenset(
    {"iam", "sts", "organizations", "kms", "secretsmanager", "cloudtrail", "account"}
)
_EVERYTHING = frozenset({"*", "/", "/*", "all", "all resources", "arn:*", "arn:aws:*"})
UNBOUNDED_SCOPES = _EVERYTHING
_RANK: dict[FindingSeverity, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class GrantLike(Protocol):
    """What the analysis reads of a grant. Read-only, so a model or a database row both fit."""

    @property
    def permission(self) -> str: ...
    @property
    def scope(self) -> str: ...
    @property
    def granted_at(self) -> datetime | None: ...
    @property
    def last_used(self) -> datetime | None: ...
    @property
    def usage_known(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class GrantStatus[T: GrantLike]:
    grant: T
    status: GrantState


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: FindingSeverity
    reason: str
    count: int  # how many grants


@dataclass(frozen=True, slots=True)
class PermissionAnalysis[T: GrantLike]:
    granted: int
    used: int
    unused: int
    new: int
    unknown: int
    statuses: list[GrantStatus[T]]
    findings: list[Finding]

    @property
    def unused_grants(self) -> list[T]:
        return [s.grant for s in self.statuses if s.status == "unused"]

    @property
    def usage_assessed(self) -> bool:
        """True when at least one grant came with usage data."""
        return self.used + self.unused + self.new > 0

    @property
    def severity(self) -> FindingSeverity | None:
        return max((f.severity for f in self.findings), key=_RANK.__getitem__, default=None)

    @property
    def excessive(self) -> bool:
        return bool(self.findings)


def _check(now: datetime, window_days: int) -> timedelta:
    if window_days < 1:
        raise ValueError("window_days must be at least 1")
    if now.utcoffset() is None:
        raise ValueError("now must have a time zone")
    return timedelta(days=window_days)


def _state_at(grant: GrantLike, cutoff: datetime) -> GrantState:
    if not grant.usage_known:
        return "unknown"
    if grant.last_used is not None:
        return "used" if grant.last_used > cutoff else "unused"
    if grant.granted_at is not None and grant.granted_at > cutoff:
        return "new"
    return "unused"


def _state(grant: GrantLike, now: datetime, window: timedelta) -> GrantState:
    return _state_at(grant, now - window)


def is_all_actions(permission: str) -> bool:
    """True for a permission that allows every action ("*", "*:*")."""
    return permission.strip().lower() in _ALL_ACTIONS


def grant_status(grant: GrantLike, now: datetime, window_days: int) -> GrantState:
    return _state_at(grant, now - _check(now, window_days))


def _wildcard_findings(everything: int, by_service: dict[str, int]) -> list[Finding]:
    found: list[Finding] = []
    if everything:
        found.append(
            Finding(
                "permissions.wildcard_all",
                "critical",
                "Grants every action on every resource",
                everything,
            )
        )
    if by_service:
        sensitive = any(service in _SENSITIVE_SERVICES for service in by_service)
        found.append(
            Finding(
                "permissions.wildcard_service",
                "high" if sensitive else "medium",
                "Grants every action of a "
                + ("sensitive " if sensitive else "")
                + "service (a service-wide wildcard)",
                sum(by_service.values()),
            )
        )
    return found


def findings_from_counts(
    *,
    used: int,
    unused: int,
    new: int,
    unbounded: int,
    wildcard_permissions: Sequence[str],
    window_days: int,
) -> list[Finding]:
    """Build permission findings from pre-aggregated counts and wildcard permissions."""
    everything = 0
    by_service: dict[str, int] = {}
    for perm_raw in wildcard_permissions:
        permission = perm_raw.strip().lower()
        if permission in _ALL_ACTIONS:
            everything += 1
        else:
            match = _SERVICE_WILDCARD.match(permission)
            if match:
                service = match.group(1)
                by_service[service] = by_service.get(service, 0) + 1
    findings = _wildcard_findings(everything, by_service)
    if unbounded:
        findings.append(
            Finding(
                "permissions.unbounded_scope",
                "medium",
                "Applies to every resource (the scope is everything)",
                unbounded,
            )
        )
    assessed = used + unused + new
    if unused:
        findings.append(
            Finding(
                "permissions.unused",
                "medium" if unused * 2 >= assessed else "low",
                f"{unused} of {assessed} permissions were not used in the last {window_days} days",
                unused,
            )
        )
    findings.sort(key=lambda f: -_RANK[f.severity])
    return findings


def analyze[T: GrantLike](
    grants: Sequence[T],
    now: datetime,
    window_days: int,
    *,
    include_statuses: bool = True,
) -> PermissionAnalysis[T]:
    """Judge one identity's grants. `now` must have a time zone."""
    cutoff = now - _check(now, window_days)
    statuses: list[GrantStatus[T]] = []
    used = unused = new = unknown = 0
    unbounded = 0
    wildcards: list[str] = []

    for grant in grants:
        state = _state_at(grant, cutoff)
        if state == "used":
            used += 1
        elif state == "unused":
            unused += 1
        elif state == "new":
            new += 1
        else:
            unknown += 1
        if include_statuses:
            statuses.append(GrantStatus(grant, state))

        if "*" in grant.permission:
            wildcards.append(grant.permission)

        scope = grant.scope
        if scope in _EVERYTHING or scope.strip().lower() in _EVERYTHING:
            unbounded += 1

    findings = findings_from_counts(
        used=used,
        unused=unused,
        new=new,
        unbounded=unbounded,
        wildcard_permissions=wildcards,
        window_days=window_days,
    )
    return PermissionAnalysis(
        granted=len(grants),
        used=used,
        unused=unused,
        new=new,
        unknown=unknown,
        statuses=statuses,
        findings=findings,
    )
