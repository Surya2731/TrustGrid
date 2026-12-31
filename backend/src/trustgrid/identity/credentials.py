"""Credential age against the rotation limit (IDN-06).

A long-lived key is the credential an attacker is most likely to find, and a privileged one does
the most harm. An active credential is flagged when it is OLDER THAN its limit: 90 days for a
privileged identity (TRUSTGRID_KEY_MAX_AGE_DAYS) and 180 for any other
(TRUSTGRID_KEY_MAX_AGE_STANDARD_DAYS). Exactly the limit is not yet overdue ("older than", as the
plan words it; IDN-03 and IDN-04 flag "N days or more" because their plans say so).
  ok           within the limit.
  overdue      older than the limit. Flagged.
  inactive     deactivated at the source. Not flagged.
  unknown      no issue date, or one in the future. Never read as ok.
  not_checked  a password: forced rotation of passwords is not recommended, so the key limit is
               not applied to them.
Severity: high for a privileged identity, otherwise medium, and low if the identity is disabled.
Whether an identity is privileged is decided by the caller (see privilege.py) and passed in as the
kind of evidence. Only facts about credentials are handled here, never a secret.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal, Protocol

CredentialState = Literal["ok", "overdue", "inactive", "unknown", "not_checked"]
CredentialSeverity = Literal["high", "medium", "low"]
_RANK: dict[CredentialSeverity, int] = {"high": 0, "medium": 1, "low": 2}


class CredentialLike(Protocol):
    """What the analysis reads of a credential. Read-only, so a model or a row both fit."""

    @property
    def credential_id(self) -> str: ...
    @property
    def type(self) -> str: ...
    @property
    def issued_at(self) -> datetime | None: ...
    @property
    def last_used(self) -> datetime | None: ...
    @property
    def usage_known(self) -> bool: ...
    @property
    def active(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class CredentialStatus[T: CredentialLike]:
    credential: T
    state: CredentialState
    age_days: int | None
    limit_days: int


@dataclass(frozen=True, slots=True)
class CredentialFinding:
    credential_id: str
    type: str
    severity: CredentialSeverity
    age_days: int
    reason: str
    recommendation: str


@dataclass(frozen=True, slots=True)
class CredentialAnalysis[T: CredentialLike]:
    statuses: list[CredentialStatus[T]]
    findings: list[CredentialFinding]
    privileged_basis: str | None
    limit_days: int


def analyze_credentials[T: CredentialLike](
    credentials: Sequence[T],
    now: datetime,
    *,
    privileged_basis: str | None,
    privileged_limit_days: int,
    standard_limit_days: int,
    enabled: bool = True,
) -> CredentialAnalysis[T]:
    """Judge one identity's credentials. `now` must have a time zone."""
    if privileged_limit_days < 1 or standard_limit_days < 1:
        raise ValueError("each limit must be at least 1 day")
    if now.utcoffset() is None:
        raise ValueError("now must have a time zone")
    limit_days = privileged_limit_days if privileged_basis else standard_limit_days
    limit = timedelta(days=limit_days)
    severity: CredentialSeverity = (
        "low" if not enabled else ("high" if privileged_basis else "medium")
    )

    statuses: list[CredentialStatus[T]] = []
    findings: list[CredentialFinding] = []
    for credential in credentials:
        if not credential.active:
            statuses.append(CredentialStatus(credential, "inactive", None, limit_days))
            continue
        if credential.type == "password":
            statuses.append(CredentialStatus(credential, "not_checked", None, limit_days))
            continue
        age = None if credential.issued_at is None else now - credential.issued_at
        if age is None or age < timedelta(0):
            statuses.append(CredentialStatus(credential, "unknown", None, limit_days))
            continue
        if age <= limit:
            statuses.append(CredentialStatus(credential, "ok", age.days, limit_days))
            continue
        statuses.append(CredentialStatus(credential, "overdue", age.days, limit_days))

        reason = f"Credential is {age.days} days old, older than the {limit_days}-day limit"
        if privileged_basis:
            reason += " for a privileged identity"
        recommendation = "Rotate it, and prefer short-lived credentials over long-lived keys"
        if credential.usage_known:
            if credential.last_used is None:
                reason += "; never used"
                recommendation = "Never used: delete it instead of rotating it"
            else:
                idle = max((now - credential.last_used).days, 0)
                reason += f"; last used {idle} days ago"
        if not enabled:
            reason += "; the identity is disabled"
        findings.append(
            CredentialFinding(
                credential.credential_id,
                credential.type,
                severity,
                age.days,
                reason,
                recommendation,
            )
        )
    findings.sort(key=lambda f: (_RANK[f.severity], -f.age_days, f.credential_id))
    return CredentialAnalysis(statuses, findings, privileged_basis, limit_days)
