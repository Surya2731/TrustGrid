"""IDN-12: accounts of people who left, and accounts no HR record knows.

An HR roster says who works here and who left. Two things are wrong when an account does not agree
with it:

* `orphan.departed_active` (critical): the roster says the person left, and the account is still
  enabled. If it signed in after they left, the finding says so.
* `orphan.no_hr_match` (medium, high if privileged): an enabled account of a person-type that no
  roster record names.

Matching is exact, never fuzzy: an account's login or one of its email-like attributes must equal
the roster's email or login after trimming and lower-casing. Names are never a key, because two
people share a name and blaming the wrong one is worse than missing one.

Unknown is never read as bad:

* no roster at all gives no "unmatched" finding (the report says there is no roster);
* a login that two roster records claim, one of whom left and one of whom did not, is not judged;
* machines and AI agents are not people and are never judged;
* a break-glass account is expected to have no HR record.

Pure code: no database, no clock, no settings.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

OrphanSeverity = Literal["critical", "high", "medium"]
# Accounts that are not people: they have no HR record to match.
EXEMPT_CLASSES: tuple[str, ...] = ("machine", "ai_agent")
# Attribute names (lower case, no underscores) that hold a login or an address for the person.
KEY_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "mail", "email", "emailaddress", "userprincipalname", "upn", "samaccountname", "username",
        "login",
    }
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class Person:
    """One roster entry, with only what the rules need."""

    employee_id: str
    status: str  # active, on_leave or terminated
    end_date: datetime | None  # the last day of employment, if the roster gives one
    email: str | None = None
    login: str | None = None
    department: str | None = None


@dataclass(frozen=True, slots=True)
class OrphanFinding:
    rule: str
    severity: OrphanSeverity
    reason: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class OrphanAnalysis:
    applicable: bool  # False for machines and AI agents
    roster_loaded: bool
    matched: bool  # some roster record names this account
    ambiguous: bool  # the records that name it disagree about whether the person left
    findings: list[OrphanFinding]


def _key(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    return cleaned or None


def person_keys(person: Person) -> frozenset[str]:
    keys = {_key(person.email), _key(person.login)}
    return frozenset(k for k in keys if k)


def account_keys(external_id: str, attributes: Mapping[str, Any]) -> frozenset[str]:
    """What an account can be matched on: its login, and any email-like attribute."""
    keys = {_key(external_id)}
    for name, value in attributes.items():
        if name.lower().replace("_", "") in KEY_ATTRIBUTES:
            keys.add(_key(value))
    return frozenset(k for k in keys if k)


def has_left(person: Person, now: datetime) -> bool:
    """A date is a fact and wins over the status; with no date, the status decides."""
    if person.end_date is not None:
        return person.end_date <= now
    return person.status == "terminated"


def _days(later: datetime, earlier: datetime) -> int:
    """Calendar days (UTC) from one moment to the other: a roster gives a date, and "left 10
    days ago" should mean ten days on the calendar, not 9 days and some hours."""
    return (later.astimezone(UTC).date() - earlier.astimezone(UTC).date()).days


def _when(days: int) -> str:
    return "today" if days <= 0 else "1 day ago" if days == 1 else f"{days} days ago"


def analyze_orphan(
    *,
    identity_class: str | None,
    enabled: bool,
    last_login: datetime | None,
    privileged_basis: str | None,
    break_glass: bool,
    people: Sequence[Person],
    roster_loaded: bool,
    now: datetime,
) -> OrphanAnalysis:
    """Judge one account against the roster records that name it (`people`, possibly none)."""
    if identity_class in EXEMPT_CLASSES:
        return OrphanAnalysis(False, roster_loaded, False, False, [])
    matched = bool(people)
    left = [has_left(p, now) for p in people]
    ambiguous = matched and any(left) and not all(left)
    findings: list[OrphanFinding] = []

    if matched and not ambiguous and all(left) and enabled:
        dates = [p.end_date for p in people if p.end_date is not None]
        latest = max(dates) if dates else None
        days = None if latest is None else _days(now, latest)
        after = None if latest is None or last_login is None else last_login > latest
        days_after = (
            _days(last_login, latest)
            if latest is not None and last_login is not None and last_login > latest
            else None
        )
        when = "has left (the roster gives no date)" if days is None else f"left {_when(days)}"
        reason = f"The HR roster says the person {when}, but the account is still enabled"
        if days_after is not None:
            reason += f" and it signed in {_when(days_after).replace(' ago', '')} after they left"
        suffix = " for a privileged identity" if privileged_basis else ""
        findings.append(
            OrphanFinding(
                "orphan.departed_active",
                "critical",
                reason + suffix,
                "Disable the account now, then check what it did and who else knows its "
                "credentials",
                {
                    "days_since_departure": days,
                    "signed_in_after_departure": after,
                    "days_after_departure": days_after,
                },
            )
        )
    elif not matched and roster_loaded and enabled and not break_glass:
        suffix = " for a privileged identity" if privileged_basis else ""
        findings.append(
            OrphanFinding(
                "orphan.no_hr_match",
                "high" if privileged_basis else "medium",
                f"No HR record names this account, so nobody is known to answer for it{suffix}",
                "Find the owner. If there is none, disable the account; if it belongs to a "
                "person, add them to the roster or correct their email or login",
                {},
            )
        )
    return OrphanAnalysis(True, roster_loaded, matched, ambiguous, findings)
