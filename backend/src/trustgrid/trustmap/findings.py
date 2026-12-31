"""Judge one integration: no owner or an owner who left, dormant, risky or over-scoped (TRM-02,
TRM-03, TRM-04).

Unknown is never read as bad:

* an owner we cannot check (no roster, a roster that does not name them, records that disagree)
  is `unverified`, not flagged: it may be a team alias;
* use that the source does not report is not dormancy; a grant newer than the limit has not had
  time to be used;
* observed use that is not reported means nothing is called over-scoped; scopes we do not
  recognise are neither flagged nor called fine;
* a switched-off integration is not judged at all.

Pure code: no database, no clock, no settings.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from trustgrid.identity.orphans import Person, _days, _when, has_left
from trustgrid.trustmap.scopes import NormalizedScope, describe

Severity = Literal["critical", "high", "medium"]
Ownership = Literal["none", "departed", "ok", "unverified", "not_judged"]
Activity = Literal["dormant", "active", "not_yet_used", "not_reported", "not_judged"]
RULES = (
    "integration.no_owner",
    "integration.owner_departed",
    "integration.dormant",
    "integration.high_risk_scope",
    "integration.over_scoped",
)
SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2}
_RANK = {"read": 0, "write": 1, "admin": 2}
_NOT_COMPARED = ("offline", "other")  # no meaningful "more than it uses"


@dataclass(frozen=True)
class IntegrationFinding:
    rule: str
    severity: Severity
    reason: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IntegrationAnalysis:
    findings: list[IntegrationFinding]
    ownership: Ownership
    activity: Activity


def _high_risk(scopes: Sequence[NormalizedScope]) -> list[NormalizedScope]:
    return [s for s in scopes if s.risk in ("high", "critical")]


def _ownership(
    owner: str | None,
    people: Sequence[Person],
    roster_loaded: bool,
    strong: bool,
    now: datetime,
) -> tuple[Ownership, list[IntegrationFinding]]:
    if not owner or not owner.strip():
        return "none", [
            IntegrationFinding(
                "integration.no_owner",
                "high" if strong else "medium",
                "No owner is recorded, so nobody is known to answer for this integration"
                + (" and it holds high-risk scopes" if strong else ""),
                "Find who set it up. If nobody uses it, revoke it; otherwise record an owner",
            )
        ]
    if not roster_loaded or not people:
        return "unverified", []
    left = [has_left(p, now) for p in people]
    if not all(left):
        return ("ok", []) if not any(left) else ("unverified", [])
    dates = [p.end_date for p in people if p.end_date is not None]
    days = None if not dates else _days(now, max(dates))
    when = "has left (the roster gives no date)" if days is None else f"left {_when(days)}"
    return "departed", [
        IntegrationFinding(
            "integration.owner_departed",
            "critical" if strong else "high",
            f"The owner {when}, so nobody answers for this integration"
            + (" and it holds high-risk scopes" if strong else ""),
            "Give it a new owner, or revoke it and check what it did since they left",
            {"days_since_departure": days},
        )
    ]


def _activity(
    *,
    usage_known: bool,
    last_used: datetime | None,
    granted_at: datetime | None,
    strong: bool,
    now: datetime,
    dormant_days: int,
) -> tuple[Activity, list[IntegrationFinding]]:
    if not usage_known and last_used is None:
        return "not_reported", []
    if last_used is None:
        granted_days = None if granted_at is None else _days(now, granted_at)
        if granted_days is not None and granted_days <= dormant_days:
            return "not_yet_used", []
        since = "" if granted_days is None else f" in the {granted_days} days since it was granted"
        reason = f"Never used{since}"
        days: int | None = None
    else:
        days = _days(now, last_used)
        if days <= dormant_days:
            return "active", []
        reason = f"Not used for {days} days (the limit is {dormant_days})"
    return "dormant", [
        IntegrationFinding(
            "integration.dormant",
            "high" if strong else "medium",
            reason + (", and it holds high-risk scopes" if strong else ""),
            "Revoke it if it is no longer needed: an unused grant is a door nobody watches",
            {
                "days_since_use": days,
                "threshold_days": dormant_days,
                "never_used": last_used is None,
            },
        )
    ]


def _risky_scopes(scopes: Sequence[NormalizedScope]) -> list[IntegrationFinding]:
    risky = _high_risk(scopes)
    if not risky:
        return []
    worst: Severity = "critical" if any(s.risk == "critical" for s in risky) else "high"
    listed = "; ".join(describe(s).lower() for s in risky[:3])
    more = "" if len(risky) <= 3 else f" and {len(risky) - 3} more"
    return [
        IntegrationFinding(
            "integration.high_risk_scope",
            worst,
            f"Holds {len(risky)} high-risk scope{'s' if len(risky) != 1 else ''}: {listed}{more}",
            "Check the app needs this much access; ask for a narrower scope or revoke it",
            {"scopes": [s.raw for s in risky]},
        )
    ]


def _over_scoped(
    scopes: Sequence[NormalizedScope], used: Sequence[NormalizedScope] | None
) -> list[IntegrationFinding]:
    if used is None:
        return []  # use of scopes is not reported
    full = any(s.category == "full_access" for s in used)
    seen: dict[str, int] = {}
    for scope in used:
        if scope.access is not None:
            seen[scope.category] = max(seen.get(scope.category, -1), _RANK[scope.access])
    excess: list[tuple[NormalizedScope, str | None]] = []
    for scope in scopes:
        if scope.access not in ("write", "admin") or scope.category in _NOT_COMPARED:
            continue
        if full or seen.get(scope.category, -1) >= _RANK[scope.access]:
            continue
        rank = seen.get(scope.category)
        excess.append((scope, None if rank is None else ("read", "write", "admin")[rank]))
    if not excess:
        return []
    parts = [
        f"{describe(s).lower()} is granted but "
        + ("no use was seen" if seen_access is None else f"only {seen_access} use was seen")
        for s, seen_access in excess
    ]
    worst: Severity = "high" if any(s.risk in ("high", "critical") for s, _ in excess) else "medium"
    return [
        IntegrationFinding(
            "integration.over_scoped",
            worst,
            "More access than it was seen using: " + "; ".join(parts),
            "Ask the vendor for a narrower scope that matches what the app does",
            {
                "scopes": [
                    {"scope": s.raw, "granted": s.access, "observed": seen_access}
                    for s, seen_access in excess
                ]
            },
        )
    ]


def analyze_integration(
    *,
    owner: str | None,
    enabled: bool,
    usage_known: bool,
    last_used: datetime | None,
    granted_at: datetime | None,
    scopes: Sequence[NormalizedScope],
    used: Sequence[NormalizedScope] | None,
    people: Sequence[Person],
    roster_loaded: bool,
    now: datetime,
    dormant_days: int,
) -> IntegrationAnalysis:
    """The findings on one integration, worst first. `people` are the roster records that name
    the owner (by exact email or login); `used` are the scopes seen in use, None if not reported."""
    if not enabled:
        return IntegrationAnalysis([], "not_judged", "not_judged")
    strong = bool(_high_risk(scopes))
    ownership, findings = _ownership(owner, people, roster_loaded, strong, now)
    activity, dormant = _activity(
        usage_known=usage_known,
        last_used=last_used,
        granted_at=granted_at,
        strong=strong,
        now=now,
        dormant_days=dormant_days,
    )
    findings = [*findings, *dormant, *_risky_scopes(scopes), *_over_scoped(scopes, used)]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], RULES.index(f.rule)))
    return IntegrationAnalysis(findings, ownership, activity)
