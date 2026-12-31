"""Org-level view of excessive permissions (IDN-04): how many identities have a finding."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from itertools import groupby
from typing import Any

from trustgrid.identity.permissions import FindingSeverity, GrantLike, analyze

CLASSES = ("human", "machine", "ai_agent", "shadow", "unclassified")
SEVERITIES: tuple[FindingSeverity, ...] = ("critical", "high", "medium", "low")


@dataclass
class PermissionSummary:
    identities: int
    with_grants: int = 0
    usage_reported: int = 0  # identities with at least one grant whose use is reported
    excessive: int = 0
    by_severity: dict[str, int] = field(default_factory=lambda: dict.fromkeys(SEVERITIES, 0))
    by_class: dict[str, dict[str, int]] = field(
        default_factory=lambda: {c: {"with_grants": 0, "excessive": 0} for c in CLASSES}
    )
    grants: dict[str, int] = field(
        default_factory=lambda: {"total": 0, "used": 0, "unused": 0, "new": 0, "unknown": 0}
    )

    @property
    def percent_excessive(self) -> float | None:
        """Share of identities that hold grants and have a finding; None if none hold grants."""
        return round(100 * self.excessive / self.with_grants, 1) if self.with_grants else None


def _identity_of(row: tuple[str | None, GrantLike]) -> Any:
    return row[1].identity_id  # type: ignore[attr-defined]


def summarize(
    rows: Iterable[tuple[str | None, GrantLike]],
    identities: int,
    now: datetime,
    window_days: int,
) -> PermissionSummary:
    """`rows` are (identity class, grant) pairs ordered by identity; a grant must also have an
    identity_id."""
    summary = PermissionSummary(identities=identities)
    for _identity_id, group in groupby(rows, key=_identity_of):
        pairs = list(group)
        kind = pairs[0][0] or "unclassified"
        analysis = analyze([grant for _, grant in pairs], now, window_days)
        summary.with_grants += 1
        summary.by_class[kind]["with_grants"] += 1
        summary.grants["total"] += analysis.granted
        for state in ("used", "unused", "new", "unknown"):
            summary.grants[state] += getattr(analysis, state)
        if analysis.usage_assessed:
            summary.usage_reported += 1
        if analysis.excessive:
            summary.excessive += 1
            summary.by_class[kind]["excessive"] += 1
            if analysis.severity:
                summary.by_severity[analysis.severity] += 1
    return summary
