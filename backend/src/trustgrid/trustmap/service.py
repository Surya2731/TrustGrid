"""Judging every integration in scope, and their blast radius (TRM-02 to TRM-05).

Reads integrations and the HR roster. The roster is per organization: an owner is only matched
against the roster of the integration's own organization, and an organization with no roster is
not judged for departed owners (no data is not a finding).
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import IntegrationRepository
from trustgrid.identity.orphan_service import load_roster
from trustgrid.identity.orphans import account_keys
from trustgrid.trustmap.blast import BlastItem
from trustgrid.trustmap.findings import IntegrationAnalysis, analyze_integration
from trustgrid.trustmap.scopes import NormalizedScope, normalize_scopes


@dataclass(frozen=True)
class Judged:
    row: Any
    scopes: list[NormalizedScope]
    used: list[NormalizedScope] | None
    analysis: IntegrationAnalysis


def judge_all(session: Session, settings: Settings, now: datetime) -> tuple[list[Judged], set[str]]:
    """Every integration in scope with its findings, and the organizations that have a roster."""
    roster = load_roster(session)
    judged: list[Judged] = []
    for row in IntegrationRepository(session).all():
        scopes = normalize_scopes(row.scopes)
        used = None if row.used_scopes is None else normalize_scopes(row.used_scopes)
        owner = (row.owner or "").strip()
        people = roster.match(row.organization_id, account_keys(owner, {})) if owner else []
        analysis = analyze_integration(
            owner=owner or None,
            enabled=row.enabled,
            usage_known=row.usage_known,
            last_used=row.last_used,
            granted_at=row.granted_at,
            scopes=scopes,
            used=used,
            people=people,
            roster_loaded=roster.loaded_for(row.organization_id),
            now=now,
            dormant_days=settings.dormant_integration_days,
        )
        judged.append(Judged(row, scopes, used, analysis))
    return judged, set(roster.organizations)


def blast_items_by_organization(session: Session) -> dict[str, list[BlastItem]]:
    """The integrations that are switched on, grouped by organization: a switched-off one reaches
    nothing, and an organization's integrations never reach another's."""
    grouped: dict[str, list[BlastItem]] = defaultdict(list)
    for row in IntegrationRepository(session).all():
        if not row.enabled:
            continue
        grouped[row.organization_id].append(
            BlastItem(
                id=row.id,
                source=row.source,
                external_id=row.external_id,
                vendor=row.vendor,
                name=row.name,
                scopes=normalize_scopes(row.scopes),
                users=list(row.users or []),
                can_create=list(row.can_create or []),
            )
        )
    return grouped
