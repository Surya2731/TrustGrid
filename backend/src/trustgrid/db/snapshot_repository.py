"""Persistence for pre-computed identity findings and risk score snapshots (PLT-10)."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, Table, delete, func, insert, select, update
from sqlalchemy.orm import Session

from trustgrid.db.models import (
    IdentityRecord,
    IdentityRiskSnapshotRecord,
    OrganizationRecord,
    OrganizationRiskSnapshotRecord,
)


@dataclass(frozen=True)
class StoredIdentityRisk:
    identity_id: str
    organization_id: str
    score: int
    level: str
    top_category: str | None
    top_reason: str | None
    contributions: list[dict[str, Any]]
    no_data: list[str]
    weights_hash: str
    computed_at: datetime
    stale: bool


@dataclass(frozen=True)
class StoredOrganizationRisk:
    organization_id: str
    identities: int
    score: int | None
    by_level: dict[str, int]
    at_risk: int
    at_risk_percent: float | None
    by_category: dict[str, int]
    weights_hash: str
    computed_at: datetime
    stale: bool


@dataclass(frozen=True)
class StoredRiskRow:
    identity_id: str
    name: str
    external_id: str
    source: str
    identity_class: str | None
    enabled: bool
    score: int
    level: str
    top_category: str | None
    top_reason: str | None


def _identity_from(row: IdentityRiskSnapshotRecord) -> StoredIdentityRisk:
    return StoredIdentityRisk(
        identity_id=row.identity_id,
        organization_id=row.organization_id,
        score=row.score,
        level=row.level,
        top_category=row.top_category,
        top_reason=row.top_reason,
        contributions=list(row.contributions),
        no_data=list(row.no_data),
        weights_hash=row.weights_hash,
        computed_at=row.computed_at,
        stale=row.stale,
    )


def _org_from(row: OrganizationRiskSnapshotRecord) -> StoredOrganizationRisk:
    return StoredOrganizationRisk(
        organization_id=row.organization_id,
        identities=row.identities,
        score=row.score,
        by_level=dict(row.by_level),
        at_risk=row.at_risk,
        at_risk_percent=row.at_risk_percent,
        by_category=dict(row.by_category),
        weights_hash=row.weights_hash,
        computed_at=row.computed_at,
        stale=row.stale,
    )


class SnapshotRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def replace_organization_snapshots(
        self,
        organization_id: str,
        identities: list[StoredIdentityRisk],
        summary: StoredOrganizationRisk,
        *,
        chunk: int = 2000,
    ) -> None:
        """Replace all stored risk snapshots for one organization in the current transaction."""
        self._session.execute(
            delete(IdentityRiskSnapshotRecord).where(
                IdentityRiskSnapshotRecord.organization_id == organization_id
            )
        )
        table = cast(Table, IdentityRiskSnapshotRecord.__table__)
        for start in range(0, len(identities), chunk):
            batch = [
                {
                    "identity_id": item.identity_id,
                    "organization_id": item.organization_id,
                    "score": item.score,
                    "level": item.level,
                    "top_category": item.top_category,
                    "top_reason": item.top_reason,
                    "contributions": item.contributions,
                    "no_data": item.no_data,
                    "weights_hash": item.weights_hash,
                    "computed_at": item.computed_at,
                    "stale": item.stale,
                }
                for item in identities[start : start + chunk]
            ]
            self._session.execute(insert(table), batch)

        self._session.execute(
            delete(OrganizationRiskSnapshotRecord).where(
                OrganizationRiskSnapshotRecord.organization_id == organization_id
            )
        )
        self._session.add(
            OrganizationRiskSnapshotRecord(
                organization_id=summary.organization_id,
                identities=summary.identities,
                score=summary.score,
                by_level=summary.by_level,
                at_risk=summary.at_risk,
                at_risk_percent=summary.at_risk_percent,
                by_category=summary.by_category,
                weights_hash=summary.weights_hash,
                computed_at=summary.computed_at,
                stale=summary.stale,
            )
        )

    def get_organization_summary(
        self, organization_id: str | None = None
    ) -> StoredOrganizationRisk | None:
        if organization_id is None:
            org_count = (
                self._session.scalar(select(func.count()).select_from(OrganizationRecord)) or 0
            )
            if org_count != 1:
                return None
            row = self._session.scalar(select(OrganizationRiskSnapshotRecord).limit(1))
            return _org_from(row) if row is not None else None
        row = self._session.scalar(
            select(OrganizationRiskSnapshotRecord).where(
                OrganizationRiskSnapshotRecord.organization_id == organization_id
            )
        )
        return _org_from(row) if row is not None else None

    def snapshot_organizations(self) -> list[str]:
        return list(self._session.scalars(select(OrganizationRiskSnapshotRecord.organization_id)))

    def get_identity_snapshot(self, identity_id: str) -> StoredIdentityRisk | None:
        row = self._session.scalar(
            select(IdentityRiskSnapshotRecord).where(
                IdentityRiskSnapshotRecord.identity_id == identity_id
            )
        )
        return _identity_from(row) if row is not None else None

    def mark_stale(self, organization_id: str | None) -> int:
        """Mark stored risk snapshots stale for one organization, or all when None."""
        id_stmt = update(IdentityRiskSnapshotRecord).values(stale=True)
        org_stmt = update(OrganizationRiskSnapshotRecord).values(stale=True)
        if organization_id is not None:
            id_stmt = id_stmt.where(IdentityRiskSnapshotRecord.organization_id == organization_id)
            org_stmt = org_stmt.where(
                OrganizationRiskSnapshotRecord.organization_id == organization_id
            )
        self._session.execute(id_stmt)
        result = cast(CursorResult[Any], self._session.execute(org_stmt))
        return int(result.rowcount or 0)

    def search_identity_snapshots(
        self,
        *,
        level: str | None = None,
        identity_class: str | None = None,
        source: str | None = None,
        min_score: int = 1,
        offset: int = 0,
        limit: int = 50,
    ) -> tuple[list[StoredRiskRow], int]:
        conditions = [IdentityRiskSnapshotRecord.score >= min_score]
        if level is not None:
            conditions.append(IdentityRiskSnapshotRecord.level == level)
        if identity_class == "unclassified":
            conditions.append(IdentityRecord.identity_class.is_(None))
        elif identity_class is not None:
            conditions.append(IdentityRecord.identity_class == identity_class)
        if source is not None:
            conditions.append(IdentityRecord.source == source)

        joined = IdentityRiskSnapshotRecord.__table__.join(
            IdentityRecord.__table__,
            IdentityRiskSnapshotRecord.identity_id == IdentityRecord.id,
        )
        total = (
            self._session.scalar(
                select(func.count())
                .select_from(IdentityRiskSnapshotRecord)
                .join(IdentityRecord, IdentityRiskSnapshotRecord.identity_id == IdentityRecord.id)
                .where(*conditions)
            )
            or 0
        )
        _ = joined
        query = (
            select(
                IdentityRiskSnapshotRecord.identity_id,
                IdentityRecord.name,
                IdentityRecord.external_id,
                IdentityRecord.source,
                IdentityRecord.identity_class,
                IdentityRecord.enabled,
                IdentityRiskSnapshotRecord.score,
                IdentityRiskSnapshotRecord.level,
                IdentityRiskSnapshotRecord.top_category,
                IdentityRiskSnapshotRecord.top_reason,
            )
            .join(IdentityRecord, IdentityRiskSnapshotRecord.identity_id == IdentityRecord.id)
            .where(*conditions)
            .order_by(
                IdentityRiskSnapshotRecord.score.desc(),
                func.lower(IdentityRecord.name).asc(),
                IdentityRiskSnapshotRecord.identity_id.asc(),
            )
            .offset(offset)
            .limit(limit)
        )
        rows = [
            StoredRiskRow(
                identity_id=row.identity_id,
                name=row.name,
                external_id=row.external_id,
                source=row.source,
                identity_class=row.identity_class,
                enabled=row.enabled,
                score=row.score,
                level=row.level,
                top_category=row.top_category,
                top_reason=row.top_reason,
            )
            for row in self._session.execute(query)
        ]
        return rows, total
