"""The identity risk score (IDN-11, PLT-10). Mounted before the identity routes so that the fixed
paths here are not taken for an identity id.

When pre-computed snapshots exist for the organization (PLT-10), endpoints serve directly from
``identity_risk_snapshots`` and ``organization_risk_snapshots`` and include ``computed_at``,
``age_seconds``, and ``stale``. When no snapshot has been computed yet (or when platform staff
query across multiple organizations at once), they fall back transparently to a live calculation.
"""

from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    ErrorResponse,
    RiskContributionItem,
    RiskItem,
    RiskPage,
    RiskReport,
    RiskSummaryResponse,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import NotFoundError
from trustgrid.db.repositories import IdentityRepository
from trustgrid.db.snapshot_repository import SnapshotRepository, StoredRiskRow
from trustgrid.db.tenancy import current_organization
from trustgrid.identity.risk import level_of, merged_weights, summarize_scores
from trustgrid.identity.risk_service import Assessment, RiskService
from trustgrid.identity.snapshot_service import config_fingerprint

router = APIRouter(prefix="/identities", tags=["identities"])
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_NOTE = (
    "The score comes only from the findings of the other identity checks, so every point can be "
    "traced to one. Weights are set with TRUSTGRID_RISK_WEIGHTS."
)


def _age_seconds(computed_at: datetime, now: datetime) -> int:
    return max(0, int((now - computed_at).total_seconds()))


def _item(a: Assessment) -> RiskItem:
    top = a.score.contributions[0] if a.score.contributions else None
    identity = a.identity
    return RiskItem(
        identity_id=identity.id,
        name=identity.name,
        external_id=identity.external_id,
        source=identity.source,
        identity_class=identity.identity_class.value if identity.identity_class else None,
        enabled=identity.enabled,
        score=a.score.score,
        level=a.score.level,
        top_category=top.category if top else None,
        top_reason=top.reason if top else None,
    )


def _stored_item(row: StoredRiskRow) -> RiskItem:
    return RiskItem(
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


@router.get(
    "/risk",
    summary="Identities ranked by risk score",
    description=(
        "Identities with a score above zero (or above `min_score`), highest first, then by name. "
        "Identities with nothing found are not listed. " + _NOTE
    ),
    operation_id="list_identity_risk",
    response_model=RiskPage,
    responses=_AUTH_ERRORS,
)
def list_risk(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    level: Annotated[Literal["low", "medium", "high", "critical"] | None, Query()] = None,
    identity_class: Annotated[
        Literal["human", "machine", "ai_agent", "shadow", "unclassified"] | None,
        Query(alias="class", description="Kind of identity"),
    ] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    min_score: Annotated[int, Query(ge=1, le=100, description="Lowest score listed")] = 1,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> RiskPage:
    now = datetime.now(UTC)
    settings = request.app.state.settings
    org = current_organization(session)
    snapshots = SnapshotRepository(session)
    stored_org = snapshots.get_organization_summary(org)
    if stored_org is not None:
        rows, total = snapshots.search_identity_snapshots(
            level=level,
            identity_class=identity_class,
            source=source,
            min_score=min_score,
            offset=(page - 1) * page_size,
            limit=page_size,
        )
        stale = stored_org.stale or stored_org.weights_hash != config_fingerprint(settings)
        return RiskPage(
            items=[_stored_item(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
            computed_at=stored_org.computed_at,
            age_seconds=_age_seconds(stored_org.computed_at, now),
            stale=stale,
        )

    identities, _total = IdentityRepository(session).search(
        identity_class=identity_class, source=source, limit=None
    )
    judged = RiskService(session, settings).assess(identities, now, bulk=True)
    kept = [
        a
        for a in judged.values()
        if a.score.score >= min_score and (level is None or a.score.level == level)
    ]
    kept.sort(key=lambda a: (-a.score.score, a.identity.name.lower(), a.identity.id))
    start = (page - 1) * page_size
    return RiskPage(
        items=[_item(a) for a in kept[start : start + page_size]],
        total=len(kept),
        page=page,
        page_size=page_size,
        computed_at=None,
        age_seconds=None,
        stale=False,
    )


@router.get(
    "/risk-summary",
    summary="The organization's risk score",
    description=(
        "The mean score over every identity, how many sit at each level, and how many "
        "identities each check has a finding on. An empty estate has no score. " + _NOTE
    ),
    operation_id="identity_risk_summary",
    response_model=RiskSummaryResponse,
    responses=_AUTH_ERRORS,
)
def risk_summary(request: Request, _auth: Viewer, session: DbSession) -> RiskSummaryResponse:
    now = datetime.now(UTC)
    settings = request.app.state.settings
    org = current_organization(session)
    stored_org = SnapshotRepository(session).get_organization_summary(org)
    if stored_org is not None:
        stale = stored_org.stale or stored_org.weights_hash != config_fingerprint(settings)
        return RiskSummaryResponse(
            identities=stored_org.identities,
            score=stored_org.score,
            by_level=stored_org.by_level,
            at_risk=stored_org.at_risk,
            at_risk_percent=stored_org.at_risk_percent,
            by_category=stored_org.by_category,
            weights=merged_weights(settings.risk_weights),
            computed_at=stored_org.computed_at,
            age_seconds=_age_seconds(stored_org.computed_at, now),
            stale=stale,
        )

    identities, _total = IdentityRepository(session).search(limit=None)
    judged = RiskService(session, settings).assess(identities, now, bulk=True)
    organization = summarize_scores(a.score.score for a in judged.values())
    by_category: Counter[str] = Counter()
    for a in judged.values():
        by_category.update(c.category for c in a.score.contributions)
    return RiskSummaryResponse(
        identities=organization.identities,
        score=organization.score,
        by_level=organization.by_level,
        at_risk=organization.at_risk,
        at_risk_percent=organization.at_risk_percent,
        by_category=dict(by_category),
        weights=merged_weights(settings.risk_weights),
        computed_at=None,
        age_seconds=None,
        stale=False,
    )


@router.get(
    "/{identity_id}/risk",
    summary="Why one identity has its risk score",
    description=(
        "The score, its level, and what made it: one line per check with the finding in words, "
        "the check's weight and the points it explains, biggest first. `no_data` lists the checks "
        "that had nothing to judge this identity on. " + _NOTE
    ),
    operation_id="get_identity_risk",
    response_model=RiskReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_risk(
    identity_id: str, request: Request, _auth: Viewer, session: DbSession
) -> RiskReport:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    now = datetime.now(UTC)
    settings = request.app.state.settings
    stored = SnapshotRepository(session).get_identity_snapshot(identity.id)
    if stored is not None:
        stale = stored.stale or stored.weights_hash != config_fingerprint(settings)
        return RiskReport(
            identity_id=stored.identity_id,
            score=stored.score,
            level=stored.level,
            contributions=[RiskContributionItem(**c) for c in stored.contributions],
            no_data=stored.no_data,
            weights=merged_weights(settings.risk_weights),
            computed_at=stored.computed_at,
            age_seconds=_age_seconds(stored.computed_at, now),
            stale=stale,
        )

    a = RiskService(session, settings).assess([identity], now, bulk=False)[identity.id]
    return RiskReport(
        identity_id=identity.id,
        score=a.score.score,
        level=level_of(a.score.score),
        contributions=[RiskContributionItem(**asdict(c)) for c in a.score.contributions],
        no_data=a.no_data,
        weights=merged_weights(settings.risk_weights),
        computed_at=None,
        age_seconds=None,
        stale=False,
    )
