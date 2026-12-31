"""Shared and generic accounts (IDN-08). Mounted before the identity routes so that the fixed
paths here are not taken for an identity id."""

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    ErrorResponse,
    SharedAccountItem,
    SharedAccountPage,
    SharedFindingItem,
    SharedReport,
    SharedRuleName,
    SharedSummaryResponse,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import NotFoundError
from trustgrid.db.repositories import IdentityRepository
from trustgrid.identity.shared_service import analyze_one, scan_shared

router = APIRouter(prefix="/identities", tags=["identities"])
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
_NOTE = (
    "Machines and AI agents are never judged. The limits are TRUSTGRID_SHARED_HOSTS_THRESHOLD, "
    "TRUSTGRID_SHARED_HOSTS_WINDOW_HOURS, TRUSTGRID_SHARED_LOOKBACK_DAYS and "
    "TRUSTGRID_GENERIC_NAMES."
)


@router.get(
    "/shared-accounts",
    summary="Accounts that look shared",
    description=(
        "Generic names (admin, root, shared-ops) and person-type accounts that signed in "
        "interactively from many different devices within a day. Worst first (high for a "
        "privileged identity, low for a disabled one), then by name. An account with no sign-in "
        "events is not judged on devices: no data is not a clean bill. " + _NOTE
    ),
    operation_id="list_shared_accounts",
    response_model=SharedAccountPage,
    responses=_AUTH_ERRORS,
)
def list_shared_accounts(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["high", "medium", "low"] | None, Query()] = None,
    rule: Annotated[SharedRuleName | None, Query()] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    privileged: Annotated[bool | None, Query()] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> SharedAccountPage:
    scan = scan_shared(session, request.app.state.settings, datetime.now(UTC), source=source)
    kept = [
        r
        for r in scan.rows
        if (not severity or r.finding.severity == severity)
        and (not rule or r.finding.rule == rule)
        and (privileged is None or r.privileged == privileged)
    ]
    kept.sort(
        key=lambda r: (
            _SEVERITY_ORDER[r.finding.severity],
            r.name.lower(),
            r.identity_id,
            r.finding.rule,
        )
    )
    start = (page - 1) * page_size
    return SharedAccountPage(
        items=[
            SharedAccountItem(
                identity_id=r.identity_id,
                name=r.name,
                external_id=r.external_id,
                source=r.source,
                enabled=r.enabled,
                privileged=r.privileged,
                rule=r.finding.rule,
                severity=r.finding.severity,
                reason=r.finding.reason,
                recommendation=r.finding.recommendation,
                evidence=r.finding.evidence,
            )
            for r in kept[start : start + page_size]
        ],
        total=len(kept),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/shared-summary",
    summary="How many accounts look shared, and how much data that rests on",
    description=(
        "Counts by rule and severity. `host_data_percent` says how many of the identities the "
        "checks apply to have sign-ins with a device: when it is low, the many-hosts check saw "
        "little and a short list means little. " + _NOTE
    ),
    operation_id="shared_accounts_summary",
    response_model=SharedSummaryResponse,
    responses=_AUTH_ERRORS,
)
def shared_summary(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
) -> SharedSummaryResponse:
    settings = request.app.state.settings
    scan = scan_shared(session, settings, datetime.now(UTC), source=source)
    by_rule = Counter(r.finding.rule for r in scan.rows)
    by_severity = Counter(r.finding.severity for r in scan.rows)
    percent = round(scan.with_host_data * 100 / scan.applicable, 1) if scan.applicable else None
    return SharedSummaryResponse(
        applicable=scan.applicable,
        flagged=len({r.identity_id for r in scan.rows}),
        by_rule=dict(by_rule),
        by_severity={s: by_severity.get(s, 0) for s in ("high", "medium", "low")},
        with_host_data=scan.with_host_data,
        host_data_percent=percent,
        hosts_threshold=settings.shared_hosts_threshold,
        window_hours=settings.shared_hosts_window_hours,
        lookback_days=settings.shared_lookback_days,
    )


@router.get(
    "/{identity_id}/shared",
    summary="Whether one identity looks shared",
    description=(
        "The findings, and whether there were sign-ins with a device to judge (`host_data`). "
        "Without them the many-hosts check could not be made: that is unknown, not clear. "
        "If the same login exists in more than one source, events are not matched "
        "(`host_data_ambiguous`). " + _NOTE
    ),
    operation_id="get_identity_shared",
    response_model=SharedReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_shared(
    identity_id: str, request: Request, _auth: Viewer, session: DbSession
) -> SharedReport:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    result = analyze_one(session, request.app.state.settings, identity, datetime.now(UTC))
    analysis = result.analysis
    return SharedReport(
        identity_id=identity_id,
        applicable=analysis.applicable,
        flagged=bool(analysis.findings),
        host_data=analysis.host_data,
        host_data_ambiguous=result.host_data_ambiguous,
        privileged=result.privileged_basis is not None,
        privileged_basis=result.privileged_basis,
        peak_hosts=analysis.peak_hosts,
        findings=[
            SharedFindingItem(
                rule=f.rule,
                severity=f.severity,
                reason=f.reason,
                recommendation=f.recommendation,
                evidence=f.evidence,
            )
            for f in analysis.findings
        ],
    )
