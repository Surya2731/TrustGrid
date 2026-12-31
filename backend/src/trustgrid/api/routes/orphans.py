"""Orphaned accounts (IDN-12). Mounted before the identity routes so that the fixed paths here are
not taken for an identity id."""

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import (
    ErrorResponse,
    OrphanedAccountItem,
    OrphanedAccountPage,
    OrphanFindingItem,
    OrphanPerson,
    OrphanReport,
    OrphanRuleName,
    OrphanSummaryResponse,
    RosterDeleteResponse,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import HrRepository, IdentityRepository
from trustgrid.identity.orphan_service import analyze_one, scan_orphans

router = APIRouter(prefix="/identities", tags=["identities"])
roster_router = APIRouter(prefix="/hr-roster", tags=["imports"])
log = get_logger("trustgrid.hr")
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]
Admin = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_PURGE))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}
_NOTE = (
    "Needs an HR roster (import_type=hr): with none, nothing is judged. Accounts are matched to "
    "people only by exact email or login, never by name. Machines and AI agents are never "
    "judged."
)


@router.get(
    "/orphaned-accounts",
    summary="Accounts of people who left, and accounts no HR record knows",
    description=(
        "`orphan.departed_active` (critical): the roster says the person left and the account "
        "is still enabled. `orphan.no_hr_match` (medium, high if privileged): an enabled "
        "person-type account that no roster record names. Worst first, then by name. " + _NOTE
    ),
    operation_id="list_orphaned_accounts",
    response_model=OrphanedAccountPage,
    responses=_AUTH_ERRORS,
)
def list_orphaned_accounts(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["critical", "high", "medium"] | None, Query()] = None,
    rule: Annotated[OrphanRuleName | None, Query()] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    privileged: Annotated[bool | None, Query()] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> OrphanedAccountPage:
    scan = scan_orphans(session, request.app.state.settings, datetime.now(UTC), source=source)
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
    return OrphanedAccountPage(
        items=[
            OrphanedAccountItem(
                identity_id=r.identity_id,
                name=r.name,
                external_id=r.external_id,
                source=r.source,
                enabled=r.enabled,
                privileged=r.privileged,
                department=r.department,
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
    "/orphan-summary",
    summary="How many orphaned accounts, and how much roster that rests on",
    description=(
        "Counts by rule and severity. `roster_loaded` false means there is no roster to judge "
        "against: a count of zero then is unknown, not clean. " + _NOTE
    ),
    operation_id="orphaned_accounts_summary",
    response_model=OrphanSummaryResponse,
    responses=_AUTH_ERRORS,
)
def orphan_summary(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
) -> OrphanSummaryResponse:
    scan = scan_orphans(session, request.app.state.settings, datetime.now(UTC), source=source)
    by_rule = Counter(r.finding.rule for r in scan.rows)
    by_severity = Counter(r.finding.severity for r in scan.rows)
    return OrphanSummaryResponse(
        applicable=scan.applicable,
        roster_loaded=scan.roster_loaded,
        roster_records=scan.roster_records,
        matched=scan.matched,
        ambiguous=scan.ambiguous,
        flagged=len({r.identity_id for r in scan.rows}),
        departed_enabled=scan.departed_enabled,
        by_rule=dict(by_rule),
        by_severity={s: by_severity.get(s, 0) for s in ("critical", "high", "medium")},
    )


@router.get(
    "/{identity_id}/orphan",
    summary="Whether one identity is an orphaned account",
    description=(
        "The findings, and the roster record the account was matched to (if any). "
        "`roster_loaded` false means nothing could be judged. " + _NOTE
    ),
    operation_id="get_identity_orphan",
    response_model=OrphanReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_orphan(
    identity_id: str, request: Request, _auth: Viewer, session: DbSession
) -> OrphanReport:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    result = analyze_one(session, request.app.state.settings, identity, datetime.now(UTC))
    analysis = result.analysis
    person = result.people[0] if result.people else None
    return OrphanReport(
        identity_id=identity_id,
        applicable=analysis.applicable,
        roster_loaded=analysis.roster_loaded,
        matched=analysis.matched,
        ambiguous=analysis.ambiguous,
        flagged=bool(analysis.findings),
        privileged=result.privileged_basis is not None,
        privileged_basis=result.privileged_basis,
        person=(
            None
            if person is None or not analysis.applicable
            else OrphanPerson(
                employee_id=person.employee_id,
                status=person.status,
                end_date=person.end_date,
                department=person.department,
            )
        ),
        findings=[
            OrphanFindingItem(
                rule=f.rule,
                severity=f.severity,
                reason=f.reason,
                recommendation=f.recommendation,
                evidence=f.evidence,
            )
            for f in analysis.findings
        ],
    )


@roster_router.delete(
    "",
    summary="Delete the HR roster",
    description=(
        "Deletes every roster record of the organization (personal data should not outlive its "
        "use). Identities and their findings elsewhere are untouched; orphaned-account findings "
        "stop, because there is nothing to judge against. `confirm` must be `hr-roster`. This "
        "cannot be undone."
    ),
    operation_id="delete_hr_roster",
    response_model=RosterDeleteResponse,
    responses={
        **_AUTH_ERRORS,
        404: {"model": ErrorResponse, "description": "No roster"},
        422: {"model": ErrorResponse, "description": "Not confirmed"},
    },
)
async def delete_roster(
    auth: Admin,
    session: DbSession,
    confirm: Annotated[str, Query(min_length=1, max_length=64, description="Repeat: hr-roster")],
) -> RosterDeleteResponse:
    if confirm != "hr-roster":
        raise InvalidRequestError("To confirm, repeat the name: hr-roster")

    def work() -> int:
        with bulk_write_lock:
            deleted = HrRepository(session).delete_all()
            if not deleted:
                raise NotFoundError("There is no HR roster")
            record(
                session, "hr_roster.deleted", target_type="hr_roster", after={"deleted": deleted}
            )
            session.commit()
            return deleted

    try:
        deleted = await run_in_threadpool(work)
    except BaseException:
        session.rollback()
        raise
    log.info("hr_roster_deleted", records=deleted, user_id=auth.user.id)
    return RosterDeleteResponse(deleted=deleted)
