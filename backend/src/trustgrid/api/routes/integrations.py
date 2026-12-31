"""The integration inventory (TRM-01): apps, OAuth grants and API keys, with their scopes.
Mounted before anything with a catch-all id, and `/summary` is declared before `/{id}`."""

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import (
    ErrorResponse,
    IntegrationDetail,
    IntegrationFindingItem,
    IntegrationFindingPage,
    IntegrationFindingRow,
    IntegrationItem,
    IntegrationKind,
    IntegrationPage,
    IntegrationRuleName,
    IntegrationScopeItem,
    IntegrationSummaryResponse,
    RosterDeleteResponse,
    ScopeRisk,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import IntegrationRepository
from trustgrid.ingest.integrations import INTEGRATION_KINDS
from trustgrid.trustmap.findings import RULES, SEVERITY_ORDER, IntegrationFinding
from trustgrid.trustmap.scopes import (
    RISK_ORDER,
    NormalizedScope,
    describe,
    highest_risk,
)
from trustgrid.trustmap.service import Judged, judge_all

router = APIRouter(prefix="/integrations", tags=["integrations"])
log = get_logger("trustgrid.integrations")
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]
Admin = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_PURGE))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_NOTE = (
    "Scopes are kept as the source named them and mapped to common categories and risk levels "
    "when read. A scope we do not recognise is `unknown`, never low; an integration's risk is "
    "the highest among the scopes we recognise, and `unknown` when none are recognised or none "
    "are listed."
)


def _scope_items(scopes: list[NormalizedScope]) -> list[IntegrationScopeItem]:
    return [
        IntegrationScopeItem(
            raw=s.raw, category=s.category, access=s.access, risk=s.risk, summary=describe(s)
        )
        for s in scopes
    ]


def _finding(f: IntegrationFinding) -> IntegrationFindingItem:
    return IntegrationFindingItem(
        rule=f.rule,
        severity=f.severity,
        reason=f.reason,
        recommendation=f.recommendation,
        evidence=f.evidence,
    )


def _item(j: Judged) -> IntegrationItem:
    row, scopes = j.row, j.scopes
    findings = j.analysis.findings
    return IntegrationItem(
        id=row.id,
        source=row.source,
        external_id=row.external_id,
        vendor=row.vendor,
        name=row.name,
        kind=row.kind,
        owner=row.owner,
        granted_by=row.granted_by,
        granted_at=row.granted_at,
        last_used=row.last_used,
        usage_known=row.usage_known,
        enabled=row.enabled,
        scope_count=len(scopes),
        risk=highest_risk(scopes),
        unrecognised_scopes=sum(1 for s in scopes if s.risk == "unknown"),
        finding_count=len(findings),
        worst_severity=findings[0].severity if findings else None,
    )


@router.get(
    "/summary",
    summary="How many integrations, by risk and kind",
    description=_NOTE,
    operation_id="integration_summary",
    response_model=IntegrationSummaryResponse,
    responses=_AUTH_ERRORS,
)
def integration_summary(
    request: Request, _auth: Viewer, session: DbSession
) -> IntegrationSummaryResponse:
    judged, roster_orgs = judge_all(session, request.app.state.settings, datetime.now(UTC))
    by_risk: Counter[str] = Counter(dict.fromkeys(RISK_ORDER, 0))
    by_kind: Counter[str] = Counter(dict.fromkeys(INTEGRATION_KINDS, 0))
    by_rule: Counter[str] = Counter(dict.fromkeys(RULES, 0))
    scopes_total = unrecognised = 0
    for j in judged:
        by_risk[highest_risk(j.scopes)] += 1
        by_kind[j.row.kind] += 1
        scopes_total += len(j.scopes)
        unrecognised += sum(1 for s in j.scopes if s.risk == "unknown")
        by_rule.update(f.rule for f in j.analysis.findings)
    rows = [j.row for j in judged]
    return IntegrationSummaryResponse(
        total=len(rows),
        enabled=sum(1 for r in rows if r.enabled),
        vendors=len({r.vendor.casefold() for r in rows}),
        by_risk=dict(by_risk),
        by_kind=dict(by_kind),
        scopes_total=scopes_total,
        scopes_unrecognised=unrecognised,
        owner_recorded=sum(1 for r in rows if r.owner),
        usage_reported=sum(1 for r in rows if r.usage_known),
        flagged=sum(1 for j in judged if j.analysis.findings),
        findings_by_rule=dict(by_rule),
        roster_loaded=bool(roster_orgs),
    )


@router.get(
    "",
    summary="List integrations, riskiest first",
    description="Worst scope risk first, then by name. " + _NOTE,
    operation_id="list_integrations",
    response_model=IntegrationPage,
    responses=_AUTH_ERRORS,
)
def list_integrations(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    risk: Annotated[ScopeRisk | None, Query()] = None,
    vendor: Annotated[str | None, Query(max_length=255, description="Exact, any case")] = None,
    kind: Annotated[IntegrationKind | None, Query()] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    search: Annotated[
        str | None, Query(max_length=100, description="In the name or vendor")
    ] = None,
    flagged: Annotated[bool | None, Query(description="Only those with findings")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> IntegrationPage:
    needle = search.casefold() if search else None
    rows = []
    judged, _ = judge_all(session, request.app.state.settings, datetime.now(UTC))
    for j in judged:
        row = j.row
        if kind is not None and row.kind != kind:
            continue
        if source is not None and row.source != source:
            continue
        if vendor is not None and row.vendor.casefold() != vendor.casefold():
            continue
        if needle and needle not in row.name.casefold() and needle not in row.vendor.casefold():
            continue
        item = _item(j)
        if risk is not None and item.risk != risk:
            continue
        if flagged is not None and bool(item.finding_count) != flagged:
            continue
        rows.append(item)
    rows.sort(key=lambda i: (-RISK_ORDER.index(i.risk), i.name.casefold(), i.id))
    start = (page - 1) * page_size
    return IntegrationPage(
        items=rows[start : start + page_size], total=len(rows), page=page, page_size=page_size
    )


@router.get(
    "/findings",
    summary="Findings on integrations, worst first",
    description=(
        "`integration.no_owner`, `integration.owner_departed` (the roster says the owner left), "
        "`integration.dormant` (unused for longer than the limit, or never used), "
        "`integration.high_risk_scope` and `integration.over_scoped` (write access granted but "
        "only reading seen). Not judged: switched-off integrations, use the source does not "
        "report, and owners no roster names. " + _NOTE
    ),
    operation_id="list_integration_findings",
    response_model=IntegrationFindingPage,
    responses=_AUTH_ERRORS,
)
def list_findings(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["critical", "high", "medium"] | None, Query()] = None,
    rule: Annotated[IntegrationRuleName | None, Query()] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> IntegrationFindingPage:
    judged, _ = judge_all(session, request.app.state.settings, datetime.now(UTC))
    rows = [
        (j, f)
        for j in judged
        if source is None or j.row.source == source
        for f in j.analysis.findings
        if (severity is None or f.severity == severity) and (rule is None or f.rule == rule)
    ]
    rows.sort(
        key=lambda t: (
            SEVERITY_ORDER[t[1].severity],
            t[0].row.name.casefold(),
            t[0].row.id,
            RULES.index(t[1].rule),
        )
    )
    start = (page - 1) * page_size
    return IntegrationFindingPage(
        items=[
            IntegrationFindingRow(
                **_finding(f).model_dump(),
                integration_id=j.row.id,
                name=j.row.name,
                vendor=j.row.vendor,
                source=j.row.source,
                owner=j.row.owner,
            )
            for j, f in rows[start : start + page_size]
        ],
        total=len(rows),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{integration_id}",
    summary="One integration, with each scope explained",
    description=_NOTE,
    operation_id="get_integration",
    response_model=IntegrationDetail,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such integration"}},
)
def get_integration(
    integration_id: str, request: Request, _auth: Viewer, session: DbSession
) -> IntegrationDetail:
    if IntegrationRepository(session).get(integration_id) is None:
        raise NotFoundError("Integration not found")
    judged, _ = judge_all(session, request.app.state.settings, datetime.now(UTC))
    j = next(j for j in judged if j.row.id == integration_id)
    return IntegrationDetail(
        **_item(j).model_dump(),
        scopes=_scope_items(j.scopes),
        observed_scopes=None if j.used is None else _scope_items(j.used),
        users=list(j.row.users or []),
        can_create=list(j.row.can_create or []),
        ownership=j.analysis.ownership,
        activity=j.analysis.activity,
        findings=[_finding(f) for f in j.analysis.findings],
    )


@router.delete(
    "",
    summary="Delete the integration inventory",
    description=(
        "Deletes every integration of the organization, or only those of one `source`. "
        "`confirm` must be `integrations`. This cannot be undone."
    ),
    operation_id="delete_integrations",
    response_model=RosterDeleteResponse,
    responses={
        **_AUTH_ERRORS,
        404: {"model": ErrorResponse, "description": "Nothing to delete"},
        422: {"model": ErrorResponse, "description": "Not confirmed"},
    },
)
async def delete_integrations(
    auth: Admin,
    session: DbSession,
    confirm: Annotated[str, Query(min_length=1, max_length=64, description="Repeat: integrations")],
    source: Annotated[str | None, Query(max_length=64)] = None,
) -> RosterDeleteResponse:
    if confirm != "integrations":
        raise InvalidRequestError("To confirm, repeat the name: integrations")

    def work() -> int:
        with bulk_write_lock:
            deleted = IntegrationRepository(session).delete(source)
            if not deleted:
                raise NotFoundError("There are no integrations to delete")
            record(
                session,
                "integrations.deleted",
                target_type="integrations",
                after={"deleted": deleted, "source": source},
            )
            session.commit()
            return deleted

    try:
        deleted = await run_in_threadpool(work)
    except BaseException:
        session.rollback()
        raise
    log.info("integrations_deleted", count=deleted, source=source, user_id=auth.user.id)
    return RosterDeleteResponse(deleted=deleted)
